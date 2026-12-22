"""Bridge Event_Gatherer and Sentinel_Agent into the multi-agent pipeline.

Flow: Windows Event Viewer -> gatherer -> rules + Random Forest -> SecurityEvent ->
grouping -> Sentinel investigation (open, watch or dismiss) -> for opened alerts,
Sentinel/Analyst/Prognostic/Orchestrator -> SQLite. Every event that could help explain
an incident, flagged or not, also goes to the event store the Analyst searches.

The gatherer and detector stay importable as standalone CLIs, so they are loaded
from their sibling folders. The ML imports are lazy because the rest of the
backend runs on the standard library alone.
"""

from __future__ import annotations

import hashlib
import ipaddress
import platform
import re
import sys
import threading
from dataclasses import asdict
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable, Optional, Sequence

import event_search
from agents import Incident, SecurityEvent, SecurityOperationsPipeline, Severity, incident_from_dict, utc_now
from analyst import RelatedEvent, parse_time
from analyst_investigation import concerned
from llm_analyst import ReviewWorker, carry_over_review
from database import IncidentRepository
from file_scan import MALWARE_LOG_NAME, FileScanService, result_to_event
from sentinel_investigation import OPEN, PAST_DAY, Evidence, Investigation, baseline_item, is_serious


REPO_ROOT = Path(__file__).resolve().parent.parent
# Same value as anomaly_agent.DEFAULT_THRESHOLD, which needs the ML packages to import.
DEFAULT_THRESHOLD = 0.8
# Newest events kept as evidence per incident; the dashboard loads every stored
# event, so noisy sources must not grow without bound. Counts stay exact.
MAX_STORED_EVENTS = 50
# How long after an incident new events can still change what the Analyst makes of it.
FOLLOW_UP = timedelta(hours=1)

# Appended, not prepended, so backend modules such as models.py keep priority.
for _folder in ("Event_Gatherer", "Sentinel_Agent"):
    _path = str(REPO_ROOT / _folder)
    if _path not in sys.path:
        sys.path.append(_path)

from threat_intel import SEED_SUSPICIOUS_EVENT_IDS, load_catalog  # noqa: E402 - needs the path above; stdlib only


WINDOWS_EVENT_TYPES = {
    104: "event_log_cleared",
    1102: "audit_log_cleared",
    4616: "system_time_changed",
    4624: "successful_logon",
    4625: "failed_logon",
    4648: "explicit_credential_logon",
    4672: "special_privileges_assigned",
    4688: "process_creation",
    4697: "service_installed",
    4698: "scheduled_task_created",
    4720: "user_account_created",
    4722: "user_account_enabled",
    4728: "group_member_added",
    4732: "group_member_added",
    4756: "group_member_added",
    4768: "kerberos_tgt_requested",
    4769: "kerberos_service_ticket_requested",
    4771: "kerberos_preauth_failed",
    4776: "ntlm_credential_validation",
    7045: "service_installed",
}

LOG_CLEARED_EVENT_IDS = {104, 1102}
# A launch alone is not an incident: file_scan checks the program, the Random Forest the launch itself.
PROCESS_CREATION_EVENT_IDS = {4688}
# Logon and privilege events that Windows emits constantly for service identities.
ROUTINE_FOR_SERVICE_ACCOUNTS = {4624, 4672}

# Service identities are never valid targets for a disable-user playbook.
NON_HUMAN_ACCOUNTS = {
    "S-1-5-18", "S-1-5-19", "S-1-5-20",
    "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON",
}

ACCOUNT_NAME_RE = re.compile(r"Account Name:\s*(\S[^\r\n]*)")
SOURCE_IP_RE = re.compile(
    r"(?:Source Network Address|Source Address|Client Address):\s*(?:::ffff:)?([0-9A-Fa-f:.]+)"
)


class IngestUnavailable(RuntimeError):
    """The host cannot run collection or detection (wrong OS or missing packages)."""


def _is_human_account(name: str) -> bool:
    return bool(name) and name != "-" and not name.endswith("$") and name.upper() not in NON_HUMAN_ACCOUNTS


def extract_user(event: dict[str, Any]) -> Optional[str]:
    """Prefer the named account in the message; Security events often have no userId."""
    names = [name.strip() for name in ACCOUNT_NAME_RE.findall(str(event.get("message") or ""))]
    # In Windows messages the last block names the target account (4625, 4624, ...).
    for name in reversed(names):
        if _is_human_account(name):
            return name
    if names:
        return None
    user_id = event.get("userId")
    return user_id if user_id and _is_human_account(str(user_id)) else None


def extract_source_ip(message: str) -> Optional[str]:
    match = SOURCE_IP_RE.search(message or "")
    if not match:
        return None
    try:
        address = ipaddress.ip_address(match.group(1))
    except ValueError:
        return None
    return None if address.is_loopback or address.is_unspecified else str(address)


def severity_for(anomaly: dict[str, Any]) -> Severity:
    """Derive severity from Windows and threat-intel evidence, not the model score."""
    event = anomaly["event"]
    event_id = event.get("eventId")
    level = event.get("level")
    has_cve = any(match.get("type") == "cve" for match in anomaly.get("cisaMatches") or [])
    has_mitre = bool(anomaly.get("mitreTechniques"))

    if level == 1 or has_cve or event_id in LOG_CLEARED_EVENT_IDS:
        return Severity.CRITICAL
    if event_id in ROUTINE_FOR_SERVICE_ACCOUNTS and extract_user(event) is None:
        return Severity.LOW
    # Uses the curated seed IDs, not the catalog-derived list: low catalog IDs such
    # as 1 are Sysmon codes that collide with unrelated System/Application events.
    if event_id in SEED_SUSPICIOUS_EVENT_IDS or (has_mitre and event.get("logName") == "Security"):
        return Severity.HIGH
    if level == 2 or has_mitre or anomaly.get("cisaMatches"):
        return Severity.MEDIUM
    return Severity.LOW


def is_routine_process_launch(anomaly: dict[str, Any]) -> bool:
    """A 4688 flagged only for its event ID or ATT&CK mapping, with no stronger evidence."""
    event = anomaly["event"]
    if event.get("eventId") not in PROCESS_CREATION_EVENT_IDS:
        return False
    reasons = anomaly.get("reasons") or []
    return not (
        anomaly.get("cisaMatches")
        or event.get("level") in {1, 2}
        or "suspicious message pattern" in reasons
        or "random-forest decision boundary" in reasons
    )


def anomaly_to_event(anomaly: dict[str, Any]) -> SecurityEvent:
    """Convert a Sentinel_Agent anomaly into the backend's SecurityEvent."""
    event = anomaly["event"]
    host = anomaly.get("computerName")
    log_name = event.get("logName") or "unknown"
    windows_event_id = event.get("eventId")
    message = event.get("message") or ""
    timestamp = event.get("timeCreatedUtc") or anomaly.get("detectedAtUtc") or utc_now()
    return SecurityEvent(
        # The timestamp guards against record IDs restarting after a log reset.
        event_id=f"{host}:{log_name}:{event.get('recordId')}:{timestamp}",
        timestamp=timestamp,
        source=f"windows-eventlog:{log_name}",
        event_type=WINDOWS_EVENT_TYPES.get(windows_event_id, f"windows_event_{windows_event_id}"),
        user=extract_user(event),
        host=host,
        source_ip=extract_source_ip(message),
        destination=event.get("provider") or None,
        message=message,
        severity=severity_for(anomaly),
        detector_score=anomaly.get("modelScore"),
        metadata={
            "windows_event_id": windows_event_id,
            "record_id": event.get("recordId"),
            "log_name": log_name,
            "level_name": event.get("levelName"),
            "mitre_techniques": list(anomaly.get("mitreTechniques") or []),
            "cisa_matches": list(anomaly.get("cisaMatches") or []),
            "reasons": list(anomaly.get("reasons") or []),
            "detector": anomaly.get("model"),
        },
    )


def group_key(event: SecurityEvent) -> str:
    """Identify repeats of one event per host, channel, event ID, and user.

    User stays in the key because the Orchestrator acts on the first event's user,
    so one incident must not mix accounts. Malware detections group per host and file.
    """
    if event.metadata.get("sha256"):
        return f"{event.host}|{MALWARE_LOG_NAME}|{event.metadata['sha256']}"
    return "|".join(
        str(part)
        for part in (event.host, event.metadata.get("log_name"), event.metadata.get("windows_event_id"), event.user)
    )


def group_events(events: Iterable[SecurityEvent]) -> list[list[SecurityEvent]]:
    groups: dict[str, list[SecurityEvent]] = {}
    for event in events:
        groups.setdefault(group_key(event), []).append(event)
    return list(groups.values())


def _restore_event(stored: dict[str, Any]) -> SecurityEvent:
    return SecurityEvent(**{**stored, "severity": Severity(stored["severity"])})


def _short_name(host: Optional[str]) -> str:
    return str(host or "").split(".")[0].lower()


def _day(event: SecurityEvent) -> str:
    moment = parse_time(event.timestamp)
    return moment.date().isoformat() if moment else ""


def _load_detector() -> Any:
    try:
        import anomaly_agent
    except ImportError as error:
        raise IngestUnavailable(
            f"Detector dependency missing ({error}). Run: pip install -r requirements.txt"
        ) from error
    return anomaly_agent


class WindowsIngestService:
    """Run collection and detection, then feed new anomalies through the agents."""

    def __init__(
        self,
        pipeline: SecurityOperationsPipeline,
        repository: IncidentRepository,
        file_scan: Optional[FileScanService] = None,
        reviews: Optional[ReviewWorker] = None,
        investigate: bool = True,
    ):
        self.pipeline = pipeline
        self.repository = repository
        pipeline.analyst.event_store = repository.events
        # Claude review of incidents the rules leave unresolved; None when disabled.
        self.reviews = reviews
        # False opens an incident for every alert, e.g. to build training data.
        self.investigate = investigate
        # For Sentinel's account check; the stored part is loaded once per ingest, if needed.
        self._batch_events: list[SecurityEvent] = []
        self._recent_events: Optional[list[SecurityEvent]] = None
        # Scans executables from process-creation events; models load on first use.
        self.file_scan = file_scan or FileScanService()
        # Serializes ingests so concurrent requests cannot both process one event.
        self._lock = threading.Lock()

    def collect_and_ingest(
        self,
        *,
        logs: Optional[Sequence[str]] = None,
        hours: int = 24,
        max_events_per_log: int = 500,
        threshold: float = DEFAULT_THRESHOLD,
    ) -> dict[str, Any]:
        if platform.system() != "Windows":
            raise IngestUnavailable("Live collection needs Windows Event Viewer; use /ingest/document instead.")
        import gatherer

        document = gatherer.collect_document(
            logs or gatherer.DEFAULT_LOGS,
            hours=hours,
            max_events_per_log=max_events_per_log,
        )
        return self.ingest_document(document, threshold=threshold, source="live-collection")

    def ingest_document(
        self,
        document: dict[str, Any],
        *,
        threshold: float = DEFAULT_THRESHOLD,
        source: str = "uploaded-document",
    ) -> dict[str, Any]:
        raw_events = document.get("events")
        if not isinstance(raw_events, list) or not all(isinstance(item, dict) for item in raw_events):
            raise ValueError("document must contain an events list of objects")

        summary: dict[str, Any] = {
            "source": source,
            "events_scanned": len(raw_events),
            "anomalies_detected": 0,
            "malware_detected": 0,
            "process_launches_skipped": 0,
            "duplicates_skipped": 0,
            "duplicates_in_resolved": 0,
            "threat_intel_loaded": False,
            "watching": 0,
            "dismissed": 0,
            "events_stored": 0,
            "incidents_updated": 0,
            "incidents": [],
            "errors": document.get("errors") or [],
        }
        if not raw_events:
            return summary

        anomaly_agent = _load_detector()
        # Never downloads during a request: without a cache, the seed heuristics apply.
        catalog = load_catalog()
        summary["threat_intel_loaded"] = catalog is not None

        with self._lock:
            # Before anything is triaged, so the Analyst can search this collection too.
            new_records = self.repository.events.add(
                event_search.from_raw(item, document.get("computerName")) for item in raw_events
            )
            summary["events_stored"] = len(new_records)
            anomalies = anomaly_agent.detect_anomalies(
                raw_events,
                source_path=Path(source),
                computer_name=document.get("computerName"),
                catalog=catalog,
                threshold=threshold,
            )
            launches = [item for item in anomalies if is_routine_process_launch(item)]
            anomalies = [item for item in anomalies if not is_routine_process_launch(item)]
            summary["process_launches_skipped"] = len(launches)
            events = {event.event_id: event for event in map(anomaly_to_event, anomalies)}
            malware_events, summary["malware_scan"] = self.file_scan.scan_process_events(
                raw_events, host=document.get("computerName"), user_for=extract_user
            )
            summary["malware_detected"] = len(malware_events)
            for event in malware_events:
                events.setdefault(event.event_id, event)
            new_events = [
                event for event_id, event in events.items()
                if not self.repository.is_event_ingested(event_id)
            ]
            summary["anomalies_detected"] = len(anomalies)
            summary["duplicates_skipped"] = len(events) - len(new_events)
            # Records from resolved incidents stay resolved; only new occurrences open incidents.
            new_ids = {event.event_id for event in new_events}
            summary["duplicates_in_resolved"] = self.repository.count_events_in_resolved(
                event_id for event_id in events if event_id not in new_ids
            )

            # The Analyst correlates each group with the rest of this collection and
            # with earlier incidents on the same host.
            history = self._host_history({event.host for event in new_events})
            batch = [RelatedEvent(event, group_key=group_key(event)) for event in new_events]
            saved: dict[str, Incident] = {}
            scans: list[SecurityEvent] = []
            self._batch_events, self._recent_events = new_events, None
            for group in group_events(new_events):
                key = group_key(group[0])
                siblings = [self._resolve(item, saved) for item in batch if item.group_key != key]
                self._handle_group(group, history + siblings, saved, scans, summary)
            # Files a check found to be malware get their own incident, like launched malware.
            for event in scans:
                if not self.repository.is_event_ingested(event.event_id):
                    summary["malware_detected"] += 1
                    self._open([event], history + [self._resolve(item, saved) for item in batch], saved, summary)
            self._recheck_watched(new_events, history, batch, saved, scans, summary)
            self.repository.record_baseline(
                {(event.host, baseline_item(event), day) for event in new_events if event.host and (day := _day(event))}
            )
            self._follow_up(new_records, saved, summary)
            self._link_batch(saved)
        # Queued only after every save above, so no later save overwrites a review.
        self._queue_reviews(saved.values())
        return summary

    def _open(
        self,
        group: list[SecurityEvent],
        related: list[RelatedEvent],
        saved: dict[str, Incident],
        summary: dict[str, Any],
        investigation: Optional[Investigation] = None,
        occurrences: Optional[int] = None,
    ) -> None:
        record, incident = self._record_group(group, related, investigation=investigation, count=occurrences)
        saved[group_key(group[0])] = incident
        summary["incidents"].append(record)

    def _handle_group(
        self,
        group: list[SecurityEvent],
        related: list[RelatedEvent],
        saved: dict[str, Incident],
        scans: list[SecurityEvent],
        summary: dict[str, Any],
    ) -> None:
        """Let Sentinel investigate one alert, then open an incident or store it as withheld."""
        key = group_key(group[0])
        # An alert that already has an open incident is with a person; its repeats join it.
        if not self.investigate or self.repository.find_open_incident(key):
            self._open(group, related, saved, summary)
            return
        withheld_id = hashlib.sha256(f"withheld|{key}".encode()).hexdigest()
        earlier = self._recent_withheld(withheld_id, group)
        stored = [_restore_event(item) for item in earlier["events"]] if earlier else []
        evidence = sorted(group + stored, key=lambda event: event.timestamp, reverse=True)
        occurrences = len(group) + (earlier["occurrence_count"] if earlier else 0)
        result = self._investigate(evidence, related, scans)
        if result.decision == OPEN:
            self._open(evidence, related, saved, summary, result, occurrences)
            self.repository.release_withheld(withheld_id, saved[key].incident_id)
            return
        summary["watching" if result.decision == "watch" else "dismissed"] += 1
        times = [event.timestamp for event in evidence] + ([earlier["first_seen"]] if earlier else [])
        primary = evidence[0]
        self.repository.save_withheld({
            "withheld_id": withheld_id,
            "host": primary.host,
            "status": result.decision,
            "event_type": primary.event_type,
            "user": primary.user,
            "severity": primary.severity.value,
            "occurrence_count": occurrences,
            "first_seen": min(times),
            "last_seen": max(times),
            "decided_at": utc_now(),
            "investigation": result.to_dict(),
            "events": [{**asdict(event), "severity": event.severity.value} for event in evidence[:MAX_STORED_EVENTS]],
        }, [event.event_id for event in group])

    def _recent_withheld(self, withheld_id: str, group: list[SecurityEvent]) -> Optional[dict[str, Any]]:
        """Earlier events of this alert that Sentinel withheld within the past day."""
        earlier = self.repository.get_withheld(withheld_id)
        if earlier is None:
            return None
        last, now = parse_time(earlier["last_seen"]), parse_time(min(event.timestamp for event in group))
        return earlier if last and now and abs(now - last) <= PAST_DAY else None

    def _investigate(self, events: list[SecurityEvent], related: list[RelatedEvent], scans: list[SecurityEvent]) -> Investigation:
        primary = events[0]
        local = bool(primary.host) and _short_name(primary.host) == _short_name(platform.node())
        result = self.pipeline.sentinel.investigate(events, Evidence(
            related=related,
            baseline=lambda items: self.repository.baseline_days(primary.host or "", items, _day(primary)),
            account_activity=lambda user: self._account_activity(user, primary.host),
            ip_reputation=self.pipeline.prognostic.systems.lookup_ip_reputation,
            scan_file=self.file_scan.scan_path if local else None,
        ), SEED_SUSPICIOUS_EVENT_IDS)
        for scan in result.scans:
            event = result_to_event(scan, host=primary.host, timestamp=primary.timestamp, user=primary.user, origin="investigation")
            if event is not None:
                scans.append(event)
        return result

    def _account_activity(self, user: str, host: Optional[str]) -> list[SecurityEvent]:
        """Events for an account on other computers: recent incidents and this collection."""
        if self._recent_events is None:
            self._recent_events = [_restore_event(item) for stored in self.repository.list_incidents(200) for item in stored["events"]]
        return [event for event in self._recent_events + self._batch_events if event.user == user and event.host != host]

    def _recheck_watched(
        self,
        new_events: list[SecurityEvent],
        history: list[RelatedEvent],
        batch: list[RelatedEvent],
        saved: dict[str, Incident],
        scans: list[SecurityEvent],
        summary: dict[str, Any],
    ) -> None:
        """Something serious on a computer is new evidence about the alerts being watched there."""
        if not self.investigate:
            return
        handled = {item.group_key for item in batch}
        for host in {event.host for event in [*new_events, *scans] if is_serious(event)}:
            for watched in self.repository.list_withheld(host=host, status="watch"):
                events = [_restore_event(item) for item in watched["events"]]
                if group_key(events[0]) in handled:
                    continue
                related = history + [self._resolve(item, saved) for item in batch]
                result = self._investigate(events, related, scans=[])
                if result.decision == OPEN:
                    self._open(events, related, saved, summary, result, watched["occurrence_count"])
                    self.repository.release_withheld(watched["withheld_id"], saved[group_key(events[0])].incident_id)

    def _follow_up(self, new_records: list[event_search.EventRecord], saved: dict[str, Incident], summary: dict[str, Any]) -> None:
        """Let the Analyst look again at undecided incidents that the new events may explain.

        Live detection triages an incident seconds after it starts, before the logs show what
        happened next.
        """
        if not new_records:
            return
        done = {incident.incident_id for incident in saved.values()}
        history: dict[Optional[str], list[RelatedEvent]] = {}
        for stored in self.repository.open_incidents():
            before = stored["risk_analysis"].get("investigation")
            last = parse_time(stored["alert"].get("last_seen"))
            if stored["incident_id"] in done or not before or not last:
                continue
            near = [item for item in new_records if abs(item.time - last.timestamp()) <= FOLLOW_UP.total_seconds()]
            if not concerned(before, near):
                continue
            incident = incident_from_dict(stored)
            host = incident.events[0].host
            if host not in history:
                history[host] = self._host_history({host})
            self.pipeline.analyst.analyze(incident, [item for item in history[host] if item.incident_id != incident.incident_id])
            after = incident.risk_analysis.get("investigation") or {}
            if all(after.get(key) == before.get(key) for key in ("verdict", "explanation", "reached", "supporting_answers")):
                continue
            if not carry_over_review(stored, incident) and self.reviews is not None:
                self.reviews.mark_pending(incident)
            self.pipeline.reassess(incident)
            self.repository.save_incident(incident)
            saved[f"follow-up|{incident.incident_id}"] = incident
            summary["incidents_updated"] += 1

    def open_withheld(self, withheld_id: str, reviewer: str) -> dict[str, Any]:
        """An analyst overrules Sentinel and opens an incident for a withheld alert."""
        with self._lock:
            withheld = self.repository.get_withheld(withheld_id)
            if withheld is None:
                raise LookupError("withheld alert not found")
            events = [_restore_event(item) for item in withheld["events"]]
            investigation = Investigation(**{**withheld["investigation"], "decision": OPEN, "reason": f"{reviewer} overruled Sentinel, which had chosen to {withheld['status']} it"})
            record, incident = self._record_group(
                events, self._host_history({events[0].host}), investigation=investigation, count=withheld["occurrence_count"]
            )
            self.repository.release_withheld(withheld_id, incident.incident_id)
        self._queue_reviews([incident])
        return record

    def _queue_reviews(self, incidents: Iterable[Incident]) -> None:
        if self.reviews is None:
            return
        for incident in incidents:
            if incident.risk_analysis.get("claude_review", {}).get("status") == "pending":
                self.reviews.enqueue(incident.incident_id)

    def related_activity(self, incident: Incident) -> list[RelatedEvent]:
        """Recorded activity on the incident's host, for the Claude review tools."""
        history = self._host_history({incident.events[0].host})
        return [item for item in history if item.incident_id != incident.incident_id]

    def _host_history(self, hosts: set[Optional[str]]) -> list[RelatedEvent]:
        history = []
        for host in hosts:
            for stored in self.repository.recent_incidents_on_host(host):
                title = stored.get("alert", {}).get("title")
                history.extend(
                    RelatedEvent(_restore_event(item), incident_id=stored["incident_id"], title=title)
                    for item in stored["events"]
                )
            if host:
                # Withheld alerts have no incident, but the Analyst can still correlate with them.
                history.extend(
                    RelatedEvent(_restore_event(item), title=f"{stored['event_type'].replace('_', ' ')} (held back by Sentinel)")
                    for stored in self.repository.list_withheld(host=host)
                    for item in stored["events"]
                )
        return history

    @staticmethod
    def _resolve(item: RelatedEvent, saved: dict[str, Incident]) -> RelatedEvent:
        """Name the incident for an event whose group was already saved in this collection."""
        incident = saved.get(item.group_key or "")
        if incident is None:
            return item
        return RelatedEvent(item.event, incident_id=incident.incident_id, title=incident.alert.get("title"))

    def _link_batch(self, saved: dict[str, Incident]) -> None:
        """Fill in links to incidents that were saved after the incident that refers to them."""
        for incident in saved.values():
            pending = [item for item in incident.risk_analysis.get("correlations", []) if item.get("group_key")]
            for item in pending:
                target = saved.get(item.pop("group_key"))
                if target is not None:
                    item.update(incident_id=target.incident_id, title=target.alert.get("title"))
            if pending:
                self.repository.save_incident(incident)

    def ingest_scan_result(
        self,
        result: dict[str, Any],
        *,
        host: Optional[str],
        origin: str = "on-demand",
    ) -> dict[str, Any]:
        """Open an incident for an on-demand scan; clean files and repeats open none."""
        event = result_to_event(result, host=host, origin=origin)
        response: dict[str, Any] = {"scan": result, "incident": None, "already_reported": False}
        if event is None:
            return response
        with self._lock:
            if self.repository.is_event_ingested(event.event_id):
                response["already_reported"] = True
                prior = self.repository.find_open_incident(group_key(event))
                response["incident_id"] = prior["incident_id"] if prior else None
                return response
            response["incident"], incident = self._record_group([event], self._host_history({host}))
        self._queue_reviews([incident])
        return response

    def _record_group(
        self,
        group: list[SecurityEvent],
        related: list[RelatedEvent],
        *,
        investigation: Optional[Investigation] = None,
        count: Optional[int] = None,
    ) -> tuple[dict[str, Any], Incident]:
        """Open an incident for a group, or add its events to the group's open incident.

        ``count`` is the exact number of occurrences when ``group`` is capped evidence.
        """
        count = len(group) if count is None else count
        key = group_key(group[0])
        prior = self.repository.find_open_incident(key)
        prior_events = [_restore_event(item) for item in prior["events"]] if prior else []
        prior_alert = prior["alert"] if prior else {}
        if prior:
            # Its own older evidence is not related activity.
            related = [item for item in related if item.incident_id != prior["incident_id"]]

        # Newest first: the agents treat the first event as the primary one.
        evidence = sorted(prior_events + group, key=lambda event: event.timestamp, reverse=True)
        occurrences = count + prior_alert.get("occurrence_count", len(prior_events))
        incident = self.pipeline.run(
            evidence[:MAX_STORED_EVENTS],
            approved=False,
            continues=prior,
            related=related,
            occurrences=occurrences,
        )
        if carry_over_review(prior, incident):
            self.pipeline.reassess(incident)
        elif self.reviews is not None:
            self.reviews.mark_pending(incident)
        if prior is None and self.repository.get_incident(incident.incident_id) is not None:
            # Same records replayed (dev reset): keep the earlier incident as history.
            incident.incident_id = hashlib.sha256(f"{incident.incident_id}|{incident.detected_at}".encode()).hexdigest()
            incident.alert["fingerprint"] = incident.incident_id

        if investigation is not None:
            incident.alert["investigation"] = investigation.to_dict()
            for step in investigation.steps:
                incident.record("sentinel", "investigation_check", **step)
            incident.record("sentinel", "investigation_decision", decision=investigation.decision, reason=investigation.reason, suspicion=investigation.suspicion)
        elif prior_alert.get("investigation"):
            incident.alert["investigation"] = prior_alert["investigation"]

        timestamps = [event.timestamp for event in group]
        incident.alert.update(
            occurrence_count=occurrences,
            first_seen=min(timestamps + [prior_alert.get("first_seen", min(timestamps))]),
            last_seen=max(timestamps + [prior_alert.get("last_seen", max(timestamps))]),
        )
        self.repository.save_incident(
            incident,
            ingested_event_ids=[event.event_id for event in group],
            group_key=key,
        )
        return {
            "incident_id": incident.incident_id,
            "title": incident.alert.get("title"),
            "severity": incident.events[0].severity.value,
            "new_events": count,
            "occurrence_count": occurrences,
            "merged": prior is not None,
            "verdict": incident.risk_analysis.get("verdict"),
            "priority": incident.risk_analysis.get("priority"),
            "risk_score": incident.forecast.get("forecast_score"),
            "playbook": incident.selected_playbook,
            "status": incident.action_result.get("status"),
        }, incident
