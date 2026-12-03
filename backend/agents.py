"""Multi-agent cybersecurity incident-response workflow.

The workflow follows the sequence shown in the architecture diagram:

1. Sentinel Agent: detect anomalies and normalize events.
2. Analyst Agent: enrich context, correlate, deduplicate, and triage risk.
3. Prognostic Agent: request threat intelligence and forecast the risk path.
4. Orchestrator Agent: a trained model (orchestrator_model.py) scores each
   response action; policy-checked actions wait at the human verification gate,
   then run and are validated. Human decisions train the model further.

This module uses standard-library Python only. Replace the demo adapters with
real SIEM, EDR, identity, threat-intelligence, and ticketing integrations.
"""

from __future__ import annotations

from collections import deque
from dataclasses import asdict, dataclass, field, fields
from copy import deepcopy
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Dict, Iterable, List, Optional, Protocol
import hashlib
import ipaddress
import json
import logging
import re
import threading
import time

from analyst import RelatedEvent, triage
from anomaly import detect_anomalies
from models import ActionRequest, ModelValidationError
from orchestrator_model import ResponseModel, record_feedback
from playbooks import ACT_FIRST_MIN_SCORE, ACTIONS, KNOWN_PLAYBOOKS, NAMED_PLAYBOOKS, RESPONSE_ACTIONS, build_plan, incident_risk, steps_to_actions, targets_for
from policy_engine import PolicyEngine
from security_log import SecurityLogBatch


def utc_now() -> str:
    """Return a timezone-aware UTC timestamp in ISO-8601 format."""
    return datetime.now(timezone.utc).isoformat()


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


SEVERITY_SCORE = {
    Severity.LOW: 25,
    Severity.MEDIUM: 50,
    Severity.HIGH: 75,
    Severity.CRITICAL: 95,
}


@dataclass
class SecurityEvent:
    """An event received from a SIEM, EDR, identity system, or similar source."""

    event_id: str
    timestamp: str
    source: str
    event_type: str
    user: Optional[str] = None
    host: Optional[str] = None
    source_ip: Optional[str] = None
    destination: Optional[str] = None
    message: str = ""
    severity: Severity = Severity.LOW
    metadata: Dict[str, Any] = field(default_factory=dict)
    # Probability (0-1) from an upstream detector such as the Random Forest in
    # Sentinel_Agent. None means the event was submitted without ML scoring.
    detector_score: Optional[float] = None


@dataclass
class Incident:
    """Shared state passed between agents."""

    incident_id: str
    events: List[SecurityEvent]
    detected_at: str
    anomaly_score: float = 0.0
    alert: Dict[str, Any] = field(default_factory=dict)
    asset_context: Dict[str, Any] = field(default_factory=dict)
    risk_analysis: Dict[str, Any] = field(default_factory=dict)
    threat_intel: Dict[str, Any] = field(default_factory=dict)
    forecast: Dict[str, Any] = field(default_factory=dict)
    response_options: List[Dict[str, Any]] = field(default_factory=list)
    selected_playbook: Optional[str] = None
    # The Orchestrator's plan: route, deciding score, policy-checked steps.
    response_plan: Dict[str, Any] = field(default_factory=dict)
    # Actions a reviewer rejected; re-triage never proposes them again for this incident.
    rejected_actions: List[str] = field(default_factory=list)
    # Past human decisions on matching incidents, per action: {"approved": n, "rejected": n}. A model input.
    decision_history: Dict[str, Any] = field(default_factory=dict)
    action_result: Dict[str, Any] = field(default_factory=dict)
    audit_log: List[Dict[str, Any]] = field(default_factory=list)

    def record(self, agent: str, action: str, **details: Any) -> None:
        self.audit_log.append(
            {"timestamp": utc_now(), "agent": agent, "action": action, **details}
        )


class ExternalSystems(Protocol):
    """Interface for SIEM, EDR, identity, threat-intelligence, and ticket systems."""

    def lookup_asset(self, user: Optional[str], host: Optional[str]) -> Dict[str, Any]: ...

    def lookup_ip_reputation(self, source_ip: Optional[str]) -> Dict[str, Any]: ...

    def create_ticket(self, incident: Incident) -> str: ...

    def isolate_endpoint(self, host: Optional[str]) -> Dict[str, Any]: ...

    def disable_user(self, user: Optional[str], host: Optional[str] = None) -> Dict[str, Any]: ...

    def block_ip(self, source_ip: Optional[str], host: Optional[str] = None) -> Dict[str, Any]: ...

    def quarantine_file(self, host: Optional[str], file: Optional[str]) -> Dict[str, Any]: ...

    # Reverse of each response action, used when a reviewer rejects an act-first response.
    # ``record`` is the original action's result, for what the undo needs (e.g. a file hash).
    def release_endpoint(self, host: Optional[str], record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]: ...

    def enable_user(self, user: Optional[str], host: Optional[str] = None, record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]: ...

    def unblock_ip(self, source_ip: Optional[str], host: Optional[str] = None, record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]: ...

    def restore_file(self, host: Optional[str], file: Optional[str], record: Optional[Dict[str, Any]] = None) -> Dict[str, Any]: ...


class DemoExternalSystems:
    """Safe in-memory adapter for demonstrations and unit tests.

    Response actions only return simulated results; they do not change a real
    endpoint or account.
    """

    def lookup_asset(self, user: Optional[str], host: Optional[str]) -> Dict[str, Any]:
        high_value = bool(host and re.search(r"(prod|db|domain|finance|exec)", host, re.I))
        return {
            "user": user,
            "host": host,
            "asset_owner": "demo-owner",
            "criticality": "high" if high_value else "normal",
            "department": "Engineering" if user and "eng" in user.lower() else "Unknown",
        }

    def lookup_ip_reputation(self, source_ip: Optional[str]) -> Dict[str, Any]:
        if not source_ip:
            return {"ip": None, "reputation": "unknown", "risk_score": 0}
        try:
            address = ipaddress.ip_address(source_ip)
            if address.is_private or address.is_loopback:
                return {"ip": source_ip, "reputation": "internal", "risk_score": 5}
        except ValueError:
            return {"ip": source_ip, "reputation": "invalid", "risk_score": 50}
        return {"ip": source_ip, "reputation": "unknown", "risk_score": 20}

    def create_ticket(self, incident: Incident) -> str:
        return f"DEMO-{incident.incident_id[:8].upper()}"

    def isolate_endpoint(self, host: Optional[str], **_: Any) -> Dict[str, Any]:
        return {"action": "isolate_endpoint", "target": host, "status": "simulated"}

    def disable_user(self, user: Optional[str], host: Optional[str] = None, **_: Any) -> Dict[str, Any]:
        return {"action": "disable_user", "target": user, "status": "simulated"}

    def block_ip(self, source_ip: Optional[str], host: Optional[str] = None, **_: Any) -> Dict[str, Any]:
        return {"action": "block_ip", "target": source_ip, "status": "simulated"}

    def quarantine_file(self, host: Optional[str], file: Optional[str], **_: Any) -> Dict[str, Any]:
        return {"action": "quarantine_file", "target": file, "host": host, "status": "simulated"}

    def release_endpoint(self, host: Optional[str], record: Optional[Dict[str, Any]] = None, **_: Any) -> Dict[str, Any]:
        return {"action": "release_endpoint", "target": host, "status": "simulated"}

    def enable_user(self, user: Optional[str], host: Optional[str] = None, record: Optional[Dict[str, Any]] = None, **_: Any) -> Dict[str, Any]:
        return {"action": "enable_user", "target": user, "status": "simulated"}

    def unblock_ip(self, source_ip: Optional[str], host: Optional[str] = None, record: Optional[Dict[str, Any]] = None, **_: Any) -> Dict[str, Any]:
        return {"action": "unblock_ip", "target": source_ip, "status": "simulated"}

    def restore_file(self, host: Optional[str], file: Optional[str], record: Optional[Dict[str, Any]] = None, **_: Any) -> Dict[str, Any]:
        return {"action": "restore_file", "target": file, "host": host, "status": "simulated"}


class SentinelAgent:
    """Detect anomaly, generate a normalized alert, and log the incident."""

    name = "sentinel"

    def inspect_computer(self, batch: SecurityLogBatch) -> List[SecurityEvent]:
        """Select Windows Security log findings for the existing pipeline."""
        return [
            SecurityEvent(
                event_id=finding["event_id"],
                timestamp=finding["timestamp"],
                source="windows-security-log",
                event_type=finding["event_type"],
                host=finding["host"],
                user=finding["user"],
                source_ip=finding["source_ip"],
                message=finding["message"],
                severity=Severity(finding["severity"]),
                metadata=finding,
            )
            for finding in detect_anomalies(batch)
        ]

    def detect_anomaly(self, events: Iterable[SecurityEvent]) -> Incident:
        event_list = list(events)
        if not event_list:
            raise ValueError("At least one security event is required")

        severity_score = max(self._event_signal(e) for e in event_list)
        unusual_types = {e.event_type.lower() for e in event_list}
        repetition_bonus = min(20.0, max(0, len(event_list) - 1) * 5.0)
        diversity_bonus = 10.0 if len(unusual_types) > 1 else 0.0
        anomaly_score = min(100.0, severity_score * 0.7 + repetition_bonus + diversity_bonus)

        fingerprint = hashlib.sha256(
            "|".join(sorted(e.event_id for e in event_list)).encode()
        ).hexdigest()
        incident = Incident(
            incident_id=fingerprint,
            events=event_list,
            detected_at=utc_now(),
            anomaly_score=round(anomaly_score, 2),
        )
        incident.alert = {
            "title": self._title(event_list[0]),
            "normalized_event_count": len(event_list),
            "severity": self._severity_from_score(anomaly_score).value,
            "fingerprint": fingerprint,
            "occurrence_count": len(event_list),
            "first_seen": min(e.timestamp for e in event_list),
            "last_seen": max(e.timestamp for e in event_list),
        }
        if any(e.detector_score is not None for e in event_list):
            incident.alert.update(self._detection_details(event_list))
        incident.record(self.name, "detect_anomaly", anomaly_score=incident.anomaly_score)
        incident.record(self.name, "generate_alert", alert=incident.alert)
        incident.record(self.name, "log_incident", normalized_event_count=len(event_list))
        return incident

    @staticmethod
    def _title(event: SecurityEvent) -> str:
        if event.metadata.get("sha256"):
            family = event.metadata.get("malware_family") or "unknown family"
            return f"Malware detected: {family} ({event.metadata.get('file_name') or event.metadata['sha256'][:12]})"
        return f"Potential {event.event_type} incident"

    @staticmethod
    def _event_signal(event: SecurityEvent) -> float:
        """Blend evidence-based severity with the detector's probability.

        The Random Forest is trained on weak labels and scores nearly every hit
        close to 1.0, so its probability cannot stand in for severity by itself.
        """
        severity_score = SEVERITY_SCORE[event.severity]
        if event.detector_score is None:
            return severity_score
        return 0.6 * severity_score + 0.4 * event.detector_score * 100

    @staticmethod
    def _detection_details(events: List[SecurityEvent]) -> Dict[str, Any]:
        techniques = sorted(
            {t for e in events for t in e.metadata.get("mitre_techniques", [])}
        )
        reasons = list(
            dict.fromkeys(r for e in events for r in e.metadata.get("reasons", []))
        )
        primary = events[0]
        details = {
            "summary": (
                f"Detector flagged events from "
                f"{primary.destination or primary.source} on "
                f"{primary.host or 'unknown host'}: {'; '.join(reasons) or 'model score'}."
            ),
            "detector_score": max(e.detector_score or 0.0 for e in events),
            "mitre_techniques": techniques,
            "detection_reasons": reasons,
        }
        if primary.metadata.get("sha256"):
            meta = primary.metadata
            details["malware"] = {
                key: meta.get(key)
                for key in (
                    "verdict", "malware_family", "family_probability", "family_candidates",
                    "sha256", "file_path", "file_name", "attack_tactics", "explanation",
                )
            }
            details["summary"] = f"{primary.message} {'; '.join(reasons)}."
        return details

    @staticmethod
    def _severity_from_score(score: float) -> Severity:
        if score >= 85:
            return Severity.CRITICAL
        if score >= 65:
            return Severity.HIGH
        if score >= 40:
            return Severity.MEDIUM
        return Severity.LOW


class AnalystAgent:
    """Triage a Sentinel incident: verdict, priority, evidence, and next steps.

    The rules live in analyst.py. ``related`` is other activity on the same host
    (other incidents, other events from the same collection) used for correlation.
    """

    name = "analyst"

    def __init__(self, systems: ExternalSystems):
        self.systems = systems

    def analyze(self, incident: Incident, related: Iterable[RelatedEvent] = ()) -> Incident:
        primary = incident.events[0]
        incident.asset_context = self.systems.lookup_asset(primary.user, primary.host)
        incident.record(self.name, "request_asset_context", context=incident.asset_context)

        unique_keys = {
            (event.user, event.host, event.event_type, event.source_ip)
            for event in incident.events
        }
        analysis = triage(incident, related, incident.asset_context)
        analysis["correlated_events"] = len(unique_keys)
        analysis["duplicates_removed"] = len(incident.events) - len(unique_keys)
        analysis["triaged_at"] = utc_now()
        incident.risk_analysis = analysis
        incident.record(
            self.name,
            "correlate_and_deduplicate",
            correlations=len(analysis["correlations"]),
            duplicates_removed=analysis["duplicates_removed"],
        )
        incident.record(
            self.name,
            "analyze_risk_impact",
            verdict=analysis["verdict"],
            priority=analysis["priority"],
            risk_score=analysis["risk_score"],
        )
        return incident


class PrognosticAgent:
    """Check threat intelligence and forecast likely risk paths."""

    name = "prognostic"

    def __init__(self, systems: ExternalSystems):
        self.systems = systems

    def forecast_risk(self, incident: Incident) -> Incident:
        source_ip = incident.events[0].source_ip
        incident.threat_intel = self.systems.lookup_ip_reputation(source_ip)
        threat_score = float(incident.threat_intel.get("risk_score", 0))
        base_score = float(incident.risk_analysis.get("risk_score", incident.anomaly_score))
        forecast_score = min(100.0, base_score * 0.7 + threat_score * 0.3)
        path = ["credential misuse", "lateral movement", "data access"]
        if forecast_score < 50:
            path = ["contained anomaly"]
        # A classified malware family brings the ATT&CK tactics its samples typically show.
        tactics = incident.events[0].metadata.get("attack_tactics")
        if tactics:
            path = list(tactics)
        incident.forecast = {
            "forecast_score": round(forecast_score, 2),
            "risk_path": path,
            "confidence": round(min(0.99, 0.55 + len(incident.events) * 0.05), 2),
        }
        incident.record(self.name, "request_threat_intel", threat_intel=incident.threat_intel)
        incident.record(self.name, "forecast_risk_path", forecast=incident.forecast)
        return incident


_AUTO = object()


class OrchestratorAgent:
    """Evaluate response actions with a trained model and start the approved ones.

    ``response_model`` (orchestrator_model.py) scores every response action. The
    PolicyEngine checks each step when it is proposed and again before it runs,
    and the human verification gate approves or rejects the plan. Every human
    decision is also a training example: approved plans are reinforced, rejected
    actions are suppressed, and a rejected incident goes back for re-triage.
    """

    name = "orchestrator"
    OK_STATUSES = {"simulated", "success", "succeeded", "completed", "isolated", "disabled", "blocked", "quarantined",
                   "released", "enabled", "unblocked", "restored"}
    # The undo for each response action, used when a reviewer rejects an act-first response.
    REVERTS = {"isolate_endpoint": "release_endpoint", "disable_user": "enable_user", "block_ip": "unblock_ip", "quarantine_file": "restore_file"}

    def __init__(
        self,
        systems: ExternalSystems,
        require_approval: bool = True,
        policy: Optional[PolicyEngine] = None,
        response_model: Any = _AUTO,
        learn_from_decisions: bool = True,
        prognostic_observer: Any = None,
    ):
        self.systems = systems
        self.require_approval = require_approval
        self.policy = policy or PolicyEngine()
        self.model: Optional[ResponseModel] = ResponseModel.load() if response_model is _AUTO else response_model
        self.learn_from_decisions = learn_from_decisions
        self.prognostic_observer = prognostic_observer
        # Looks up past human decisions on matching incidents; the API sets it to IncidentRepository.decision_history.
        self.decision_history: Optional[Any] = None
        # Kill switch and hourly cap for the act-first tier; the API restores the switch from the database.
        self.act_first_enabled = True
        self.act_first_max_per_hour = 10
        # Which actions may act first; the backend starts with quarantine only and widens one action at a time.
        self.act_first_actions = set(ACTIONS)
        # Minutes a reviewer has to verify an act-first action before the incident is escalated.
        self.verify_deadline_minutes = 60
        self._act_first_times: deque = deque()
        self._act_first_lock = threading.Lock()

    def _notify_prognostic_observer(self, incident: Incident) -> None:
        try:
            observer = self.prognostic_observer
            if observer is None:
                return
            if incident.risk_analysis.get("verdict") == "benign":
                observer.skip_benign(incident.incident_id)
                return
            # No Incident, systems, repository or plan reference crosses the
            # boundary. The observer only receives this detached JSON snapshot.
            observer.submit(deepcopy(incident_to_dict(incident)))
        except Exception:
            try:
                self.prognostic_observer.record_failure("observer_submission_failed")
            except Exception:
                pass  # Observer diagnostics cannot replace a legacy result.

    def create_risk_report(self, incident: Incident) -> Incident:
        ticket_id = incident.alert.get("ticket_id") or self.systems.create_ticket(incident)
        incident.alert["ticket_id"] = ticket_id
        incident.record(self.name, "send_risk_report", ticket_id=ticket_id)
        return incident

    def evaluate_and_respond(
        self, incident: Incident, approved: bool = False
    ) -> Incident:
        scores = features = None
        if self.decision_history is not None:
            try:
                incident.decision_history = self.decision_history(incident)
            except Exception:  # history is an extra input; never block a plan on it
                logging.getLogger(__name__).exception("Decision history lookup failed")
                incident.decision_history = {}
        if self.model is not None:
            try:
                features = self.model.features(incident)
                scores = self.model.score(incident)
            except Exception:  # never leave an incident without a plan
                logging.getLogger(__name__).exception("Orchestrator model failed; using rule thresholds")
                scores = features = None
        plan = build_plan(
            incident, self.policy, scores,
            self.model.thresholds if scores is not None else None,
            self.model.info if scores is not None else None,
            excluded=incident.rejected_actions,
        )
        if features is not None:
            plan["features"] = features
        incident.response_options = plan.pop("options")
        incident.response_plan = plan
        incident.selected_playbook = plan["playbook"]
        incident.record(
            self.name,
            "evaluate_response_options",
            decided_by=plan["decided_by"],
            selected_playbook=incident.selected_playbook,
            scores={option["action"]: option["probability"] for option in incident.response_options},
            steps=[step["action"] for step in plan["steps"]],
            dropped_steps=[{"action": s["action"], "reason": s["policy"]["reason"]} for s in plan["dropped_steps"]],
        )

        if self.require_approval and not approved:
            carried = {key: incident.action_result[key] for key in CARRIED_RESULT_KEYS if incident.action_result.get(key)}
            executed = list(carried.pop("executed_first", []))
            # Act-first tier: run qualifying steps now; a reviewer then verifies them or rejects and reverts them.
            done = _carried_out(executed)
            first = [step for step in plan["steps"] if step.get("act_first") and (step["action"], str(step["target"])) not in done]
            first = self._gate_act_first(first)
            if first:
                results = self._run_steps(incident, first, float(plan.get("risk_score", 0)), act_first=True)
                executed += results
                incident.record(self.name, "act_first_response", actions=results)
            incident.action_result = {"status": "approval_required", "playbook": incident.selected_playbook, **carried}
            if executed:
                incident.action_result["executed_first"] = executed
                if any(item.get("validated") for item in executed) and "verify_by" not in incident.action_result:
                    deadline = datetime.now(timezone.utc) + timedelta(minutes=self.verify_deadline_minutes)
                    incident.action_result["verify_by"] = deadline.isoformat()
            incident.record(self.name, "pause_for_approval")
            self._notify_prognostic_observer(incident)
            return incident

        result = self._execute_plan(incident)
        self._notify_prognostic_observer(result)
        return result

    def review_response(
        self, incident: Incident, decision: str, reviewer: str, reason: str
    ) -> Incident:
        """Human verification gate: run the stored plan, or reject it for re-triage."""
        if incident.action_result.get("status") != "approval_required":
            raise ValueError("This incident is no longer awaiting approval")
        if decision not in {"approve", "deny"}:
            raise ValueError("decision must be approve or deny")
        if not reviewer.strip() or not reason.strip():
            raise ValueError("reviewer and reason are required")
        approval = {
            "decision": decision,
            "reviewer": reviewer.strip(),
            "reason": reason.strip(),
            "decided_at": utc_now(),
        }
        decided = [
            {"action": step["action"], "target": step.get("target")}
            for step in (incident.response_plan or {}).get("steps", []) if step["action"] in ACTIONS
        ]
        incident.record(
            "human", "response_decision", **approval, playbook=incident.selected_playbook,
            rule=incident.risk_analysis.get("rule"), decided_actions=decided,
        )
        if decision == "deny":
            reverted = self.revert_executed(incident, approval["reviewer"])
            incident.action_result = {
                "status": "denied", "actions": [], "playbook": incident.selected_playbook,
                "feedback": "returned_for_retriage",
            }
            if reverted:
                incident.action_result["reverted"] = reverted
            incident.record(self.name, "feedback_for_retriage", reason=approval["reason"])
        else:
            self._execute_plan(incident, approver=approval["reviewer"])
        incident.action_result["approval"] = approval
        self._learn(incident, approval)
        return incident

    def _learn(self, incident: Incident, approval: Dict[str, Any]) -> None:
        """Approve: the plan was right for every action. Deny: the proposed actions were wrong."""
        plan = incident.response_plan or {}
        features = plan.get("features")
        if not features:
            return
        proposed = set(steps_to_actions(plan.get("steps", [])))
        if approval["decision"] == "approve":
            labels = {action: int(action in proposed) for action in ACTIONS}
        elif proposed:
            labels = {action: 0 for action in proposed}
        else:
            return  # a rejected "monitor only" plan says more was needed, not which action
        record_feedback(features, labels, {**approval, "incident_id": incident.incident_id, "playbook": incident.selected_playbook})
        if self.model is not None and self.learn_from_decisions:
            try:
                self.model.learn(features, labels)
            except Exception:
                logging.getLogger(__name__).exception("Orchestrator online update failed")
                return
        incident.record(self.name, "learn_from_decision", labels=labels)

    def _execute_plan(self, incident: Incident, approver: Optional[str] = None) -> Incident:
        """Run exactly the reviewed steps, re-checking policy, then validate each result."""
        if incident.selected_playbook not in KNOWN_PLAYBOOKS:
            raise ValueError("Unknown response playbook")
        plan = incident.response_plan or self._legacy_plan(incident)
        named = {name: set(actions) for actions, (name, _) in NAMED_PLAYBOOKS.items()}
        planned = set(steps_to_actions(plan.get("steps", [])))
        if incident.selected_playbook in named and planned != named[incident.selected_playbook]:
            raise ValueError("The stored plan does not match its playbook; re-run the Orchestrator")
        risk = float(plan.get("risk_score", 0))
        # Act-first actions already in effect are kept (approval verifies them) and are not run twice.
        first = [item for item in incident.action_result.get("executed_first", []) if item.get("validated")]
        done = _carried_out(first)
        remaining = [step for step in plan.get("steps", []) if (step["action"], str(step.get("target"))) not in done]
        actions = first + self._run_steps(incident, remaining, risk, approver)

        if not actions or all(a["validated"] for a in actions):
            status = "executed"
        elif all(a["status"] == "blocked_by_policy" for a in actions):
            status = "blocked_by_policy"
        else:
            status = "action_failed"
        incident.action_result = {"status": status, "actions": actions, "playbook": incident.selected_playbook, "executed_at": utc_now()}
        incident.record(self.name, "initiate_response", actions=actions)
        incident.record(
            self.name, "confirm_action", status=status,
            failed=[a["action"] for a in actions if not a["validated"]],
        )
        return incident

    def _run_steps(
        self, incident: Incident, steps: List[Dict[str, Any]], risk: float,
        approver: Optional[str] = None, act_first: bool = False,
    ) -> List[Dict[str, Any]]:
        """Policy-check, run and validate each response step."""
        actions = []
        for step in steps:
            if step["action"] not in RESPONSE_ACTIONS:
                continue
            try:
                request = ActionRequest(
                    action=step["action"], incident_id=incident.incident_id, target=step["target"],
                    risk_score=min(100.0, risk), confidence=min(100.0, float(step.get("probability") or 1.0) * 100),
                    approved_by=approver,
                )
                decision = self.policy.approve(request, approver) if approver else self.policy.evaluate(request)
                # Act-first steps run before review by design; every other policy check still applies.
                needs_approval = decision.requires_approval and self.require_approval and not act_first
                blocked = not decision.allowed or needs_approval
                reason = decision.reason
            except ModelValidationError as exc:
                blocked, reason = True, str(exc)
            if blocked:
                actions.append({"action": step["action"], "target": step["target"], "status": "blocked_by_policy", "reason": reason, "validated": False})
                continue
            result = self._run(step, incident)
            result["validated"] = self._validate(step, result)
            if act_first:
                result.update(act_first=True, executed_at=utc_now())
            actions.append(result)
        return actions

    def _gate_act_first(self, steps: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Kill switch and hourly cap: a step held back here waits for approval like any other."""
        allowed = []
        with self._act_first_lock:
            now = time.monotonic()
            while self._act_first_times and now - self._act_first_times[0] > 3600:
                self._act_first_times.popleft()
            for step in steps:
                if not self.act_first_enabled:
                    reason = "waits for approval: act-first is switched off"
                elif step["action"] not in self.act_first_actions:
                    reason = f"waits for approval: act-first is not turned on for {RESPONSE_ACTIONS[step['action']].title.lower()} yet"
                elif len(self._act_first_times) >= self.act_first_max_per_hour:
                    reason = f"waits for approval: the limit of {self.act_first_max_per_hour} act-first actions per hour was reached"
                else:
                    self._act_first_times.append(now)
                    allowed.append(step)
                    continue
                step.update(act_first=False, act_first_held=True, act_first_reason=reason)
        return allowed

    def act_first_status(self) -> Dict[str, Any]:
        with self._act_first_lock:
            now = time.monotonic()
            used = sum(1 for moment in self._act_first_times if now - moment <= 3600)
        return {
            "enabled": self.act_first_enabled,
            "max_per_hour": self.act_first_max_per_hour,
            "actions": [action for action in ACTIONS if action in self.act_first_actions],
            "levels": dict(ACT_FIRST_MIN_SCORE),
            "titles": {action: RESPONSE_ACTIONS[action].title for action in ACTIONS},
            "verify_deadline_minutes": self.verify_deadline_minutes,
            "used_last_hour": used,
            "protected_hosts": sorted(self.policy.config.protected_hosts),
            "protected_accounts": sorted(self.policy.config.protected_accounts),
        }

    def revert_executed(self, incident: Incident, by: str) -> List[Dict[str, Any]]:
        """Undo every act-first action still in effect, confirming each undo like a response action."""
        live = [item for item in incident.action_result.pop("executed_first", []) if item.get("validated")]
        results = []
        for item in live:
            action, target = item["action"], item["target"]
            undo = self.REVERTS[action]
            entry = {"action": action, "target": target, "undo": undo}
            try:
                method = getattr(self.systems, undo)
                host = incident.events[0].host
                if action == "quarantine_file":
                    raw = dict(method(host, target, record=item))
                elif action == "isolate_endpoint":
                    raw = dict(method(target, record=item))
                else:
                    raw = dict(method(target, host=host, record=item))
                done = str(raw.get("status", "")).lower() in self.OK_STATUSES and str(raw.get("target")) == str(target)
                entry["status"] = "reverted" if done else "revert_failed"
            except Exception as exc:  # a failed undo must be visible so a person can fix it by hand
                entry.update(status="revert_failed", error=str(exc))
            entry.update(validated=entry["status"] == "reverted", reverted_at=utc_now())
            results.append(entry)
        if results:
            incident.record(self.name, "revert_response", by=by, actions=results)
        return results

    def _run(self, step: Dict[str, Any], incident: Incident) -> Dict[str, Any]:
        action, target = step["action"], step["target"]
        calls = {
            "isolate_endpoint": lambda: self.systems.isolate_endpoint(target),
            "disable_user": lambda: self.systems.disable_user(target, host=incident.events[0].host),
            "block_ip": lambda: self.systems.block_ip(target, host=incident.events[0].host),
            "quarantine_file": lambda: self.systems.quarantine_file(incident.events[0].host, target),
        }
        try:
            # A connector's failure report may not name the action; every result does from here on.
            return {"action": action, "target": target, **dict(calls[action]())}
        except AttributeError:
            return {"action": action, "target": target, "status": "unsupported"}
        except Exception as exc:  # report a failed integration instead of losing the other steps
            return {"action": action, "target": target, "status": "failed", "error": str(exc)}

    def _validate(self, step: Dict[str, Any], result: Dict[str, Any]) -> bool:
        return str(result.get("status", "")).lower() in self.OK_STATUSES and str(result.get("target")) == str(step["target"])

    @staticmethod
    def _legacy_plan(incident: Incident) -> Dict[str, Any]:
        """Incidents stored before the trained Orchestrator only carry a playbook name."""
        targets = targets_for(incident)
        actions = {
            "contain_endpoint": ["isolate_endpoint"],
            "contain_and_disable_user": ["isolate_endpoint", "disable_user"],
        }.get(incident.selected_playbook, [])
        return {
            "risk_score": incident_risk(incident),
            "steps": [
                {"action": action, "target": targets[RESPONSE_ACTIONS[action].target] or "unknown", "probability": 1.0}
                for action in actions
            ],
        }


class SecurityOperationsPipeline:
    """Run the complete diagram workflow from events to a response decision."""

    def __init__(
        self,
        systems: Optional[ExternalSystems] = None,
        require_approval: bool = True,
        response_model: Any = _AUTO,
    ):
        systems = systems or DemoExternalSystems()
        self.sentinel = SentinelAgent()
        self.analyst = AnalystAgent(systems)
        self.prognostic = PrognosticAgent(systems)
        self.orchestrator = OrchestratorAgent(systems, require_approval=require_approval, response_model=response_model)

    def run(
        self,
        events: Iterable[SecurityEvent],
        approved: bool = False,
        continues: Optional[Dict[str, Any]] = None,
        related: Iterable[RelatedEvent] = (),
        occurrences: Optional[int] = None,
    ) -> Incident:
        """Run the workflow; ``continues`` is a stored incident to re-assess in place.

        ``related`` is other activity on the host that the Analyst correlates with.
        ``occurrences`` is the exact repeat count when ``events`` is capped evidence.
        """
        incident = self.sentinel.detect_anomaly(events)
        if occurrences:
            incident.alert["occurrence_count"] = occurrences
        if continues:
            incident.incident_id = continues["incident_id"]
            incident.detected_at = continues["detected_at"]
            incident.alert["fingerprint"] = continues["incident_id"]
            incident.alert["ticket_id"] = continues.get("alert", {}).get("ticket_id")
            incident.audit_log = continues.get("audit_log", []) + incident.audit_log
            incident.rejected_actions = list(continues.get("rejected_actions", []))
            for key in CARRIED_RESULT_KEYS:
                if key in continues.get("action_result", {}):
                    incident.action_result[key] = continues["action_result"][key]
        self.analyst.analyze(incident, related)
        return self.reassess(incident, approved=approved)

    def review_response(
        self,
        incident: Incident,
        decision: str,
        reviewer: str,
        reason: str,
        related: Iterable[RelatedEvent] = (),
    ) -> Incident:
        """Human verification gate. Approve runs the plan; deny re-triages the incident.

        A denial records the decision and teaches the model, then the Analyst
        re-triages, the forecast is redone, and the Orchestrator proposes a new plan
        that leaves out every action rejected so far. It waits for a new decision.
        """
        proposed = steps_to_actions((incident.response_plan or {}).get("steps", []))
        rounds = int(incident.action_result.get("retriage", {}).get("round", 0)) + 1
        self.orchestrator.review_response(incident, decision, reviewer, reason)
        if decision != "deny":
            return incident
        denial = incident.action_result
        incident.rejected_actions = sorted(set(incident.rejected_actions) | set(proposed))
        self.analyst.analyze(incident, related)
        self.reassess(incident)
        incident.action_result["retriage"] = {
            "round": rounds,
            "rejected_playbook": denial.get("playbook"),
            "rejected_actions": incident.rejected_actions,
            "approval": denial["approval"],
            "reverted": denial.get("reverted", []),
        }
        incident.record(
            self.orchestrator.name, "retriage_after_rejection",
            round=rounds, rejected_actions=incident.rejected_actions, new_playbook=incident.selected_playbook,
        )
        if incident.risk_analysis.get("verdict") == "benign":
            self.resolve_benign(incident, f"Re-triage found this benign after {denial['approval']['reviewer']} rejected the response: {denial['approval']['reason']}")
        return incident

    def resolve_benign(self, incident: Incident, note: str) -> Incident:
        """Resolve as benign; an act-first action still in effect is reverted first."""
        reverted = self.orchestrator.revert_executed(incident, "analyst")
        resolve_as_benign(incident, note)
        if reverted:
            incident.action_result["reverted"] = reverted
        return incident


    def reassess(self, incident: Incident, approved: bool = False) -> Incident:
        """Run the agents after the Analyst, e.g. after a Claude review changed the triage."""
        self.prognostic.forecast_risk(incident)
        self.orchestrator.create_risk_report(incident)
        self.orchestrator.evaluate_and_respond(incident, approved=approved)
        return incident


# Parts of a pending incident's result that survive re-planning (repeats, Claude reviews, re-triage).
CARRIED_RESULT_KEYS = ("retriage", "executed_first", "verify_by", "verification")


def _carried_out(actions: Iterable[Dict[str, Any]]) -> set:
    """(action, target) pairs that already ran and were confirmed."""
    return {(item["action"], str(item["target"])) for item in actions if item.get("validated")}


def resolve_as_benign(incident: Incident, note: str) -> Incident:
    """Close an incident that needs no response, with the same fields as an analyst's resolve."""
    previous = incident.action_result.get("status", "open")
    resolved_at = utc_now()
    incident.action_result = {
        **incident.action_result, "status": "resolved", "previous_status": previous,
        "resolved_at": resolved_at, "resolution_note": note, "auto_resolved": True,
    }
    incident.record("analyst", "resolve_incident", previous_status=previous, note=note)
    return incident


def incident_to_dict(incident: Incident) -> Dict[str, Any]:
    """Serialize an incident for an API, log sink, or dashboard."""
    result = asdict(incident)
    result["events"] = [asdict(event) for event in incident.events]
    for event in result["events"]:
        event["severity"] = event["severity"].value
    return result


def incident_from_dict(data: Dict[str, Any]) -> Incident:
    """Rebuild an Incident from ``incident_to_dict`` output (e.g. a stored payload)."""
    names = {item.name for item in fields(Incident)}
    events = [SecurityEvent(**{**event, "severity": Severity(event["severity"])}) for event in data["events"]]
    return Incident(**{**{key: value for key, value in data.items() if key in names}, "events": events})


def demo() -> None:
    """Run a harmless demonstration of the workflow."""
    events = [
        SecurityEvent(
            event_id="evt-001",
            timestamp=utc_now(),
            source="demo-siem",
            event_type="suspicious_login",
            user="eng-user@example.com",
            host="prod-db-01",
            source_ip="203.0.113.42",
            destination="database",
            message="Repeated login failures followed by a successful login",
            severity=Severity.HIGH,
        ),
        SecurityEvent(
            event_id="evt-002",
            timestamp=utc_now(),
            source="demo-edr",
            event_type="process_execution",
            user="eng-user@example.com",
            host="prod-db-01",
            source_ip="203.0.113.42",
            message="Unusual process launched after login",
            severity=Severity.HIGH,
        ),
    ]
    incident = SecurityOperationsPipeline(require_approval=True).run(events)
    print(json.dumps(incident_to_dict(incident), indent=2))


if __name__ == "__main__":
    demo()
