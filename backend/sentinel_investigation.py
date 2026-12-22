"""Sentinel's investigation loop: gather evidence on an alert, then decide what to do with it.

Sentinel starts from how suspicious the alert looks by itself, as a probability that it
is part of an attack. It then repeats:

1. For every check it could still run, work out how much the result is expected to
   reduce its uncertainty, per unit of cost.
2. Run the best one and update the probability (Bayes' rule).
3. Stop when it is sure enough, out of budget, or no check would tell it much.

It ends by opening an incident, watching the alert, or dismissing it. Watched and
dismissed alerts are stored, listed on the dashboard, and can be opened by an analyst.

Limits, enforced in ``decide``:

* Critical events, audit policy changes, high-risk event types, malware, known-exploited-vulnerability
  matches, launches the Random Forest flags and patterns an analyst has called a real
  threat always open an incident, whatever the checks say.
* Other high-severity alerts open too, unless a check shows that they are normal: finding
  nothing bad is not enough.
* Checks only read. None changes a file, an account or a computer.

The starting probabilities and the likelihoods in CHECKS are judgement, not trained: no
data set here labels single alerts as attack or normal. They were checked by replaying
attack and production recordings; see the README.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from datetime import timedelta
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

from analyst import COMMAND_INDICATORS, parse_time
from sentinel_learning import MIN_LABELS, PROTECTED_EVENT_TYPES, may_lower, score_labels

OPEN, WATCH, DISMISS = "open", "watch", "dismiss"
OPEN_AT = 0.6
DISMISS_AT = 0.05
BUDGET = 8.0
# Below this expected gain (bits), another check is not worth running.
MIN_GAIN = 0.01

NEARBY = timedelta(minutes=30)
PAST_DAY = timedelta(hours=24)
BASELINE_DAYS = 3
FAILED_LOGON_BURST = 10

MODEL_FLAGGED = "random-forest decision boundary"
# Turning auditing off hides what follows, like clearing the log does.
AUDIT_POLICY_CHANGED = 4719
# Logs cleared, audit policy, accounts and groups changed, services and tasks installed.
SIGNIFICANT_EVENT_IDS = {104, 1102, 4697, 4698, AUDIT_POLICY_CHANGED, 4720, 4728, 4732, 4756, 7045}
PROCESS_RE = re.compile(r"^[ \t]*(?:Process Name|New Process Name|Application Name|Image|SourceImage):[ \t]*(\S[^\r\n]*)", re.M)
# For access events, what was accessed is part of what makes one normal.
OBJECT_EVENT_IDS = {4656, 4661, 4663, 5145}
OBJECT_RE = re.compile(r"^[ \t]*(?:Object Name|Relative Target Name):[ \t]*(\S[^\r\n]*)", re.M)
COMMAND_RE = re.compile(r"^[ \t]*(?:Process Command Line|CommandLine):[ \t]*(\S[^\r\n]*)|<(?:Command|Arguments)>([^<]+)</", re.M)
# Indicator points (analyst.COMMAND_INDICATORS) from which one command counts as attacker tooling.
TOOLING_POINTS = 25
SERVICE_FILE_RE = re.compile(r"(?:New Process Name|Service File Name|Image):[ \t]*([^\r\n]+)|<Command>([^<]+)</Command>", re.I)
# Local drives only: a log entry must not make the scanner fetch a file from another computer.
LOCAL_EXE_RE = re.compile(r'^"?([a-z]:\\[^"<>|*?]+?\.(?:exe|dll|sys|scr))\b', re.I)


@dataclass(frozen=True)
class Check:
    name: str
    question: str
    cost: float
    # outcome -> (probability if it is an attack, probability if it is normal)
    outcomes: Mapping[str, tuple[float, float]]


CHECKS = (
    Check("command_line", "Does a command line look like attacker tooling?", 0.5,
          {"tooling": (0.35, 0.005), "unusual": (0.10, 0.035), "ordinary": (0.55, 0.96)}),
    Check("nearby_activity", "Did anything serious happen on this computer within 30 minutes?", 1,
          {"serious": (0.60, 0.10), "quiet": (0.40, 0.90)}),
    Check("past_day", "Did anything serious happen on this computer within a day?", 2,
          {"serious": (0.50, 0.20), "quiet": (0.50, 0.80)}),
    Check("host_baseline", "Is this normal for this computer?", 1,
          {"new": (0.60, 0.15), "occasional": (0.25, 0.25), "routine": (0.15, 0.60)}),
    Check("past_decisions", "What did analysts decide about this alert before?", 0.5,
          {"false_alarm": (0.10, 0.60), "mixed": (0.90, 0.40)}),
    Check("account_elsewhere", "Is this account involved in something serious on another computer?", 2,
          {"serious": (0.30, 0.03), "quiet": (0.70, 0.97)}),
    Check("ip_reputation", "Is the source address known to be bad?", 1,
          {"bad": (0.30, 0.01), "not_known_bad": (0.70, 0.99)}),
    Check("file_scan", "Does the malware scanner flag the program involved?", 2,
          {"malicious": (0.45, 0.005), "suspicious": (0.15, 0.025), "clean": (0.40, 0.97)}),
)


@dataclass
class Evidence:
    """What the checks may look at. Callables run only if their check is chosen."""

    related: Sequence[Any] = ()  # RelatedEvent on the same host
    labels: Sequence[Mapping[str, Any]] = ()
    # Earlier days each of these items was seen, and how many days of history the host has.
    baseline: Callable[[list[str]], tuple[list[int], int]] = lambda items: ([], 0)
    account_activity: Callable[[str], Iterable[Any]] = lambda user: ()  # events on other hosts
    ip_reputation: Callable[[str], Mapping[str, Any]] = lambda ip: {}
    # None when the file is not on this computer.
    scan_file: Optional[Callable[[str], Mapping[str, Any]]] = None


@dataclass
class Investigation:
    decision: str
    suspicion: float
    starting_suspicion: float
    reason: str
    steps: list[dict[str, Any]] = field(default_factory=list)
    # Scan results that deserve their own malware incident.
    scans: list[Mapping[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "decision": self.decision, "suspicion": self.suspicion, "starting_suspicion": self.starting_suspicion,
            "reason": self.reason, "steps": self.steps,
        }


def _meta(event: Any) -> Mapping[str, Any]:
    return event.metadata or {}


def model_flagged(event: Any) -> bool:
    return MODEL_FLAGGED in (_meta(event).get("reasons") or [])


def is_serious(event: Any) -> bool:
    """Strong evidence of an attack by itself, and so evidence about its neighbours."""
    meta = _meta(event)
    return bool(
        event.severity.value == "critical" or meta.get("sha256") or meta.get("cisa_matches") or model_flagged(event)
        or meta.get("windows_event_id") in SIGNIFICANT_EVENT_IDS and meta.get("log_name") in {"Security", "System"}
    )


def serious_events(events: Iterable[Any]) -> list[Any]:
    events = list(events)
    failed = [event for event in events if event.event_type == "failed_logon"]
    return [event for event in events if is_serious(event)] + (failed if len(failed) >= FAILED_LOGON_BURST else [])


def baseline_item(event: Any) -> str:
    """What has to recur for an alert to count as normal: same event, account and program."""
    meta = _meta(event)
    program = PROCESS_RE.search(event.message or "")
    name = program.group(1).strip().rsplit("\\", 1)[-1].lower() if program else ""
    target = OBJECT_RE.search(event.message or "") if meta.get("windows_event_id") in OBJECT_EVENT_IDS else None
    # Numbers are dropped so that process IDs and dated file names still match.
    accessed = re.sub(r"\d+", "#", target.group(1).strip().lower()) if target else ""
    return "|".join(str(part) for part in (meta.get("log_name"), meta.get("windows_event_id"), event.user, name, accessed))


def command_lines(event: Any) -> list[str]:
    return [(match.group(1) or match.group(2)).strip() for match in COMMAND_RE.finditer(event.message or "")]


def program_path(event: Any) -> Optional[str]:
    for match in SERVICE_FILE_RE.finditer(event.message or ""):
        path = LOCAL_EXE_RE.match((match.group(1) or match.group(2) or "").strip())
        if path:
            return path.group(1)
    return None


def must_open(events: Sequence[Any], labels: Iterable[Mapping[str, Any]], high_risk_ids: Iterable[int]) -> Optional[str]:
    """Why this alert has to reach a person, or None if Sentinel may decide."""
    high_risk = set(high_risk_ids)
    if not may_lower(events) or any(event.event_type in PROTECTED_EVENT_TYPES for event in events):
        return "critical events always go to a person"
    if any(_meta(event).get("windows_event_id") == AUDIT_POLICY_CHANGED and _meta(event).get("log_name") == "Security" for event in events):
        return "a change to what Windows records always goes to a person"
    if any(_meta(event).get("sha256") for event in events):
        return "malware detections always go to a person"
    if any(model_flagged(event) for event in events):
        return "the Random Forest found the program launch similar to recorded attacks"
    if any(event.severity.value == "high" and _meta(event).get("windows_event_id") in high_risk for event in events):
        return "this event type is high-risk, so it always goes to a person"
    if score_labels(labels)["real_threats"]:
        return "an analyst has called this alert a real threat before"
    return None


def starting_suspicion(events: Sequence[Any], high_risk_ids: Iterable[int]) -> float:
    high_risk = set(high_risk_ids)

    def one(event: Any) -> float:
        severity = event.severity.value
        if severity == "critical" or _meta(event).get("sha256") or model_flagged(event):
            return 0.85
        if severity == "high":
            return 0.5 if _meta(event).get("windows_event_id") in high_risk else 0.35
        return 0.25 if severity == "medium" else 0.1

    return max(one(event) for event in events)


def entropy(p: float) -> float:
    return 0.0 if p <= 0 or p >= 1 else -(p * math.log2(p) + (1 - p) * math.log2(1 - p))


def update(p: float, likelihoods: tuple[float, float]) -> float:
    attack, normal = p * likelihoods[0], (1 - p) * likelihoods[1]
    return attack / (attack + normal)


def expected_gain(p: float, check: Check) -> float:
    """Bits of uncertainty the check is expected to remove."""
    remaining = sum(
        (p * attack + (1 - p) * normal) * entropy(update(p, (attack, normal)))
        for attack, normal in check.outcomes.values()
    )
    return entropy(p) - remaining


class Investigator:
    """Runs the loop for one alert (a group of repeats of one event)."""

    def __init__(self, events: Sequence[Any], evidence: Evidence, high_risk_ids: Iterable[int]):
        self.events = list(events)
        self.evidence = evidence
        self.high_risk_ids = set(high_risk_ids)
        self.primary = self.events[0]
        times = [moment for moment in (parse_time(event.timestamp) for event in self.events) if moment]
        self.first, self.last = (min(times), max(times)) if times else (None, None)
        self.scans: list[Mapping[str, Any]] = []

    # Checks. Each returns (outcome, what it found); outcome None means it learned nothing.

    def _within(self, events: Iterable[Any], window: timedelta) -> list[Any]:
        if self.first is None:
            return []
        low, high = self.first - window, self.last + window
        return [event for event in events if (moment := parse_time(event.timestamp)) and low <= moment <= high]

    @staticmethod
    def _describe(events: Sequence[Any]) -> str:
        kinds = list(dict.fromkeys(event.event_type.replace("_", " ") for event in events))
        return ", ".join(kinds[:4]) + (f" and {len(kinds) - 4} more" if len(kinds) > 4 else "")

    def _activity(self, window: timedelta, label: str) -> tuple[Optional[str], str]:
        if self.first is None:
            return None, "The alert has no usable time, so other activity cannot be compared with it."
        found = serious_events(self._within((item.event for item in self.evidence.related), window))
        if found:
            return "serious", f"Found within {label}: {self._describe(found)}."
        return "quiet", f"Nothing serious within {label}."

    def command_line(self) -> tuple[Optional[str], str]:
        worst: tuple[float, list[str]] = (0, [])
        for command in dict.fromkeys(line for event in self.events for line in command_lines(event)):
            hits = [item for item in COMMAND_INDICATORS if item.pattern.search(command)]
            worst = max(worst, (sum(item.points for item in hits), [item.text for item in hits]), key=lambda item: item[0])
        points, texts = worst
        if not points:
            return "ordinary", "No command line shows signs of attacker tooling."
        return ("tooling" if points >= TOOLING_POINTS else "unusual"), f"Found: {'; '.join(texts)}."

    def nearby_activity(self) -> tuple[Optional[str], str]:
        return self._activity(NEARBY, "30 minutes")

    def past_day(self) -> tuple[Optional[str], str]:
        return self._activity(PAST_DAY, "a day")

    def host_baseline(self) -> tuple[Optional[str], str]:
        items = list(dict.fromkeys(baseline_item(event) for event in self.events))
        days, history = self.evidence.baseline(items)
        if history < BASELINE_DAYS:
            return None, f"Only {history} earlier day(s) of history for this computer; {BASELINE_DAYS} are needed."
        if min(days) == 0:
            return "new", "This event, account and program have not been seen together on this computer before."
        if min(days) >= BASELINE_DAYS:
            return "routine", f"Seen on at least {min(days)} earlier days, with the same account and program."
        return "occasional", "Seen on this computer before, but not often enough to call it normal."

    def past_decisions(self) -> tuple[Optional[str], str]:
        learned = score_labels(self.evidence.labels)
        decisions = learned["false_alarms"] + learned["real_threats"]
        if learned["false_alarms"] >= MIN_LABELS and not learned["real_threats"]:
            return "false_alarm", f"Analysts closed it as a false alarm {learned['false_alarms']} times."
        return None, f"{decisions} earlier decision(s), too few to learn from."

    def account_elsewhere(self) -> tuple[Optional[str], str]:
        found = serious_events(self._within(self.evidence.account_activity(self.primary.user), PAST_DAY))
        if found:
            hosts = sorted({str(event.host) for event in found})
            return "serious", f"The account is involved in {self._describe(found)} on {', '.join(hosts[:3])}."
        return "quiet", "Nothing serious involving this account on other computers."

    def ip_reputation(self) -> tuple[Optional[str], str]:
        result = self.evidence.ip_reputation(self.primary.source_ip) or {}
        score = float(result.get("risk_score") or 0)
        text = f"{self.primary.source_ip} is rated {result.get('reputation', 'unknown')} ({score:.0f} out of 100)."
        return ("bad" if score >= 70 else "not_known_bad"), text

    def file_scan(self) -> tuple[Optional[str], str]:
        path = program_path(self.primary)
        result = self.evidence.scan_file(path)
        verdict = result.get("verdict")
        if verdict not in {"malicious", "suspicious", "clean"}:
            return None, f"The scanner gave no verdict on {path}."
        if verdict != "clean":
            self.scans.append(result)
        return verdict, f"The scanner rates {path} {verdict}."

    def _applies(self, check: Check) -> bool:
        return {
            "command_line": any(command_lines(event) for event in self.events),
            "past_decisions": bool(self.evidence.labels),
            "account_elsewhere": bool(self.primary.user),
            "ip_reputation": bool(self.primary.source_ip),
            "file_scan": self.evidence.scan_file is not None and program_path(self.primary) is not None,
        }.get(check.name, True)

    def run(self) -> Investigation:
        start = p = starting_suspicion(self.events, self.high_risk_ids)
        waiting = [check for check in CHECKS if self._applies(check)]
        budget, steps = BUDGET, []
        while p < OPEN_AT and not self._may_dismiss(p, steps):
            options = [(expected_gain(p, check), check) for check in waiting if check.cost <= budget]
            options = [item for item in options if item[0] >= MIN_GAIN]
            if not options:
                break
            gain, check = max(options, key=lambda item: item[0] / item[1].cost)
            waiting.remove(check)
            budget -= check.cost
            before = p
            try:
                outcome, found = getattr(self, check.name)()
            except Exception as error:  # a failed check is missing evidence, not a failed detection
                outcome, found = None, f"The check failed: {type(error).__name__}: {error}"
            if outcome is not None:
                p = update(p, check.outcomes[outcome])
            if outcome == "serious" and check.name == "nearby_activity":
                # The wider search would find the same events and count them twice.
                waiting = [item for item in waiting if item.name != "past_day"]
            steps.append({
                "check": check.name, "question": check.question, "outcome": outcome or "no_answer", "found": found,
                "expected_gain": round(gain, 3), "cost": check.cost,
                "suspicion_before": round(before, 3), "suspicion_after": round(p, 3),
            })
        decision, reason = self.decide(p, steps)
        return Investigation(decision, round(p, 3), round(start, 3), reason, steps, self.scans)

    @property
    def _high(self) -> bool:
        return any(event.severity.value == "high" for event in self.events)

    def _may_dismiss(self, p: float, steps: Sequence[Mapping[str, Any]]) -> bool:
        shown_normal = any(step["outcome"] in {"routine", "false_alarm"} for step in steps)
        return p <= DISMISS_AT and (shown_normal or not self._high)

    def decide(self, p: float, steps: Sequence[Mapping[str, Any]]) -> tuple[str, str]:
        forced = must_open(self.events, self.evidence.labels, self.high_risk_ids)
        if p >= OPEN_AT:
            return OPEN, "the evidence points to an attack"
        if forced:
            return OPEN, forced
        if self._may_dismiss(p, steps):
            return DISMISS, "the evidence points to normal activity"
        if self._high:
            return OPEN, "the evidence is unclear and the alert is high severity"
        return WATCH, "the evidence is unclear and the alert is not high severity"
