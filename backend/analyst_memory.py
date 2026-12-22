"""The Analyst's memory: how people decided earlier incidents of the same kind.

Two incidents are of the same kind when the same triage rule reached the same verdict and
category for the same Windows event, the same program and the same confirmed ATT&CK
techniques. The computer and the account may differ, so a decision on one computer helps on
another. (Sentinel's learning, sentinel_learning.py, is about one account on one computer.)

Decisions are kept in the SQLite database with the decision itself (sentinel_feedback table),
so they survive restarts. They move the starting odds of the Analyst's investigation: the
hand-set odds count as one decision, and each real one is added to them. Approving a
response counts for less than an explicit "false alarm", as it does for Sentinel.

Limits, enforced here and in the investigation:

* Only the starting odds move, between MIN_START and MAX_START. The investigation still needs
  evidence to change a verdict, and a rule's verdict is never lowered.
* Once a kind of incident has been a real threat, its odds are not lowered.
* Decisions are forgotten after LABEL_DAYS.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Optional

import event_search as es
from analyst import Outcome, message_field
from analyst_model import MAX_START, MIN_START
from sentinel_learning import LABEL_DAYS

SHOWN = 5
PROGRAM_FIELDS = ("New Process Name", "SourceImage", "Image", "Process Name", "Application Name")


def _program(event: Any) -> str:
    record = es.from_security_event(event)
    path = (record.program if record else None) or next((value for value in (message_field(event.message, name) for name in PROGRAM_FIELDS) if value), "")
    return path.replace("/", "\\").rsplit("\\", 1)[-1].strip().lower()


def incident_kind(incident: Any, outcome: Outcome, rule: str, techniques: Iterable[str]) -> str:
    """What has to be equal for an earlier decision to count."""
    event = incident.events[0]
    meta = event.metadata or {}
    if meta.get("sha256"):
        return f"file|{meta['sha256']}"
    return "|".join((rule, outcome.verdict, outcome.category, str(event.source), str(meta.get("windows_event_id") or event.event_type), _program(event), ",".join(sorted(techniques))))


def recall(decisions: Iterable[Mapping[str, Any]], now: Optional[datetime] = None) -> Optional[dict[str, Any]]:
    """Summary of the decisions that still count, or None without any."""
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=LABEL_DAYS)
    current = sorted((item for item in decisions if datetime.fromisoformat(item["decided_at"]) >= cutoff), key=lambda item: item["decided_at"], reverse=True)
    if not current:
        return None
    weights = {label: sum(float(item["weight"]) for item in current if item["label"] == label) for label in ("real_threat", "false_alarm")}
    return {
        "real_threats": sum(item["label"] == "real_threat" for item in current),
        "false_alarms": sum(item["label"] == "false_alarm" for item in current),
        "weights": weights,
        "decisions": [{key: item.get(key) for key in ("incident_id", "decided_at", "label", "reviewer", "reason")} for item in current[:SHOWN]],
    }


def starting_attack(remembered: Mapping[str, Any], start: float) -> float:
    """The starting odds of an attack once past decisions are counted."""
    real, false = remembered["weights"]["real_threat"], remembered["weights"]["false_alarm"]
    moved = min(max((start + real) / (1 + real + false), MIN_START), MAX_START)
    return max(moved, start) if real else min(moved, start)
