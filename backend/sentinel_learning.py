"""How analyst decisions adjust Sentinel's anomaly score.

Each alert belongs to a pattern: the same kind of event, from the same source, on
the same host, for the same user (or the same file, for malware). Labels from past
decisions on that pattern give a Beta-Bernoulli estimate of how often it is a real
threat, and that estimate moves the anomaly score of its next alert up or down.

Limits, enforced here:

* Nothing is suppressed. Learning moves a score by at most MAX_POINTS; every
  detection still opens an incident.
* A pattern needs MIN_LABELS decisions before it moves at all.
* One real-threat label stops a pattern from being lowered.
* Critical events, cleared logs and known-exploited-vulnerability matches are never lowered.
* Labels expire after LABEL_DAYS, so learned tolerance has to be re-earned.

The Random Forest and LightGBM models are not retrained by this.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any, Iterable, Mapping, Optional, Sequence

MAX_POINTS = 15.0
MIN_LABELS = 3
LABEL_DAYS = 90
PROTECTED_EVENT_TYPES = {"audit_log_cleared", "event_log_cleared", "security_log_cleared"}


def pattern_for(event: Any) -> str:
    meta = event.metadata or {}
    if meta.get("sha256"):
        return f"file|{meta['sha256']}"
    return "|".join(str(part) for part in (event.source, event.destination, event.event_type, event.host, event.user))


def may_lower(events: Iterable[Any]) -> bool:
    return not any(
        event.severity.value == "critical"
        or event.event_type in PROTECTED_EVENT_TYPES
        or (event.metadata or {}).get("cisa_matches")
        for event in events
    )


def score_labels(labels: Iterable[Mapping[str, Any]], now: Optional[datetime] = None) -> dict[str, Any]:
    """Points to add to the anomaly score for a pattern with these labels."""
    cutoff = (now or datetime.now(timezone.utc)) - timedelta(days=LABEL_DAYS)
    current = [item for item in labels if datetime.fromisoformat(item["decided_at"]) >= cutoff]
    real = [float(item["weight"]) for item in current if item["label"] == "real_threat"]
    false = [float(item["weight"]) for item in current if item["label"] == "false_alarm"]
    # Uniform Beta(1, 1) prior: no labels means 0.5, and no adjustment.
    probability = (1 + sum(real)) / (2 + sum(real) + sum(false))
    points = round(MAX_POINTS * (2 * probability - 1), 2)
    if len(current) < MIN_LABELS or (real and points < 0):
        points = 0.0
    return {
        "points": points,
        "real_threat_probability": round(probability, 3),
        "real_threats": len(real),
        "false_alarms": len(false),
    }


def adjustment_for(events: Sequence[Any], labels: Iterable[Mapping[str, Any]], now: Optional[datetime] = None) -> Optional[dict[str, Any]]:
    """The learned adjustment for one incident's events, or None if there is none."""
    result = score_labels(labels, now)
    if not result["points"] or (result["points"] < 0 and not may_lower(events)):
        return None
    return result
