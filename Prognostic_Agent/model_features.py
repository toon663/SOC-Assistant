"""Shared, prediction-time-only features for the progression model.

This module is intentionally independent of the backend.  Training and runtime
inference must call the same extractor so feature meaning and ordering cannot
drift.  Outcome fields such as escalation time and observed stage are never
read here.
"""

from datetime import timezone
import math

from .contracts import parse_time


FEATURE_SCHEMA_VERSION = 1
FEATURE_NAMES = (
    "triage_score",
    "detector_score",
    "ip_reputation_score",
    "event_count",
    "correlation_count",
    "asset_criticality",
    "technique_evidence_count",
    "fresh_evidence_ratio",
)

# None means a non-negative integer rather than a bounded score.
FEATURE_LIMITS = {
    "triage_score": 100,
    "detector_score": 1,
    "ip_reputation_score": 100,
    "event_count": None,
    "correlation_count": None,
    "asset_criticality": 1,
    "technique_evidence_count": None,
    "fresh_evidence_ratio": 1,
}

_CRITICALITY = {"normal": 0.0, "high": 0.5, "critical": 1.0}


def validate_features(features, *, require_all=False):
    """Return a canonical numeric feature mapping or raise ``ValueError``."""
    if not isinstance(features, dict) or not features:
        raise ValueError("features must be a nonempty mapping")
    unknown = set(features) - set(FEATURE_NAMES)
    if unknown:
        raise ValueError("unsupported model features: " + ", ".join(sorted(unknown)))
    if require_all and set(features) != set(FEATURE_NAMES):
        missing = set(FEATURE_NAMES) - set(features)
        raise ValueError("missing model features: " + ", ".join(sorted(missing)))

    result = {}
    for name, value in features.items():
        maximum = FEATURE_LIMITS[name]
        if type(value) not in (int, float) or isinstance(value, bool) or not math.isfinite(value) or value < 0:
            raise ValueError(f"invalid numeric value for {name}")
        if maximum is None:
            if type(value) is not int or value > 2**53 - 1:
                raise ValueError(f"invalid numeric value for {name}")
        elif value > maximum:
            raise ValueError(f"invalid numeric value for {name}")
        result[name] = int(value) if maximum is None else float(value)
    return result


def _first(mapping, *keys):
    for key in keys:
        value = mapping.get(key)
        if value is not None:
            return value
    return None


def extract_features(payload, *, as_of=None, freshness_hours=24.0):
    """Extract available prediction-time features from an Analyst payload.

    Missing context is omitted rather than fabricated.  The training phase can
    decide how to handle missing values; this phase only defines their meaning.
    """
    if not isinstance(payload, dict):
        raise ValueError("Analyst payload must be an object")
    analysis = payload.get("risk_analysis") or {}
    if not isinstance(analysis, dict):
        raise ValueError("risk_analysis must be an object")
    events = payload.get("events")
    if events is None:
        events = payload.get("normalized_events")
    events = events if isinstance(events, list) else []
    features = {}

    values = {
        "triage_score": _first(payload, "triage_score", "behavioral_score")
        if _first(payload, "triage_score", "behavioral_score") is not None
        else analysis.get("behavioral_score"),
        "detector_score": _first(payload, "detector_score", "anomaly_score"),
        "ip_reputation_score": _first(payload, "ip_reputation_score")
        if _first(payload, "ip_reputation_score") is not None
        else (payload.get("threat_intel") or {}).get("risk_score"),
        "event_count": len(events),
        "correlation_count": len(analysis.get("correlations", payload.get("correlated_alert_ids", [])) or []),
    }
    context = payload.get("asset_context") or {}
    entities = context.get("entities", []) if isinstance(context, dict) else []
    criticalities = [_CRITICALITY[item.get("asset_criticality", "normal").casefold()]
                     for item in entities
                     if isinstance(item, dict) and isinstance(item.get("asset_criticality", "normal"), str)
                     and item.get("asset_criticality", "normal").casefold() in _CRITICALITY]
    values["asset_criticality"] = max(criticalities) if criticalities else None

    techniques = payload.get("observed_techniques")
    if techniques is None:
        techniques = analysis.get("technique_evidence")
        values["technique_evidence_count"] = len(techniques) if isinstance(techniques, dict) else None
    else:
        values["technique_evidence_count"] = len(techniques) if isinstance(techniques, list) else None

    if as_of is not None and events:
        cutoff = parse_time(as_of) if isinstance(as_of, str) else as_of
        if cutoff.tzinfo is None or cutoff.utcoffset() is None:
            raise ValueError("as_of must be timezone-aware")
        fresh_limit = float(freshness_hours)
        if not math.isfinite(fresh_limit) or fresh_limit <= 0:
            raise ValueError("freshness_hours must be positive")
        fresh = 0
        for event in events:
            try:
                timestamp = parse_time(event["timestamp"])
                age = (cutoff.astimezone(timezone.utc) - timestamp.astimezone(timezone.utc)).total_seconds() / 3600
                fresh += 0 <= age <= fresh_limit
            except (AttributeError, KeyError, TypeError, ValueError):
                continue
        values["fresh_evidence_ratio"] = fresh / len(events)

    for name, value in values.items():
        if value is not None:
            features[name] = value
    return validate_features(features)

