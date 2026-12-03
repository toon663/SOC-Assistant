"""Capture and export labels for observed escalation within 24 hours."""

import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import sqlite3
import sys

from .contracts import canonical_json, parse_time
from .migrations import validate_environment
from .private_paths import PRIVATE_DIR, private_path, write_private
from .storage import storage_time


DEFAULT_DB = PRIVATE_DIR / "training" / "progression.sqlite3"
HORIZON = timedelta(hours=24)
FEATURE_LIMITS = {
    "triage_score": 100,
    "detector_score": 1,
    "ip_reputation_score": 100,
    "event_count": None,
    "correlation_count": None,
}


def _time(value, field):
    try:
        return storage_time(parse_time(value))
    except (AttributeError, OverflowError, TypeError, ValueError):
        raise ValueError(f"{field} must be a timezone-aware timestamp") from None


def _identifier(value, field):
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError(f"{field} must be a nonempty string of at most 256 characters")
    return value.strip()


def _number(value, field, maximum):
    if maximum is None:
        if type(value) is int and 0 <= value <= 2**53 - 1:
            return value
    elif type(value) in (float, int) and 0 <= value <= maximum:
        return float(value)
    raise ValueError(f"invalid numeric value for {field}")


def _fields(payload, required, optional=()):
    if not isinstance(payload, dict) or not required <= payload.keys() or payload.keys() - required - set(optional):
        raise ValueError("record has missing or unsupported fields")


def initialize(connection):
    """Initialize a dedicated training database, separate from forecast history."""
    connection.execute("PRAGMA foreign_keys = ON")
    with connection:
        connection.execute("BEGIN IMMEDIATE")
        tables = {row[0] for row in connection.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table'"
        )}
        if tables and tables != {"progression_snapshots", "progression_outcomes"}:
            raise ValueError("use a dedicated progression training database")
        connection.execute("""
            CREATE TABLE IF NOT EXISTS progression_snapshots (
                environment TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                forecast_at TEXT NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (environment, incident_id)
            )
        """)
        connection.execute("""
            CREATE TABLE IF NOT EXISTS progression_outcomes (
                environment TEXT NOT NULL,
                incident_id TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                payload TEXT NOT NULL,
                PRIMARY KEY (environment, incident_id, recorded_at),
                FOREIGN KEY (environment, incident_id)
                    REFERENCES progression_snapshots (environment, incident_id)
            )
        """)


def record_snapshot(connection, environment, payload):
    """Record the initial prediction-time features. Exact retries are idempotent."""
    environment = validate_environment(environment)
    _fields(payload, {"incident_id", "group_id", "forecast_at", "features"}, {"baseline_score"})
    incident_id = _identifier(payload["incident_id"], "incident_id")
    forecast_at = _time(payload["forecast_at"], "forecast_at")
    features = payload["features"]
    if not isinstance(features, dict) or not features or features.keys() - FEATURE_LIMITS.keys():
        raise ValueError("features must be a nonempty mapping of supported numeric features")
    record = {
        "group_id": _identifier(payload["group_id"], "group_id"),
        "features": {name: _number(value, name, FEATURE_LIMITS[name]) for name, value in features.items()},
        "baseline_score": None,
    }
    if payload.get("baseline_score") is not None:
        record["baseline_score"] = _number(payload["baseline_score"], "baseline_score", 100)
    serialized = canonical_json(record)
    with connection:
        connection.execute(
            "INSERT INTO progression_snapshots VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (environment, incident_id, forecast_at, serialized),
        )
        prior = connection.execute(
            "SELECT forecast_at, payload FROM progression_snapshots WHERE environment=? AND incident_id=?",
            (environment, incident_id),
        ).fetchone()
        if tuple(prior) != (forecast_at, serialized):
            raise ValueError("initial snapshot already recorded with different content")


def record_outcome(connection, environment, payload):
    """Append a complete analyst annotation. Corrections use a new recorded_at."""
    environment = validate_environment(environment)
    _fields(payload, {"incident_id", "recorded_at", "evidence_ref"}, {
        "continuous_observation_through", "escalation_at", "observed_stage", "contained_at",
    })
    incident_id = _identifier(payload["incident_id"], "incident_id")
    recorded_at = _time(payload["recorded_at"], "recorded_at")
    record = {"evidence_ref": _identifier(payload["evidence_ref"], "evidence_ref")}
    for field in ("continuous_observation_through", "escalation_at", "contained_at"):
        value = payload.get(field)
        record[field] = _time(value, field) if value is not None else None
        if record[field] is not None and record[field] > recorded_at:
            raise ValueError(f"{field} must be at or before recorded_at")
    stage = payload.get("observed_stage")
    record["observed_stage"] = _identifier(stage, "observed_stage") if stage is not None else None
    if (record["observed_stage"] is None) != (record["escalation_at"] is None):
        raise ValueError("observed_stage and escalation_at must be supplied together")
    serialized = canonical_json(record)
    with connection:
        snapshot = connection.execute(
            "SELECT forecast_at FROM progression_snapshots WHERE environment=? AND incident_id=?",
            (environment, incident_id),
        ).fetchone()
        if snapshot is None:
            raise ValueError("record the initial snapshot before annotating outcomes")
        if recorded_at < snapshot[0]:
            raise ValueError("recorded_at must be at or after forecast_at")
        if record["continuous_observation_through"] is not None and record["continuous_observation_through"] < snapshot[0]:
            raise ValueError("continuous observation must extend to at least forecast_at")
        if record["escalation_at"] is not None and record["escalation_at"] <= snapshot[0]:
            raise ValueError("escalation_at must be after forecast_at")
        connection.execute(
            "INSERT INTO progression_outcomes VALUES (?, ?, ?, ?) ON CONFLICT DO NOTHING",
            (environment, incident_id, recorded_at, serialized),
        )
        prior = connection.execute(
            "SELECT payload FROM progression_outcomes WHERE environment=? AND incident_id=? AND recorded_at=?",
            (environment, incident_id, recorded_at),
        ).fetchone()
        if prior[0] != serialized:
            raise ValueError("outcome revision already recorded with different content")


def _label(forecast_at, as_of, outcome):
    end = storage_time(parse_time(forecast_at) + HORIZON)
    escalation = outcome.get("escalation_at")
    containment = outcome.get("contained_at")
    if escalation is not None and escalation <= end and (containment is None or escalation < containment):
        return "positive", 1
    if containment is not None and containment <= end:
        return "censored_containment", None
    if as_of < end:
        return "pending_window", None
    coverage = outcome.get("continuous_observation_through")
    if coverage is None or coverage < end:
        return "unknown_coverage", None
    return "negative", 0


def build_dataset(connection, environment, *, as_of):
    """Export reproducible labels using only annotations available at the cutoff."""
    environment = validate_environment(environment)
    as_of = _time(as_of, "as_of")
    records = connection.execute("""
        SELECT s.incident_id, s.forecast_at, s.payload, o.payload
        FROM progression_snapshots AS s
        LEFT JOIN progression_outcomes AS o
            ON o.environment = s.environment AND o.incident_id = s.incident_id
            AND o.recorded_at = (
                SELECT MAX(recorded_at) FROM progression_outcomes
                WHERE environment = s.environment AND incident_id = s.incident_id AND recorded_at <= ?
            )
        WHERE s.environment = ? AND s.forecast_at <= ?
        ORDER BY s.forecast_at, s.incident_id
    """, (as_of, environment, as_of))
    rows, counts = [], {}
    for incident_id, forecast_at, snapshot, outcome in records:
        status, label = _label(forecast_at, as_of, json.loads(outcome) if outcome else {})
        counts[status] = counts.get(status, 0) + 1
        if label is not None:
            rows.append({"incident_id": incident_id, "forecast_at": forecast_at,
                         **json.loads(snapshot), "escalates_within_24h": label})
    return {"schema_version": 1, "environment": environment, "as_of": as_of,
            "label_counts": counts, "rows": rows}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--environment", choices=("test", "demo", "production"), required=True)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("record-snapshot", "record-outcome"):
        commands.add_parser(command).add_argument("input", type=Path, help="private JSON record")
    export = commands.add_parser("export")
    export.add_argument("--as-of", default=None, help="timezone-aware annotation cutoff; defaults to now")
    export.add_argument("--output", type=Path, required=True, help="new private JSON file")
    args = parser.parse_args(argv)
    try:
        path = private_path(args.db)
        if args.command != "record-snapshot" and not path.is_file():
            raise ValueError("training database does not exist")
        if args.command != "export":
            payload = json.loads(private_path(args.input).read_text(encoding="utf-8-sig"))
        path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(path)) as connection:
            initialize(connection)
            if args.command == "record-snapshot":
                record_snapshot(connection, args.environment, payload)
            elif args.command == "record-outcome":
                record_outcome(connection, args.environment, payload)
            else:
                as_of = args.as_of or storage_time(datetime.now(timezone.utc))
                dataset = build_dataset(connection, args.environment, as_of=as_of)
                write_private(args.output, dataset)
                print(canonical_json(dataset["label_counts"]))
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"training dataset: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
