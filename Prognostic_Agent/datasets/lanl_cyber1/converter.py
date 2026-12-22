"""Convert LANL Cyber1 into Prognostic training snapshots.

The converter is offline and label-safe:

* redteam.txt.gz is used only to create future labels;
* features are computed from events at or before the snapshot time;
* campaign groups never cross train/validation/test splits;
* incomplete future coverage is reported as unknown and excluded from rows.

For the full Cyber1 release, expect substantial disk and processing time. The
implementation uses SQLite bucket aggregation instead of holding all raw
events in memory.
"""

from __future__ import annotations

import argparse
from bisect import bisect_right
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile

from ...model_features import validate_features


ANCHOR = datetime(2026, 1, 1, tzinfo=timezone.utc)
HOURS = 3600
MAPPING_VERSION = "lanl-cyber1-v1"
DEFAULT_LOOKBACK_HOURS = 24
DEFAULT_HORIZON_HOURS = 24
DEFAULT_WINDOW_HOURS = 1


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _entity(user, host):
    user = (user or "?").strip()
    host = (host or "?").strip()
    return f"{user}|{host}"


def _time(value):
    return int(value)


def _event_hash(source, raw):
    return hashlib.sha256((source + "|" + raw).encode("utf-8", "replace")).hexdigest()


def _read_redteam(path):
    events = []
    with gzip.open(path, "rt", encoding="utf-8", errors="replace") as stream:
        for line_number, raw in enumerate(stream, 1):
            fields = [item.strip() for item in raw.rstrip("\n").split(",")]
            if len(fields) < 4:
                continue
            try:
                timestamp = _time(fields[0])
            except ValueError:
                continue
            events.append({
                "time": timestamp,
                "user": fields[1],
                "source": fields[2],
                "destination": fields[3],
                "entity": _entity(fields[1], fields[2]),
                "line": line_number,
            })
    return sorted(events, key=lambda item: item["time"])


def derive_campaigns(redteam_events, *, gap_seconds=6 * 3600):
    """Assign deterministic campaign IDs using temporal/entity connectivity."""
    parent = list(range(len(redteam_events)))

    def find(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def union(left, right):
        left, right = find(left), find(right)
        if left != right:
            parent[right] = left

    latest_by_key = {}
    for index, event in enumerate(redteam_events):
        keys = (event["user"], event["source"], event["destination"])
        for key in keys:
            prior = latest_by_key.get(key)
            if prior is not None and event["time"] - prior[0] <= gap_seconds:
                union(index, prior[1])
            latest_by_key[key] = (event["time"], index)
    roots = {}
    campaigns = {}
    for index, event in enumerate(redteam_events):
        root = find(index)
        campaigns.setdefault(root, []).append(index)
    for number, indices in enumerate(sorted(campaigns.values(), key=lambda values: min(redteam_events[i]["time"] for i in values)), 1):
        campaign_id = f"lanl-cyber1-campaign-{number:05d}"
        for index in indices:
            redteam_events[index]["campaign_id"] = campaign_id
    return redteam_events


def split_groups(groups, *, train_fraction=0.70, validation_fraction=0.15):
    """Assign complete groups chronologically to train/validation/test."""
    if not 0 < train_fraction < 1 or not 0 < validation_fraction < 1 or train_fraction + validation_fraction >= 1:
        raise ValueError("split fractions must be positive and leave a test split")
    ordered = sorted(groups.items(), key=lambda item: (item[1], item[0]))
    total = len(ordered)
    train_end = max(1, int(total * train_fraction))
    validation_end = max(train_end + 1, int(total * (train_fraction + validation_fraction)))
    validation_end = min(validation_end, total - 1) if total > 1 else total
    result = {}
    for index, (group_id, _) in enumerate(ordered):
        result[group_id] = "train" if index < train_end else ("validation" if index < validation_end else "test")
    return result


def _normalize_event(source, fields):
    """Return (time, entity, related, type) or None for a malformed row."""
    try:
        if source == "auth" and len(fields) >= 5:
            return _time(fields[0]), _entity(fields[1], fields[3]), fields[4], "auth"
        if source == "proc" and len(fields) >= 3:
            return _time(fields[0]), _entity(fields[1], fields[2]), fields[2], "process"
        if source == "dns" and len(fields) >= 3:
            return _time(fields[0]), _entity("?", fields[1]), fields[2], "dns"
        if source == "flows" and len(fields) >= 5:
            return _time(fields[0]), _entity("?", fields[2]), fields[4], "flow"
    except (TypeError, ValueError):
        return None
    return None


def _init_bucket_db(connection):
    connection.executescript("""
        CREATE TABLE buckets(
            entity TEXT NOT NULL,
            bucket INTEGER NOT NULL,
            event_count INTEGER NOT NULL,
            type_count INTEGER NOT NULL,
            PRIMARY KEY(entity, bucket)
        );
        CREATE TABLE relations(
            entity TEXT NOT NULL,
            bucket INTEGER NOT NULL,
            related TEXT NOT NULL,
            PRIMARY KEY(entity, bucket, related)
        );
        CREATE INDEX buckets_by_time ON buckets(bucket);
    """)


def _aggregate_events(input_dir, connection, *, window_seconds, max_events=None, progress_every=1_000_000):
    max_time = 0
    source_counts = defaultdict(int)
    processed = 0
    for source in ("auth", "proc", "dns", "flows"):
        path = Path(input_dir) / f"{source}.txt.gz"
        if not path.is_file():
            continue
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as stream:
            batch = []
            for raw in stream:
                normalized = _normalize_event(source, [item.strip() for item in raw.rstrip("\n").split(",")])
                if normalized is None:
                    continue
                if max_events is not None and processed >= max_events:
                    return max_time, dict(source_counts)
                timestamp, entity, related, event_type = normalized
                bucket = (timestamp // window_seconds) * window_seconds
                max_time = max(max_time, timestamp)
                source_counts[source] += 1
                processed += 1
                batch.append((entity, bucket, 1, event_type, related))
                if len(batch) >= 5000:
                    _insert_batch(connection, batch)
                    batch.clear()
                if progress_every and processed % progress_every == 0:
                    print(f"LANL Cyber1: aggregated {processed:,} events", flush=True)
            if batch:
                _insert_batch(connection, batch)
    connection.commit()
    return max_time, dict(source_counts)


def _insert_batch(connection, batch):
    buckets = defaultdict(lambda: [0, set()])
    for entity, bucket, count, _event_type, related in batch:
        item = buckets[(entity, bucket)]
        item[0] += count
        item[1].add(related)
    connection.executemany(
        "INSERT INTO buckets(entity,bucket,event_count,type_count) VALUES(?,?,?,?) "
        "ON CONFLICT(entity,bucket) DO UPDATE SET event_count=event_count+excluded.event_count, "
        "type_count=type_count+excluded.type_count",
        [(entity, bucket, values[0], len(values[1])) for (entity, bucket), values in buckets.items()],
    )
    connection.executemany(
        "INSERT OR IGNORE INTO relations(entity,bucket,related) VALUES(?,?,?)",
        [(entity, bucket, related) for (entity, bucket), values in buckets.items() for related in values[1]],
    )


def _redteam_index(redteam):
    indexed = defaultdict(list)
    for event in redteam:
        indexed[event["entity"]].append(event)
    return indexed


def _campaign_for(entity, timestamp, redteam_index, horizon_seconds):
    events = redteam_index.get(entity, [])
    times = [event["time"] for event in events]
    position = bisect_right(times, timestamp)
    if position < len(events) and events[position]["time"] <= timestamp + horizon_seconds:
        return events[position].get("campaign_id", "lanl-cyber1-campaign-unknown")
    if position == 0:
        return f"lanl-cyber1-entity-{hashlib.sha256(entity.encode()).hexdigest()[:16]}"
    return events[position - 1].get("campaign_id", "lanl-cyber1-campaign-unknown")


def _future_label(entity, timestamp, redteam_index, horizon_seconds, max_time):
    if timestamp + horizon_seconds > max_time:
        return "unknown", None
    events = redteam_index.get(entity, [])
    position = bisect_right([event["time"] for event in events], timestamp)
    match = position < len(events) and events[position]["time"] <= timestamp + horizon_seconds
    return ("positive", 1) if match else ("negative", 0)


def _build_rows(connection, redteam, *, max_time, lookback_seconds, horizon_seconds, window_seconds):
    rows, counts, groups = [], defaultdict(int), {}
    redteam_index = _redteam_index(redteam)
    entities = [row[0] for row in connection.execute("SELECT DISTINCT entity FROM buckets")]
    for entity in entities:
        bucket_rows = connection.execute(
            "SELECT bucket, event_count FROM buckets WHERE entity=? ORDER BY bucket", (entity,)
        ).fetchall()
        relations = defaultdict(set)
        for bucket, related in connection.execute(
            "SELECT bucket, related FROM relations WHERE entity=? ORDER BY bucket", (entity,)
        ):
            relations[bucket].add(related)
        left = 0
        for index, (timestamp, _bucket_count) in enumerate(bucket_rows):
            while left < index and bucket_rows[left][0] <= timestamp - lookback_seconds:
                left += 1
            window = bucket_rows[left:index + 1]
            event_count = sum(item[1] for item in window)
            related_values = set()
            for bucket, _count in window:
                related_values.update(relations.get(bucket, ()))
            related_count = len(related_values)
            if not event_count:
                continue
            detector_score = min(1.0, float(event_count) / 100.0 + float(related_count) / 50.0)
            features = validate_features({
                "triage_score": round(detector_score * 100, 6),
                "detector_score": round(detector_score, 6),
                "event_count": int(event_count),
                "correlation_count": int(related_count),
                "fresh_evidence_ratio": 1.0,
            })
            label_status, label = _future_label(entity, timestamp, redteam_index, horizon_seconds, max_time)
            counts[label_status] += 1
            if label is None:
                continue
            group_id = _campaign_for(entity, timestamp, redteam_index, horizon_seconds)
            groups[group_id] = min(timestamp, groups.get(group_id, timestamp))
            identity = f"lanl-cyber1|{entity}|{timestamp}|{MAPPING_VERSION}"
            rows.append({
                "incident_id": hashlib.sha256(identity.encode()).hexdigest(),
                "group_id": group_id,
                "forecast_at": (ANCHOR + timedelta(seconds=timestamp)).isoformat().replace("+00:00", "Z"),
                "features": features,
                "baseline_score": features["triage_score"],
                "escalates_within_24h": label,
            })
    return rows, dict(counts), groups


def convert(input_dir, output_path, *, lookback_hours=DEFAULT_LOOKBACK_HOURS, horizon_hours=DEFAULT_HORIZON_HOURS,
            window_hours=DEFAULT_WINDOW_HOURS, train_fraction=0.70, validation_fraction=0.15,
            max_events=None, progress_every=1_000_000):
    input_dir, output_path = Path(input_dir), Path(output_path)
    required_files = [input_dir / f"{name}.txt.gz" for name in ("auth", "proc", "dns", "flows", "redteam")]
    missing = [path.name for path in required_files if not path.is_file()]
    if missing:
        raise ValueError("input directory is missing: " + ", ".join(missing))
    redteam_path = input_dir / "redteam.txt.gz"
    redteam = derive_campaigns(_read_redteam(redteam_path))
    # Keep the temporary SQLite workspace beside the output. Some Windows
    # environments deny cleanup of the system TEMP directory even after the
    # SQLite handle has been closed.
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="lanl-cyber1-", dir=str(output_path.parent)) as temporary:
        # sqlite3.Connection.__exit__ commits/rolls back but does not close the
        # connection. Windows therefore cannot remove the temporary database
        # when TemporaryDirectory performs cleanup. Close it explicitly first.
        connection = sqlite3.connect(Path(temporary) / "buckets.sqlite3")
        try:
            connection.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA temp_store=MEMORY; PRAGMA cache_size=-262144;")
            _init_bucket_db(connection)
            max_time, source_counts = _aggregate_events(
                input_dir, connection, window_seconds=window_hours * HOURS,
                max_events=max_events, progress_every=progress_every,
            )
            rows, label_counts, groups = _build_rows(
                connection, redteam, max_time=max_time,
                lookback_seconds=lookback_hours * HOURS,
                horizon_seconds=horizon_hours * HOURS,
                window_seconds=window_hours * HOURS,
            )
        finally:
            connection.close()
    splits = split_groups(groups, train_fraction=train_fraction, validation_fraction=validation_fraction) if groups else {}
    dataset = {
        "schema_version": 1,
        "environment": "lanl_cyber1",
        "as_of": (ANCHOR + timedelta(seconds=max_time)).isoformat().replace("+00:00", "Z"),
        "source_metadata": {
            "dataset": "LANL Comprehensive Multi-Source Cyber-Security Events",
            "source_url": "https://csr.lanl.gov/data/cyber1/",
            "dataset_version": "cyber1",
            "labeling_method": "future matching red-team event within horizon",
            "lookback_hours": lookback_hours,
            "horizon_hours": horizon_hours,
            "window_hours": window_hours,
            "feature_mapping_version": MAPPING_VERSION,
            "split_method": "chronological campaign/entity group holdout",
            "source_file_sha256": {name: _sha256(input_dir / f"{name}.txt.gz") for name in ("auth", "proc", "dns", "flows", "redteam") if (input_dir / f"{name}.txt.gz").is_file()},
        },
        "label_counts": label_counts,
        "source_counts": source_counts,
        "rows": rows,
    }
    temporary_output = output_path.with_suffix(output_path.suffix + ".tmp")
    temporary_output.write_text(json.dumps(dataset, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary_output.replace(output_path)
    manifest = {"schema_version": 1, "dataset_sha256": hashlib.sha256(json.dumps(dataset, sort_keys=True, separators=(",", ":")).encode()).hexdigest(),
                "source_metadata": dataset["source_metadata"], "label_counts": label_counts, "source_counts": source_counts,
                "row_count": len(rows)}
    output_path.with_suffix(".manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    output_path.with_suffix(".split.json").write_text(json.dumps({"schema_version": 1, "groups": splits}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"output": str(output_path), "rows": len(rows), "label_counts": label_counts, "splits": {name: list(splits.values()).count(name) for name in ("train", "validation", "test")}}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input-dir", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--lookback-hours", type=int, default=DEFAULT_LOOKBACK_HOURS)
    parser.add_argument("--horizon-hours", type=int, default=DEFAULT_HORIZON_HOURS)
    parser.add_argument("--window-hours", type=int, default=DEFAULT_WINDOW_HOURS)
    parser.add_argument("--max-events", type=int, help="Optional event limit for a smoke test")
    parser.add_argument("--progress-every", type=int, default=1_000_000)
    args = parser.parse_args(argv)
    try:
        result = convert(args.input_dir, args.output, lookback_hours=args.lookback_hours,
                         horizon_hours=args.horizon_hours, window_hours=args.window_hours,
                         max_events=args.max_events, progress_every=args.progress_every)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"LANL Cyber1 conversion: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

