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
from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import shutil
import traceback

from ...model_features import validate_features


ANCHOR = datetime(2026, 1, 1, tzinfo=timezone.utc)
HOURS = 3600
MAPPING_VERSION = "lanl-cyber1-v1"
DEFAULT_LOOKBACK_HOURS = 24
DEFAULT_HORIZON_HOURS = 24
DEFAULT_WINDOW_HOURS = 1
DEFAULT_CHECKPOINT_EVERY = 100_000
SOURCES = ("auth", "proc", "dns", "flows")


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
        CREATE TABLE IF NOT EXISTS buckets(
            entity TEXT NOT NULL,
            bucket INTEGER NOT NULL,
            event_count INTEGER NOT NULL,
            type_count INTEGER NOT NULL,
            PRIMARY KEY(entity, bucket)
        );
        CREATE TABLE IF NOT EXISTS relations(
            entity TEXT NOT NULL,
            bucket INTEGER NOT NULL,
            related TEXT NOT NULL,
            PRIMARY KEY(entity, bucket, related)
        );
        CREATE INDEX IF NOT EXISTS buckets_by_time ON buckets(bucket);
    """)


def _save_checkpoint(connection, state):
    # Cursor and aggregates must commit together, never in separate files.
    connection.execute("UPDATE conversion_state SET progress=? WHERE id=1", (json.dumps(state),))
    connection.commit()


def _aggregate_events(input_dir, connection, *, window_seconds, max_events=None, progress_every=1_000_000,
                      checkpoint_every=DEFAULT_CHECKPOINT_EVERY, context=None):
    context = context if context is not None else {}
    state = json.loads(connection.execute("SELECT progress FROM conversion_state WHERE id=1").fetchone()[0])
    max_time = state["max_time"]
    source_counts = defaultdict(int, state["source_counts"])
    processed = sum(source_counts.values())
    last_saved = processed
    context.update(committed_events=processed, committed_offset=state["offset"])
    print(f"LANL Cyber1: resuming at {processed:,} committed events", flush=True)
    for source in SOURCES:
        if source in state["completed_sources"]:
            continue
        path = Path(input_dir) / f"{source}.txt.gz"
        with gzip.open(path, "rt", encoding="utf-8", errors="replace") as stream:
            context.update(source=source, operation="seek", input_path=str(path))
            # TextIOWrapper cookies survive reopening the same immutable gzip.
            # gzip seek may decompress the prefix, but never re-aggregates it.
            stream.seek(state["offset"])
            batch = []
            while max_events is None or processed < max_events:
                raw = stream.readline()
                if not raw:
                    break
                normalized = _normalize_event(source, [item.strip() for item in raw.rstrip("\n").split(",")])
                if normalized is None:
                    continue
                timestamp, entity, related, event_type = normalized
                bucket = (timestamp // window_seconds) * window_seconds
                max_time = max(max_time, timestamp)
                source_counts[source] += 1
                processed += 1
                batch.append((entity, bucket, 1, event_type, related))
                context.update(operation="aggregate", processed_events=processed)
                if len(batch) >= 5000 or processed - last_saved >= checkpoint_every:
                    context["operation"] = "insert_batch"
                    _insert_batch(connection, batch)
                    batch.clear()
                if processed - last_saved >= checkpoint_every:
                    state.update(offset=stream.tell(), max_time=max_time, source_counts=dict(source_counts))
                    context["operation"] = "commit_checkpoint"
                    _save_checkpoint(connection, state)
                    last_saved = processed
                    context.update(committed_events=processed, committed_offset=state["offset"])
                    print(f"LANL Cyber1: checkpoint committed {processed:,} events ({source})", flush=True)
                if progress_every and processed % progress_every == 0:
                    print(f"LANL Cyber1: aggregated {processed:,} events", flush=True)
            if batch:
                context["operation"] = "insert_batch"
                _insert_batch(connection, batch)
            state.update(offset=stream.tell(), max_time=max_time, source_counts=dict(source_counts))
            if max_events is None or processed < max_events:
                state["completed_sources"].append(source)
                state["offset"] = 0
            context["operation"] = "commit_checkpoint"
            _save_checkpoint(connection, state)
            last_saved = processed
            context.update(committed_events=processed, committed_offset=state["offset"])
            if max_events is not None and processed >= max_events:
                break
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


class _StoredRows(list):
    """A JSON-serializable list view; rows are decoded one at a time from disk."""

    def __init__(self, connection):
        self.connection = connection
        self.size = connection.execute("SELECT count(*) FROM generated_rows").fetchone()[0]

    def __len__(self):
        return self.size

    def __iter__(self):
        for (value,) in self.connection.execute("SELECT payload FROM generated_rows ORDER BY entity,bucket"):
            yield json.loads(value)


def _build_rows(connection, redteam, *, max_time, lookback_seconds, horizon_seconds, window_seconds,
                disk_backed=False, context=None):
    context = context if context is not None else {}
    rows, counts, groups = [], defaultdict(int), {}
    redteam_index = _redteam_index(redteam)
    last_entity = None
    if disk_backed:
        # Bind derived results to every input that affects row contents/labels.
        identity = json.dumps({"version": 1, "mapping": MAPPING_VERSION, "max_time": max_time,
                               "lookback": lookback_seconds, "horizon": horizon_seconds,
                               "window": window_seconds, "redteam": redteam}, sort_keys=True)
        connection.executescript("""
            CREATE TABLE IF NOT EXISTS row_build_state(id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT, last_entity TEXT, counts TEXT);
            CREATE TABLE IF NOT EXISTS generated_rows(entity TEXT, bucket INTEGER, payload TEXT NOT NULL, PRIMARY KEY(entity,bucket));
            CREATE TABLE IF NOT EXISTS generated_groups(group_id TEXT PRIMARY KEY, first_time INTEGER NOT NULL);
        """)
        saved = connection.execute("SELECT identity,last_entity,counts FROM row_build_state WHERE id=1").fetchone()
        if saved is not None and saved[0] != identity:
            raise ValueError("Row-building settings changed; use a new checkpoint path. Existing rows were preserved.")
        if saved is None:
            connection.execute("INSERT INTO row_build_state VALUES(1,?,NULL,'{}')", (identity,))
            connection.commit()
        else:
            last_entity, saved_counts = saved[1:]
            counts.update(json.loads(saved_counts))
    entities = connection.execute("SELECT DISTINCT entity FROM buckets ORDER BY entity") if last_entity is None else connection.execute(
        "SELECT DISTINCT entity FROM buckets WHERE entity>? ORDER BY entity", (last_entity,))
    built_entities = 0
    for (entity,) in entities:
        context.update(operation="build_entity", row_entity=entity, last_committed_entity=last_entity)
        bucket_rows = connection.execute(
            "SELECT bucket, event_count FROM buckets WHERE entity=? ORDER BY bucket", (entity,)
        )
        relations = iter(connection.execute(
            "SELECT bucket, related FROM relations WHERE entity=? ORDER BY bucket", (entity,)
        ))
        next_relation = next(relations, None)
        window, relation_window, related_counts = deque(), deque(), Counter()
        event_count = 0
        for timestamp, bucket_count in bucket_rows:
            cutoff = timestamp - lookback_seconds
            while window and window[0][0] <= cutoff:
                event_count -= window.popleft()[1]
            window.append((timestamp, bucket_count))
            event_count += bucket_count
            while relation_window and relation_window[0][0] <= cutoff:
                _, related = relation_window.popleft()
                related_counts[related] -= 1
                if related_counts[related] == 0:
                    del related_counts[related]
            while next_relation is not None and next_relation[0] <= timestamp:
                relation_bucket, related = next_relation
                if relation_bucket > cutoff:
                    relation_window.append((relation_bucket, related))
                    related_counts[related] += 1
                next_relation = next(relations, None)
            related_count = len(related_counts)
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
            if disk_backed:
                connection.execute("INSERT INTO generated_groups VALUES(?,?) ON CONFLICT(group_id) DO UPDATE SET first_time=min(first_time,excluded.first_time)",
                                   (group_id, timestamp))
            else:
                groups[group_id] = min(timestamp, groups.get(group_id, timestamp))
            identity = f"lanl-cyber1|{entity}|{timestamp}|{MAPPING_VERSION}"
            row = {
                "incident_id": hashlib.sha256(identity.encode()).hexdigest(),
                "group_id": group_id,
                "forecast_at": (ANCHOR + timedelta(seconds=timestamp)).isoformat().replace("+00:00", "Z"),
                "features": features,
                "baseline_score": features["triage_score"],
                "escalates_within_24h": label,
            }
            if disk_backed:
                connection.execute("INSERT INTO generated_rows VALUES(?,?,?)", (entity, timestamp, json.dumps(row, sort_keys=True)))
            else:
                rows.append(row)
        if disk_backed:
            context["operation"] = "commit_rows"
            connection.execute("UPDATE row_build_state SET last_entity=?,counts=? WHERE id=1", (entity, json.dumps(dict(counts))))
            connection.commit()
            last_entity = entity
            context["last_committed_entity"] = entity
            built_entities += 1
            if built_entities % 100 == 0:
                print(f"LANL Cyber1: row checkpoint committed ({sum(counts.values()):,} snapshots examined)", flush=True)
    if disk_backed:
        rows = _StoredRows(connection)
        groups = dict(connection.execute("SELECT group_id,first_time FROM generated_groups"))
        print(f"LANL Cyber1: row building complete ({len(rows):,} labeled rows)", flush=True)
    return rows, dict(counts), groups


def convert(input_dir, output_path, *, lookback_hours=DEFAULT_LOOKBACK_HOURS, horizon_hours=DEFAULT_HORIZON_HOURS,
            window_hours=DEFAULT_WINDOW_HOURS, train_fraction=0.70, validation_fraction=0.15,
            max_events=None, progress_every=1_000_000, checkpoint_every=DEFAULT_CHECKPOINT_EVERY,
            checkpoint_db=None):
    output_path = Path(output_path)
    checkpoint_db = Path(checkpoint_db) if checkpoint_db else output_path.with_suffix(".checkpoint.sqlite3")
    if checkpoint_db.resolve() == output_path.resolve():
        raise ValueError("checkpoint database must not be the output file")
    context = {"checkpoint_db": str(checkpoint_db.resolve()), "output": str(output_path.resolve()),
               "stage": "initialize", "committed_events": None}
    lock = None
    try:
        checkpoint_db.parent.mkdir(parents=True, exist_ok=True)
        # A separate SQLite lock stays held across commits and output writes.
        # OS locks are released even if the process is killed; no stale PID file.
        lock = sqlite3.connect(str(checkpoint_db) + ".lock", timeout=0)
        lock.execute("BEGIN EXCLUSIVE")
        return _convert(input_dir, output_path, lookback_hours=lookback_hours, horizon_hours=horizon_hours,
                        window_hours=window_hours, train_fraction=train_fraction,
                        validation_fraction=validation_fraction, max_events=max_events,
                        progress_every=progress_every, checkpoint_every=checkpoint_every,
                        checkpoint_db=checkpoint_db, context=context)
    except BaseException as exc:
        record = {**context, "timestamp": datetime.now(timezone.utc).isoformat(),
                  "error_type": type(exc).__name__, "error": str(exc),
                  "sqlite_errorcode": getattr(exc, "sqlite_errorcode", None),
                  "sqlite_errorname": getattr(exc, "sqlite_errorname", None),
                  "traceback": traceback.format_exc(), "sqlite_version": sqlite3.sqlite_version}
        try:
            record["disk_free_bytes"] = shutil.disk_usage(checkpoint_db.parent).free
            record["checkpoint_bytes"] = checkpoint_db.stat().st_size if checkpoint_db.exists() else 0
        except OSError:
            pass
        print("LANL Cyber1 failure: " + json.dumps(record, sort_keys=True), file=sys.stderr, flush=True)
        try:
            with Path(str(checkpoint_db) + ".errors.jsonl").open("a", encoding="utf-8") as log:
                log.write(json.dumps(record, sort_keys=True) + "\n")
        except OSError as log_error:
            print(f"Could not persist diagnostic log: {log_error}", file=sys.stderr, flush=True)
        raise
    finally:
        if lock is not None:
            lock.close()


def _convert(input_dir, output_path, *, lookback_hours, horizon_hours, window_hours,
             train_fraction, validation_fraction, max_events, progress_every,
             checkpoint_every, checkpoint_db, context):
    if checkpoint_every <= 0 or window_hours <= 0 or lookback_hours <= 0 or horizon_hours <= 0:
        raise ValueError("checkpoint interval and time windows must be positive")
    if max_events is not None and max_events <= 0:
        raise ValueError("max_events must be positive")
    split_groups({}, train_fraction=train_fraction, validation_fraction=validation_fraction)
    input_dir, output_path = Path(input_dir), Path(output_path)
    required_files = [input_dir / f"{name}.txt.gz" for name in ("auth", "proc", "dns", "flows", "redteam")]
    missing = [path.name for path in required_files if not path.is_file()]
    if missing:
        raise ValueError("input directory is missing: " + ", ".join(missing))
    redteam_path = input_dir / "redteam.txt.gz"
    redteam = derive_campaigns(_read_redteam(redteam_path))
    output_path.parent.mkdir(parents=True, exist_ok=True)
    identity = {"version": 1, "mapping": MAPPING_VERSION, "window_hours": window_hours,
                "max_events": max_events,
                "sources": {str(path.resolve()): {"size": path.stat().st_size, "mtime_ns": path.stat().st_mtime_ns}
                            for path in required_files}}
    connection = sqlite3.connect(checkpoint_db, timeout=0)
    try:
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if tables and "conversion_state" not in tables:
            raise ValueError("Unrecognized checkpoint database; use a new --checkpoint-db path. Existing data was preserved.")
        connection.executescript("PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; "
                                 "PRAGMA temp_store=FILE; PRAGMA cache_size=-65536; PRAGMA mmap_size=0;")
        connection.execute("CREATE TABLE IF NOT EXISTS conversion_state (id INTEGER PRIMARY KEY CHECK(id=1), identity TEXT NOT NULL, progress TEXT NOT NULL)")
        saved = connection.execute("SELECT identity FROM conversion_state WHERE id=1").fetchone()
        if saved is None:
            _init_bucket_db(connection)
            connection.execute("INSERT INTO conversion_state VALUES(1,?,?)",
                               (json.dumps(identity, sort_keys=True), json.dumps({"max_time": 0, "source_counts": {},
                                "completed_sources": [], "offset": 0})))
            connection.commit()
        elif json.loads(saved[0]) != identity:
            raise ValueError("Checkpoint inputs, mapping, window size or event limit changed; use a new --checkpoint-db path. Existing checkpoint was preserved.")
        context["stage"] = "aggregation"
        max_time, source_counts = _aggregate_events(
            input_dir, connection, window_seconds=window_hours * HOURS,
            max_events=max_events, progress_every=progress_every,
            checkpoint_every=checkpoint_every, context=context,
        )
        context.update(stage="build_rows", operation="build_rows")
        # Aggregation context no longer describes the active input during this phase.
        context.pop("input_path", None)
        context.pop("source", None)
        rows, label_counts, groups = _build_rows(
            connection, redteam, max_time=max_time,
            lookback_seconds=lookback_hours * HOURS,
            horizon_seconds=horizon_hours * HOURS,
            window_seconds=window_hours * HOURS,
            disk_backed=True, context=context,
        )
        return _export(input_dir, output_path, rows, label_counts, groups, source_counts, max_time,
                       lookback_hours, horizon_hours, window_hours, train_fraction, validation_fraction, context)
    finally:
        connection.close()


def _export(input_dir, output_path, rows, label_counts, groups, source_counts, max_time,
            lookback_hours, horizon_hours, window_hours, train_fraction, validation_fraction, context):
    context.update(stage="export", operation="hash_and_write_outputs")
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
    with temporary_output.open("w", encoding="utf-8") as stream:
        json.dump(dataset, stream, indent=2, sort_keys=True)
        stream.write("\n")
    temporary_output.replace(output_path)
    digest = hashlib.sha256()
    for chunk in json.JSONEncoder(sort_keys=True, separators=(",", ":")).iterencode(dataset):
        digest.update(chunk.encode())
    manifest = {"schema_version": 1, "dataset_sha256": digest.hexdigest(),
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
    parser.add_argument("--checkpoint-every", type=int, default=DEFAULT_CHECKPOINT_EVERY,
                        help="Commit aggregation progress every N events (default: 100000)")
    parser.add_argument("--checkpoint-db", type=Path,
                        help="Persistent SQLite workspace; defaults to OUTPUT with .checkpoint.sqlite3 suffix")
    args = parser.parse_args(argv)
    try:
        result = convert(args.input_dir, args.output, lookback_hours=args.lookback_hours,
                         horizon_hours=args.horizon_hours, window_hours=args.window_hours,
                         max_events=args.max_events, progress_every=args.progress_every,
                         checkpoint_every=args.checkpoint_every, checkpoint_db=args.checkpoint_db)
    except (OSError, ValueError, sqlite3.Error) as exc:
        print(f"LANL Cyber1 conversion: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

