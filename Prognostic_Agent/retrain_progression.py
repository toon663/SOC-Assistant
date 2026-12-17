"""Quality-gated candidate retraining for the Prognostic progression model."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import sys

from .private_paths import PRIVATE_DIR
from .storage import storage_time
from .training_dataset import build_dataset
from .train_progression import train


DEFAULT_DB = PRIVATE_DIR / "training" / "progression.sqlite3"
DEFAULT_CANDIDATE = PRIVATE_DIR / "models" / "progression_model.candidate.joblib"
DEFAULT_METADATA = PRIVATE_DIR / "models" / "progression_model.candidate.json"
DEFAULT_REPORT = PRIVATE_DIR / "models" / "progression_retraining_report.json"


def _quality_gate(dataset, *, min_rows, min_positive, min_negative):
    rows = dataset.get("rows", [])
    positives = sum(row.get("escalates_within_24h") == 1 for row in rows)
    negatives = sum(row.get("escalates_within_24h") == 0 for row in rows)
    if len(rows) < min_rows:
        raise ValueError(f"only {len(rows)} labeled rows; need at least {min_rows}")
    if positives < min_positive:
        raise ValueError(f"only {positives} positive rows; need at least {min_positive}")
    if negatives < min_negative:
        raise ValueError(f"only {negatives} negative rows; need at least {min_negative}")
    return {"rows": len(rows), "positive": positives, "negative": negatives,
            "positive_rate": round(positives / len(rows), 6)}


def _drift(previous, candidate):
    prior_rate = ((previous.get("metrics") or {}).get("train") or {}).get("positive_rate")
    current_rate = ((candidate.get("metrics") or {}).get("train") or {}).get("positive_rate")
    report = {"positive_rate": {"previous": prior_rate, "candidate": current_rate}}
    if prior_rate is not None and current_rate is not None:
        report["positive_rate"]["absolute_delta"] = round(current_rate - prior_rate, 6)
    feature_drift = {}
    for name, current in (candidate.get("feature_stats") or {}).items():
        old = (previous.get("feature_stats") or {}).get(name, {})
        if old.get("mean") is not None and current.get("mean") is not None:
            feature_drift[name] = {"previous_mean": old["mean"], "candidate_mean": current["mean"],
                                   "absolute_delta": round(current["mean"] - old["mean"], 6)}
    report["feature_means"] = feature_drift
    return report


def retrain(db_path=DEFAULT_DB, *, environment, as_of, candidate_path=DEFAULT_CANDIDATE,
            metadata_path=DEFAULT_METADATA, report_path=DEFAULT_REPORT,
            active_metadata_path=None, min_rows=50, min_positive=10, min_negative=10):
    db_path, candidate_path, metadata_path, report_path = map(Path, (db_path, candidate_path, metadata_path, report_path))
    as_of = as_of or storage_time(datetime.now(timezone.utc))
    with sqlite3.connect(db_path) as connection:
        dataset = build_dataset(connection, environment, as_of=as_of)
    quality = _quality_gate(dataset, min_rows=min_rows, min_positive=min_positive, min_negative=min_negative)
    dataset_path = metadata_path.with_suffix(".dataset.json")
    dataset_path.parent.mkdir(parents=True, exist_ok=True)
    dataset_path.write_text(json.dumps(dataset, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    candidate = train(dataset_path, candidate_path, metadata_path)
    previous = {}
    if active_metadata_path and Path(active_metadata_path).is_file():
        previous = json.loads(Path(active_metadata_path).read_text(encoding="utf-8"))
    report = {
        "schema_version": 1,
        "response_type": "progression_retraining_report",
        "environment": environment,
        "as_of": as_of,
        "quality_gate": quality,
        "candidate_model": str(candidate_path),
        "candidate_metadata": str(metadata_path),
        "training_dataset": str(dataset_path),
        "candidate_metadata_content": candidate,
        "drift": _drift(previous, candidate) if previous else {"status": "no_previous_model"},
        "promotion": {"performed": False, "reason": "manual_approval_required"},
    }
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", type=Path, default=DEFAULT_DB)
    parser.add_argument("--environment", choices=("test", "demo", "production"), required=True)
    parser.add_argument("--as-of")
    parser.add_argument("--candidate-model", type=Path, default=DEFAULT_CANDIDATE)
    parser.add_argument("--candidate-metadata", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--active-metadata", type=Path)
    parser.add_argument("--report", type=Path, default=DEFAULT_REPORT)
    parser.add_argument("--min-rows", type=int, default=50)
    parser.add_argument("--min-positive", type=int, default=10)
    parser.add_argument("--min-negative", type=int, default=10)
    args = parser.parse_args(argv)
    try:
        report = retrain(args.db, environment=args.environment, as_of=args.as_of,
                         candidate_path=args.candidate_model, metadata_path=args.candidate_metadata,
                         active_metadata_path=args.active_metadata, report_path=args.report,
                         min_rows=args.min_rows, min_positive=args.min_positive, min_negative=args.min_negative)
    except (OSError, ValueError, sqlite3.Error, ImportError, RuntimeError) as exc:
        print(f"progression retraining: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"quality_gate": report["quality_gate"], "drift": report["drift"],
                      "promotion": report["promotion"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

