"""Evaluate an approved/candidate model on reviewed project outcomes."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

from .benchmark_statistics import grouped_bootstrap
from .evaluate_progression import _calibration, _metrics
from .progression_model import load_progression_model
from .train_progression import dataset_hash, load_training_rows


def validate(dataset_path, model_path, *, bootstrap_iterations=1000):
    dataset, rows = load_training_rows(dataset_path)
    environment = dataset.get("environment")
    if environment == "lanl_cyber1":
        raise ValueError("project validation requires reviewed project data, not LANL data")
    model = load_progression_model(str(model_path))
    labels = [row["label"] for row in rows]
    scores = [model.predict_features(row["features"])["probability"] for row in rows]
    threshold = float(model.metadata.get("decision_threshold", 0.5))
    groups = [row["group_id"] for row in rows]
    return {
        "schema_version": 1,
        "response_type": "project_progression_validation",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {"path": str(Path(dataset_path)), "sha256": dataset_hash(dataset),
                    "environment": environment, "rows": len(rows)},
        "model": {"path": str(Path(model_path)), "version": model.metadata.get("model_version"),
                  "artifact_sha256": model.artifact_sha256},
        "metrics": _metrics(labels, scores, threshold),
        "calibration": _calibration(labels, scores),
        "bootstrap_95": grouped_bootstrap(labels, scores, groups,
                                           iterations=bootstrap_iterations, threshold=threshold),
        "threshold": threshold,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--bootstrap-iterations", type=int, default=1000)
    args = parser.parse_args(argv)
    try:
        report = validate(args.input, args.model, bootstrap_iterations=args.bootstrap_iterations)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        print(f"project progression validation: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(report["metrics"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
