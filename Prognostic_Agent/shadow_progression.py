"""Compare learned progression predictions with the deterministic baseline."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .progression_model import load_progression_model
from .train_progression import dataset_hash, load_training_rows


def _metrics(labels, scores, threshold):
    from sklearn.metrics import average_precision_score, brier_score_loss, f1_score, precision_score, recall_score, roc_auc_score
    decisions = [int(score >= threshold) for score in scores]
    return {
        "rows": len(labels),
        "positive_rate": round(sum(labels) / len(labels), 6),
        "threshold": threshold,
        "precision": round(float(precision_score(labels, decisions, zero_division=0)), 6),
        "recall": round(float(recall_score(labels, decisions, zero_division=0)), 6),
        "f1": round(float(f1_score(labels, decisions, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(labels, scores)), 6),
        "average_precision": round(float(average_precision_score(labels, scores)), 6),
        "brier_score": round(float(brier_score_loss(labels, scores)), 6),
    }


def _calibration(labels, scores, bins=10):
    result = []
    for index in range(bins):
        lower, upper = index / bins, (index + 1) / bins
        selected = [(label, score) for label, score in zip(labels, scores)
                    if lower <= score < upper or (index == bins - 1 and score == upper)]
        if selected:
            result.append({"lower": lower, "upper": upper, "rows": len(selected),
                           "mean_predicted": round(sum(score for _, score in selected) / len(selected), 6),
                           "observed_rate": round(sum(label for label, _ in selected) / len(selected), 6)})
    return result


def evaluate(dataset_path, model_path, *, baseline_threshold=50):
    dataset, rows = load_training_rows(dataset_path)
    model = load_progression_model(str(model_path))
    labels = [row["label"] for row in rows]
    learned_scores = [model.predict_features(row["features"])["probability"] for row in rows]
    learned = _metrics(labels, learned_scores, 0.5)
    baseline_rows = [row for row in rows if isinstance(row.get("baseline_score"), (int, float))]
    baseline_scores = [row["baseline_score"] / 100 for row in baseline_rows]
    baseline_labels = [row["label"] for row in baseline_rows]
    baseline = _metrics(baseline_labels, baseline_scores, baseline_threshold / 100) if len({*baseline_labels}) == 2 else None
    disagreements = sum(
        (row.get("baseline_score") is not None and row["baseline_score"] >= baseline_threshold) != (score >= 0.5)
        for row, score in zip(rows, learned_scores)
    )
    return {
        "schema_version": 1,
        "response_type": "progression_shadow_report",
        "dataset": {"path": str(Path(dataset_path)), "sha256": dataset_hash(dataset), "rows": len(rows)},
        "model": model.metadata,
        "learned": {**learned, "calibration": _calibration(labels, learned_scores)},
        "baseline": baseline,
        "baseline_rows": len(baseline_rows),
        "decision_disagreements": disagreements,
        "decision_disagreement_rate": round(disagreements / len(rows), 6),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--baseline-threshold", type=float, default=50)
    args = parser.parse_args(argv)
    try:
        report = evaluate(args.input, args.model, baseline_threshold=args.baseline_threshold)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        print(f"progression shadow evaluation: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"learned": report["learned"], "baseline": report["baseline"],
                      "decision_disagreements": report["decision_disagreements"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

