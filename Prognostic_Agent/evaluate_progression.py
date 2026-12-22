"""Leakage-safe benchmark for the 24-hour Prognostic progression model.

All candidates use the same chronological group holdout. The final test set is
never used to choose a threshold or fit a scaler. This command is offline and
does not modify the deployed model artifact.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
from time import perf_counter

from .model_features import FEATURE_NAMES
from .benchmark_statistics import grouped_bootstrap
from .train_progression import chronological_three_way_split, dataset_hash, load_training_rows


def _metrics(labels, probabilities, threshold=0.5):
    from sklearn.metrics import average_precision_score, brier_score_loss, f1_score, precision_score, recall_score, roc_auc_score
    decisions = [int(value >= threshold) for value in probabilities]
    return {
        "rows": len(labels),
        "positive_rate": round(sum(labels) / len(labels), 6),
        "threshold": round(float(threshold), 6),
        "precision": round(float(precision_score(labels, decisions, zero_division=0)), 6),
        "recall": round(float(recall_score(labels, decisions, zero_division=0)), 6),
        "f1": round(float(f1_score(labels, decisions, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(labels, probabilities)), 6),
        "average_precision": round(float(average_precision_score(labels, probabilities)), 6),
        "brier_score": round(float(brier_score_loss(labels, probabilities)), 6),
    }


def _calibration(labels, probabilities, bins=10):
    expected = []
    for index in range(bins):
        lower, upper = index / bins, (index + 1) / bins
        selected = [(label, score) for label, score in zip(labels, probabilities)
                    if lower <= score < upper or (index == bins - 1 and score == upper)]
        if selected:
            mean_predicted = sum(score for _, score in selected) / len(selected)
            observed = sum(label for label, _ in selected) / len(selected)
            expected.append({"lower": lower, "upper": upper, "rows": len(selected),
                             "mean_predicted": round(mean_predicted, 6),
                             "observed_rate": round(observed, 6)})
    error = sum(abs(item["mean_predicted"] - item["observed_rate"]) * item["rows"] for item in expected)
    return {"bins": expected, "expected_calibration_error": round(error / len(labels), 6)}


def _fit_pipeline(feature_names):
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=0)),
    ]), feature_names


def _matrix_for(rows, feature_names):
    return [[row["features"].get(name, float("nan")) for name in feature_names] for row in rows]


def _fit_probability_model(name, train_rows, test_rows, feature_names):
    model, _ = _fit_pipeline(feature_names)
    model.fit(_matrix_for(train_rows, feature_names), [row["label"] for row in train_rows])
    started = perf_counter()
    probabilities = model.predict_proba(_matrix_for(test_rows, feature_names))[:, 1].tolist()
    elapsed = (perf_counter() - started) * 1000
    return name, probabilities, {"inference_ms": round(elapsed, 3), "features": list(feature_names)}


def _evaluate_candidate(name, labels, probabilities, details=None):
    result = {"name": name, "metrics": _metrics(labels, probabilities),
              "calibration": _calibration(labels, probabilities)}
    if details:
        result.update(details)
    return result


def _select_threshold(labels, probabilities):
    best = (0.5, -1.0)
    for index in range(1, 100):
        threshold = index / 100
        score = _metrics(labels, probabilities, threshold)["f1"]
        if score > best[1]:
            best = (threshold, score)
    return best[0]


def evaluate(dataset_path, *, test_fraction=0.15, validation_fraction=0.15, bootstrap_iterations=1000):
    dataset, rows = load_training_rows(dataset_path)
    train_rows, validation_rows, test_rows = chronological_three_way_split(
        rows, validation_fraction=validation_fraction, test_fraction=test_fraction
    )
    labels = [row["label"] for row in test_rows]
    prevalence = sum(row["label"] for row in train_rows) / len(train_rows)
    candidates = [_evaluate_candidate(
        "majority_prevalence", labels, [prevalence] * len(test_rows),
        {"training_prevalence": round(prevalence, 6)},
    )]

    baseline_rows = [row for row in test_rows if row.get("baseline_score") is not None]
    if len(baseline_rows) == len(test_rows):
        candidates.append(_evaluate_candidate(
            "deterministic_baseline", labels,
            [row["baseline_score"] / 100 for row in test_rows],
            {"threshold_basis": "baseline_score >= 50"},
        ))

    reduced = ("triage_score", "event_count")
    name, validation_probabilities, details = _fit_probability_model("reduced_logistic", train_rows, validation_rows, reduced)
    threshold = _select_threshold([row["label"] for row in validation_rows], validation_probabilities)
    name, probabilities, details = _fit_probability_model(name, train_rows, test_rows, reduced)
    candidate = _evaluate_candidate(name, labels, probabilities, {**details, "threshold_selected_on": "validation", "decision_threshold": threshold})
    candidate["metrics"] = _metrics(labels, probabilities, threshold)
    candidate["bootstrap_95"] = grouped_bootstrap(labels, probabilities, [row["group_id"] for row in test_rows], iterations=bootstrap_iterations, threshold=threshold)
    candidates.append(candidate)

    name, validation_probabilities, details = _fit_probability_model("full_logistic", train_rows, validation_rows, FEATURE_NAMES)
    threshold = _select_threshold([row["label"] for row in validation_rows], validation_probabilities)
    name, probabilities, details = _fit_probability_model(name, train_rows, test_rows, FEATURE_NAMES)
    candidate = _evaluate_candidate(name, labels, probabilities, {**details, "threshold_selected_on": "validation", "decision_threshold": threshold})
    candidate["metrics"] = _metrics(labels, probabilities, threshold)
    candidate["bootstrap_95"] = grouped_bootstrap(labels, probabilities, [row["group_id"] for row in test_rows], iterations=bootstrap_iterations, threshold=threshold)
    candidates.append(candidate)
    return {
        "schema_version": 1,
        "response_type": "progression_benchmark_report",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {"path": str(Path(dataset_path)), "sha256": dataset_hash(dataset), "rows": len(rows)},
        "split": {"method": "chronological_three_way_group_holdout", "test_fraction": test_fraction,
                  "validation_fraction": validation_fraction, "train_rows": len(train_rows),
                  "validation_rows": len(validation_rows), "test_rows": len(test_rows),
                  "train_groups": len({row["group_id"] for row in train_rows}),
                  "validation_groups": len({row["group_id"] for row in validation_rows}),
                  "test_groups": len({row["group_id"] for row in test_rows})},
        "label": "escalates_within_24h",
        "candidates": candidates,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--test-fraction", type=float, default=0.2)
    parser.add_argument("--validation-fraction", type=float, default=0.15)
    parser.add_argument("--bootstrap-iterations", type=int, default=1000)
    parser.add_argument("--html-output", type=Path)
    args = parser.parse_args(argv)
    try:
        report = evaluate(args.input, test_fraction=args.test_fraction,
                          validation_fraction=args.validation_fraction,
                          bootstrap_iterations=args.bootstrap_iterations)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        if args.html_output:
            rows = "".join(
                "<tr><td>{}</td>{}</tr>".format(
                    item["name"],
                    "".join(f"<td>{item['metrics'].get(key, '')}</td>" for key in ("roc_auc", "average_precision", "precision", "recall", "f1", "brier_score")),
                ) for item in report["candidates"]
            )
            html = """<!doctype html><meta charset='utf-8'><title>Prognostic benchmark</title>
<h1>Prognostic progression benchmark</h1>
<p>Dataset: {dataset}</p><p>Split: {split}</p>
<table border='1' cellspacing='0' cellpadding='4'><thead><tr><th>Candidate</th>
<th>ROC-AUC</th><th>PR-AUC</th><th>Precision</th><th>Recall</th><th>F1</th><th>Brier</th></tr></thead>
<tbody>{rows}</tbody></table>""".format(dataset=report["dataset"]["path"], split=report["split"]["method"], rows=rows)
            args.html_output.parent.mkdir(parents=True, exist_ok=True)
            args.html_output.write_text(html, encoding="utf-8")
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        print(f"progression benchmark: {exc}")
        return 1
    print(json.dumps({item["name"]: item["metrics"] for item in report["candidates"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
