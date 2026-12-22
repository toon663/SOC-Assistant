"""Build a calibrated Prognostic model artifact from a labeled dataset."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

from .model_features import FEATURE_NAMES
from .train_progression import chronological_three_way_split, dataset_hash, load_training_rows


def _matrix(rows):
    return [[row["features"].get(name, float("nan")) for name in FEATURE_NAMES] for row in rows]


def _pipeline():
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    return Pipeline([
        ("imputer", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=0)),
    ])


def _threshold(labels, probabilities):
    from sklearn.metrics import f1_score
    best = (0.5, -1.0)
    for index in range(1, 100):
        candidate = index / 100
        score = f1_score(labels, [int(value >= candidate) for value in probabilities], zero_division=0)
        if score > best[1]:
            best = (candidate, float(score))
    return best[0]


def _metrics(labels, probabilities, threshold):
    from sklearn.metrics import average_precision_score, brier_score_loss, f1_score, precision_score, recall_score, roc_auc_score
    decisions = [int(value >= threshold) for value in probabilities]
    return {
        "rows": len(labels),
        "positive_rate": round(sum(labels) / len(labels), 6),
        "threshold": threshold,
        "precision": round(float(precision_score(labels, decisions, zero_division=0)), 6),
        "recall": round(float(recall_score(labels, decisions, zero_division=0)), 6),
        "f1": round(float(f1_score(labels, decisions, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(labels, probabilities)), 6),
        "average_precision": round(float(average_precision_score(labels, probabilities)), 6),
        "brier_score": round(float(brier_score_loss(labels, probabilities)), 6),
    }


def calibrate(dataset_path, model_path, metadata_path, *, method="sigmoid"):
    dataset, rows = load_training_rows(dataset_path)
    train_rows, validation_rows, test_rows = chronological_three_way_split(rows)
    labels_train = [row["label"] for row in train_rows]
    labels_validation = [row["label"] for row in validation_rows]
    labels_test = [row["label"] for row in test_rows]

    base = _pipeline()
    base.fit(_matrix(train_rows), labels_train)
    try:
        from sklearn.calibration import CalibratedClassifierCV
        calibrated = CalibratedClassifierCV(estimator=base, method=method, cv="prefit")
    except TypeError:  # compatibility with older scikit-learn
        from sklearn.calibration import CalibratedClassifierCV
        calibrated = CalibratedClassifierCV(base_estimator=base, method=method, cv="prefit")
    calibrated.fit(_matrix(validation_rows), labels_validation)
    validation_probabilities = calibrated.predict_proba(_matrix(validation_rows))[:, 1].tolist()
    test_probabilities = calibrated.predict_proba(_matrix(test_rows))[:, 1].tolist()
    threshold = _threshold(labels_validation, validation_probabilities)
    metrics = _metrics(labels_test, test_probabilities, threshold)
    metadata = {
        "schema_version": 1,
        "model_type": "sklearn.calibrated.LogisticRegression",
        "model_version": "progression-1.1.0-calibrated",
        "feature_schema_version": 1,
        "features": list(FEATURE_NAMES),
        "label": "escalates_within_24h",
        "horizon_hours": 24,
        "calibrated": True,
        "calibration_method": method,
        "decision_threshold": threshold,
        "threshold_selection": "max_f1_on_validation",
        "split": {"method": "chronological_three_way_group_holdout",
                  "train_groups": len({row["group_id"] for row in train_rows}),
                  "validation_groups": len({row["group_id"] for row in validation_rows}),
                  "test_groups": len({row["group_id"] for row in test_rows})},
        "training_data": {"path": str(Path(dataset_path)), "sha256": dataset_hash(dataset), "rows": len(rows)},
        "metrics": {"test": metrics},
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    bundle = {"model": calibrated, "metadata": metadata}
    model_path, metadata_path = Path(model_path), Path(metadata_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    import joblib
    joblib.dump(bundle, model_path)
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model-output", type=Path, required=True)
    parser.add_argument("--metadata-output", type=Path, required=True)
    parser.add_argument("--method", choices=("sigmoid", "isotonic"), default="sigmoid")
    args = parser.parse_args(argv)
    try:
        metadata = calibrate(args.input, args.model_output, args.metadata_output, method=args.method)
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        print(f"progression calibration: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(metadata["metrics"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
