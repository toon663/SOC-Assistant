"""Train the supervised 24-hour progression model offline.

This command consumes an exported file from ``training_dataset export``.  It
never reads live backend storage and never changes the deployed forecast rules.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys

from .model_features import FEATURE_NAMES, validate_features


MODEL_SCHEMA_VERSION = 1
DEFAULT_MODEL = Path(__file__).resolve().parent / "private" / "models" / "progression_model.joblib"
DEFAULT_METADATA = Path(__file__).resolve().parent / "private" / "models" / "progression_model.json"


def _canonical_bytes(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def dataset_hash(dataset):
    return hashlib.sha256(_canonical_bytes(dataset)).hexdigest()


def _timestamp(value):
    if not isinstance(value, str):
        raise ValueError("forecast_at must be a timestamp")
    text = value.replace("Z", "+00:00")
    try:
        result = datetime.fromisoformat(text)
    except ValueError:
        raise ValueError("forecast_at must be an ISO-8601 timestamp") from None
    if result.tzinfo is None or result.utcoffset() is None:
        raise ValueError("forecast_at must be timezone-aware")
    return result.astimezone(timezone.utc)


def load_training_rows(path):
    """Load and validate only labeled, prediction-time rows from an export."""
    try:
        dataset = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"cannot read training dataset: {exc}") from None
    if not isinstance(dataset, dict) or dataset.get("schema_version") != 1 or not isinstance(dataset.get("rows"), list):
        raise ValueError("dataset must have schema_version 1 and a rows array")

    rows = []
    for index, row in enumerate(dataset["rows"]):
        if not isinstance(row, dict):
            raise ValueError(f"row {index} must be an object")
        required = {"incident_id", "group_id", "forecast_at", "features", "escalates_within_24h"}
        if not required <= row.keys():
            raise ValueError(f"row {index} is missing required fields")
        label = row["escalates_within_24h"]
        if type(label) is not int or label not in (0, 1):
            raise ValueError(f"row {index} has an invalid label")
        features = validate_features(row["features"])
        unknown = set(row) - required - {"baseline_score"}
        if unknown:
            raise ValueError(f"row {index} contains unsupported fields: {', '.join(sorted(unknown))}")
        baseline_score = row.get("baseline_score")
        if baseline_score is not None and (type(baseline_score) not in (int, float) or not 0 <= baseline_score <= 100):
            raise ValueError(f"row {index} has an invalid baseline_score")
        rows.append({
            "incident_id": str(row["incident_id"]),
            "group_id": str(row["group_id"]),
            "forecast_at": _timestamp(row["forecast_at"]),
            "features": features,
            "baseline_score": float(baseline_score) if baseline_score is not None else None,
            "label": label,
        })
    if not rows:
        raise ValueError("dataset contains no labeled rows")
    if {row["label"] for row in rows} != {0, 1}:
        raise ValueError("dataset must contain both positive and negative labels")
    return dataset, rows


def chronological_group_split(rows, test_fraction=0.2):
    """Hold out the newest groups, preventing incident-group leakage."""
    if not 0 < test_fraction < 1:
        raise ValueError("test_fraction must be between 0 and 1")
    groups = defaultdict(list)
    for row in rows:
        groups[row["group_id"]].append(row)
    ordered = sorted(groups.items(), key=lambda item: min(row["forecast_at"] for row in item[1]))
    test_count = max(1, int(round(len(ordered) * test_fraction)))
    if test_count >= len(ordered):
        test_count = len(ordered) - 1
    train_groups = {name for name, _ in ordered[:-test_count]}
    train = [row for row in rows if row["group_id"] in train_groups]
    test = [row for row in rows if row["group_id"] not in train_groups]
    if {row["label"] for row in train} != {0, 1} or {row["label"] for row in test} != {0, 1}:
        raise ValueError("chronological group split must contain both labels in train and test")
    return train, test


def chronological_three_way_split(rows, validation_fraction=0.15, test_fraction=0.15):
    """Return train, validation, and newest test groups without leakage."""
    if validation_fraction <= 0 or test_fraction <= 0 or validation_fraction + test_fraction >= 1:
        raise ValueError("validation and test fractions must be positive and leave a train split")
    groups = defaultdict(list)
    for row in rows:
        groups[row["group_id"]].append(row)
    ordered = sorted(groups.items(), key=lambda item: min(row["forecast_at"] for row in item[1]))
    if len(ordered) < 3:
        raise ValueError("three-way split requires at least three groups")
    test_count = max(1, int(round(len(ordered) * test_fraction)))
    validation_count = max(1, int(round(len(ordered) * validation_fraction)))
    if test_count + validation_count >= len(ordered):
        validation_count = 1
        test_count = 1
    train_groups = {name for name, _ in ordered[:len(ordered) - validation_count - test_count]}
    validation_groups = {name for name, _ in ordered[len(ordered) - validation_count - test_count:len(ordered) - test_count]}
    test_groups = {name for name, _ in ordered[-test_count:]}
    train = [row for row in rows if row["group_id"] in train_groups]
    validation = [row for row in rows if row["group_id"] in validation_groups]
    test = [row for row in rows if row["group_id"] in test_groups]
    for name, subset in (("train", train), ("validation", validation), ("test", test)):
        if {row["label"] for row in subset} != {0, 1}:
            raise ValueError(f"chronological three-way split {name} must contain both labels")
    return train, validation, test


def _matrix(rows):
    # NaN lets the pipeline imputer distinguish missing context from zero.
    return [[row["features"].get(name, float("nan")) for name in FEATURE_NAMES] for row in rows]


def _metrics(model, rows):
    from sklearn.metrics import average_precision_score, brier_score_loss, f1_score, precision_score, recall_score, roc_auc_score

    actual = [row["label"] for row in rows]
    probabilities = model.predict_proba(_matrix(rows))[:, 1]
    predicted = (probabilities >= 0.5).astype(int)
    return {
        "rows": len(rows),
        "positive_rate": round(sum(actual) / len(actual), 6),
        "threshold": 0.5,
        "precision": round(float(precision_score(actual, predicted, zero_division=0)), 6),
        "recall": round(float(recall_score(actual, predicted, zero_division=0)), 6),
        "f1": round(float(f1_score(actual, predicted, zero_division=0)), 6),
        "roc_auc": round(float(roc_auc_score(actual, probabilities)), 6),
        "average_precision": round(float(average_precision_score(actual, probabilities)), 6),
        "brier_score": round(float(brier_score_loss(actual, probabilities)), 6),
    }


def train(dataset_path, model_path=DEFAULT_MODEL, metadata_path=DEFAULT_METADATA, *, test_fraction=0.2):
    dataset, rows = load_training_rows(dataset_path)
    train_rows, test_rows = chronological_group_split(rows, test_fraction)
    from sklearn.impute import SimpleImputer
    from sklearn.linear_model import LogisticRegression
    from sklearn.pipeline import Pipeline
    from sklearn.preprocessing import StandardScaler
    import joblib

    model = Pipeline([
        ("imputer", SimpleImputer(strategy="median", add_indicator=True, keep_empty_features=True)),
        ("scaler", StandardScaler()),
        ("classifier", LogisticRegression(max_iter=1000, class_weight="balanced", random_state=0)),
    ])
    model.fit(_matrix(train_rows), [row["label"] for row in train_rows])
    metrics = {"train": _metrics(model, train_rows), "test": _metrics(model, test_rows)}
    feature_stats = {}
    for name in FEATURE_NAMES:
        values = [row["features"][name] for row in rows if name in row["features"]]
        feature_stats[name] = {
            "observed": len(values),
            "mean": round(sum(values) / len(values), 6) if values else None,
            "min": min(values) if values else None,
            "max": max(values) if values else None,
        }
    metadata = {
        "schema_version": MODEL_SCHEMA_VERSION,
        "model_type": "sklearn.pipeline.LogisticRegression",
        "model_version": "progression-1.0.0",
        "feature_schema_version": 1,
        "features": list(FEATURE_NAMES),
        "label": "escalates_within_24h",
        "horizon_hours": 24,
        "calibrated": False,
        "split": {"method": "chronological_group_holdout", "test_fraction": test_fraction,
                  "train_groups": len({row["group_id"] for row in train_rows}),
                  "test_groups": len({row["group_id"] for row in test_rows})},
        "training_data": {"path": str(Path(dataset_path)), "sha256": dataset_hash(dataset), "rows": len(rows)},
        "metrics": metrics,
        "feature_stats": feature_stats,
        "trained_at": datetime.now(timezone.utc).isoformat(),
    }
    model_path, metadata_path = Path(model_path), Path(metadata_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "metadata": metadata}, model_path)
    metadata_path.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return metadata


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--input", type=Path, required=True)
    parser.add_argument("--model-output", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--metadata-output", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--test-fraction", type=float, default=0.2)
    args = parser.parse_args(argv)
    try:
        metadata = train(args.input, args.model_output, args.metadata_output, test_fraction=args.test_fraction)
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        print(f"progression training: {exc}", file=sys.stderr)
        return 1
    print(json.dumps(metadata["metrics"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

