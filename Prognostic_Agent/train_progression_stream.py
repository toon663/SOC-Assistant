"""Memory-bounded logistic training from completed LANL SQLite training rows.

The conversion database is opened read-only. No raw events are reprocessed and
the large exported JSON file is never loaded. Artifacts remain offline candidates.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sqlite3

from .model_features import FEATURE_NAMES, validate_features
from .train_progression import DEFAULT_MODEL, DEFAULT_METADATA


def _status(path, state, message):
    if path is not None:
        Path(path).write_text(json.dumps({"state": state, "message": message,
            "training_pid": os.getpid(), "updated_at": datetime.now(timezone.utc).isoformat()}, indent=2) + "\n", encoding="utf-8")


def _batches(connection, groups, batch_size, *, validate=False):
    import numpy as np

    matrix = np.empty((batch_size, len(FEATURE_NAMES)), dtype=np.float64)
    labels = np.empty(batch_size, dtype=np.int8)
    training = np.empty(batch_size, dtype=bool)
    size = 0
    # Table scan avoids a second index traversal for each of 107 million rows.
    for (payload,) in connection.execute("SELECT payload FROM generated_rows"):
        row = json.loads(payload)
        label = row["escalates_within_24h"]
        if type(label) is not int or label not in (0, 1):
            raise ValueError("invalid training label in checkpoint")
        features = validate_features(row["features"]) if validate else row["features"]
        matrix[size] = [features.get(name, float("nan")) for name in FEATURE_NAMES]
        labels[size] = label
        training[size] = groups[row["group_id"]]
        size += 1
        if size == batch_size:
            yield matrix, labels, training
            size = 0
    if size:
        yield matrix[:size], labels[:size], training[:size]


class _Metrics:
    """Exact threshold/Brier metrics; explicitly binned ROC and PR areas."""

    def __init__(self, bins=65536):
        import numpy as np
        self.bins = bins
        self.hist = np.zeros((2, bins), dtype=np.int64)
        self.confusion = np.zeros((2, 2), dtype=np.int64)
        self.squared_error = 0.0

    def update(self, actual, probabilities):
        import numpy as np
        if not np.isfinite(probabilities).all():
            raise ValueError("model produced non-finite probabilities")
        indices = np.minimum((probabilities * self.bins).astype(np.int64), self.bins - 1)
        for label in (0, 1):
            self.hist[label] += np.bincount(indices[actual == label], minlength=self.bins)
        predicted = (probabilities >= 0.5).astype(np.int8)
        self.confusion += np.bincount(actual * 2 + predicted, minlength=4).reshape(2, 2)
        self.squared_error += float(((probabilities - actual) ** 2).sum())

    def result(self):
        import numpy as np
        tn, fp, fn, tp = map(int, self.confusion.ravel())
        positives, negatives = tp + fn, tn + fp
        if not positives or not negatives:
            raise ValueError("evaluation partition must contain both labels")
        tps = np.cumsum(self.hist[1, ::-1], dtype=np.float64)
        fps = np.cumsum(self.hist[0, ::-1], dtype=np.float64)
        precision_curve = np.divide(tps, tps + fps, out=np.zeros_like(tps), where=tps + fps > 0)
        recall_increments = self.hist[1, ::-1] / positives
        # Trapezoids treat all scores within a bin as ties.
        roc = float(np.sum((tps + np.r_[0.0, tps[:-1]]) * self.hist[0, ::-1]) / (2 * positives * negatives))
        precision = tp / (tp + fp) if tp + fp else 0.0
        recall = tp / positives
        return {"rows": positives + negatives, "positives": positives, "negatives": negatives,
                "positive_rate": positives / (positives + negatives), "threshold": 0.5,
                "precision": precision, "recall": recall,
                "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
                "brier_score": self.squared_error / (positives + negatives),
                "roc_auc": roc, "average_precision": float(np.dot(precision_curve, recall_increments)),
                "confusion_matrix": [[tn, fp], [fn, tp]],
                "ranking_metrics_method": "equal_width_probability_histogram", "ranking_metrics_bins": self.bins}


def train(checkpoint_db, manifest_path, model_path=DEFAULT_MODEL, metadata_path=DEFAULT_METADATA,
          *, batch_size=25000, epochs=1, test_fraction=0.2, status_path=None, split_note=None):
    import numpy as np
    import joblib
    from sklearn.impute import MissingIndicator, SimpleImputer
    from sklearn.linear_model import SGDClassifier
    from sklearn.pipeline import FeatureUnion, Pipeline
    from sklearn.preprocessing import StandardScaler
    from threadpoolctl import threadpool_limits

    if batch_size < 1 or epochs < 1 or not 0 < test_fraction < 1:
        raise ValueError("positive batch size/epochs and test fraction between 0 and 1 required")
    checkpoint_db = Path(checkpoint_db).resolve()
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8-sig"))
    if manifest.get("schema_version") != 1 or manifest.get("source_metadata", {}).get("horizon_hours") != 24:
        raise ValueError("a completed 24-hour LANL conversion manifest is required")
    if len(manifest.get("dataset_sha256", "")) != 64:
        raise ValueError("conversion manifest has no dataset fingerprint")
    started = datetime.now(timezone.utc).isoformat()
    _status(status_path, "scaling", "Validating completed rows and fitting train-only scaling in batches.")
    with closing(sqlite3.connect(checkpoint_db.as_uri() + "?mode=ro", uri=True)) as connection, threadpool_limits(limits=2):
        connection.executescript("PRAGMA cache_size=-32768; PRAGMA temp_store=FILE; PRAGMA mmap_size=0; BEGIN;")
        state = json.loads(connection.execute("SELECT progress FROM conversion_state WHERE id=1").fetchone()[0])
        if set(state["completed_sources"]) != {"auth", "proc", "dns", "flows"}:
            raise ValueError("aggregation is not complete")
        build = connection.execute("SELECT last_entity,counts FROM row_build_state WHERE id=1").fetchone()
        if not build or build[0] != connection.execute("SELECT max(entity) FROM buckets").fetchone()[0]:
            raise ValueError("row building is not complete")
        if json.loads(build[1]) != manifest["label_counts"] or state["source_counts"] != manifest["source_counts"]:
            raise ValueError("checkpoint does not match the conversion manifest")
        ordered = connection.execute("SELECT group_id FROM generated_groups ORDER BY first_time,group_id").fetchall()
        if len(ordered) < 2:
            raise ValueError("at least two incident groups required")
        test_count = min(len(ordered) - 1, max(1, round(len(ordered) * test_fraction)))
        groups = {name: index < len(ordered) - test_count for index, (name,) in enumerate(ordered)}
        del ordered
        preprocessing = FeatureUnion([
            ("values", SimpleImputer(strategy="constant", fill_value=0, keep_empty_features=True)),
            ("missing", MissingIndicator(features="all")),
        ])
        scaler = StandardScaler()
        counts = np.zeros((2, 2), dtype=np.int64)  # test/train x negative/positive
        processed = 0
        fitted = False
        print("Streaming training: pass 1/3 - validation and train-only scaling", flush=True)
        for matrix, labels, mask in _batches(connection, groups, batch_size, validate=True):
            counts += np.bincount(mask.astype(np.int8) * 2 + labels, minlength=4).reshape(2, 2)
            if mask.any():
                if not fitted:
                    preprocessing.fit(matrix[mask])
                    fitted = True
                scaler.partial_fit(preprocessing.transform(matrix[mask]))
            processed += len(labels)
            if processed % 1_000_000 < batch_size:
                print(f"Streaming training: scanned {processed:,}/{manifest['row_count']:,} rows", flush=True)
        if processed != manifest["row_count"]:
            raise ValueError("checkpoint row count does not match manifest")
        if (counts == 0).any():
            raise ValueError(f"chronological holdout must have both labels in train and test; counts={counts.tolist()}")
        if counts[:, 0].sum() != manifest["label_counts"]["negative"] or counts[:, 1].sum() != manifest["label_counts"]["positive"]:
            raise ValueError("actual row labels do not match conversion manifest")
        weights = counts[1].sum() / (2 * counts[1].astype(float))
        classifier = SGDClassifier(loss="log_loss", penalty="l2", alpha=0.0001, random_state=0,
                                   average=True, learning_rate="invscaling", eta0=0.01, power_t=0.5)
        print(f"Streaming training: labels test/train={counts.tolist()}", flush=True)
        for epoch in range(epochs):
            _status(status_path, "fitting", f"Incremental logistic fitting epoch {epoch + 1}/{epochs}.")
            processed = 0
            print(f"Streaming training: pass 2/3 - fitting epoch {epoch + 1}/{epochs}", flush=True)
            for matrix, labels, mask in _batches(connection, groups, batch_size):
                if mask.any():
                    vectors = scaler.transform(preprocessing.transform(matrix[mask]))
                    classifier.partial_fit(vectors, labels[mask], classes=np.array([0, 1]), sample_weight=weights[labels[mask]])
                processed += len(labels)
                if processed % 1_000_000 < batch_size:
                    print(f"Streaming training: epoch {epoch + 1} scanned {processed:,} rows", flush=True)
        model = Pipeline([("preprocessing", preprocessing), ("scaler", scaler), ("classifier", classifier)])
        metrics = {"train": _Metrics(), "test": _Metrics()}
        _status(status_path, "evaluating", "Evaluating training and held-out rows in batches.")
        print("Streaming training: pass 3/3 - evaluating all held-out and training rows", flush=True)
        processed = 0
        for matrix, labels, mask in _batches(connection, groups, batch_size):
            probabilities = model.predict_proba(matrix)[:, 1]
            for name, selection in (("train", mask), ("test", ~mask)):
                if selection.any():
                    metrics[name].update(labels[selection], probabilities[selection])
            processed += len(labels)
            if processed % 1_000_000 < batch_size:
                print(f"Streaming training: evaluated {processed:,} rows", flush=True)
        metadata = {
            "schema_version": 1, "model_type": "sklearn.pipeline.SGDClassifier.log_loss",
            "model_version": "progression-stream-1.0.0", "feature_schema_version": 1,
            "features": list(FEATURE_NAMES), "label": "escalates_within_24h", "horizon_hours": 24,
            "calibrated": False, "decision_threshold": 0.5,
            "split": {"method": "chronological_group_holdout", "test_fraction": test_fraction,
                      "train_groups": len(groups) - test_count, "test_groups": test_count,
                      "tie_break": "group_id", "selection_note": split_note},
            "training_data": {"path": str(checkpoint_db), "rows": processed,
                              "sha256": manifest["dataset_sha256"], "fingerprint_source": "converter_manifest",
                              "fingerprint_recomputed": False},
            "optimizer": {"method": "SGD_logistic", "epochs": epochs, "batch_size": batch_size,
                          "sample_weight": "balanced_from_training_partition_only", "random_state": 0,
                          "imputation": "constant_zero_with_all_missing_indicators", "scaling": "train_only"},
            "metrics": {name: value.result() for name, value in metrics.items()},
            "started_at": started, "trained_at": datetime.now(timezone.utc).isoformat(),
        }
    model_path, metadata_path = Path(model_path), Path(metadata_path)
    model_path.parent.mkdir(parents=True, exist_ok=True)
    metadata_path.parent.mkdir(parents=True, exist_ok=True)
    temporary_model = model_path.with_suffix(model_path.suffix + ".tmp")
    joblib.dump({"model": model, "metadata": metadata}, temporary_model)
    temporary_model.replace(model_path)
    temporary_metadata = metadata_path.with_suffix(metadata_path.suffix + ".tmp")
    temporary_metadata.write_text(json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary_metadata.replace(metadata_path)
    _status(status_path, "complete", "Streaming training complete; model saved but not deployed.")
    return metadata


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--checkpoint-db", type=Path, required=True)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--model-output", type=Path, default=DEFAULT_MODEL)
    parser.add_argument("--metadata-output", type=Path, default=DEFAULT_METADATA)
    parser.add_argument("--batch-size", type=int, default=25000)
    parser.add_argument("--epochs", type=int, default=1)
    parser.add_argument("--test-fraction", type=float, default=0.2)
    parser.add_argument("--status", type=Path)
    parser.add_argument("--split-note", help="Record any label-informed split adjustment in model metadata")
    args = parser.parse_args(argv)
    try:
        metadata = train(args.checkpoint_db, args.manifest, args.model_output, args.metadata_output,
                         batch_size=args.batch_size, epochs=args.epochs, test_fraction=args.test_fraction,
                         status_path=args.status, split_note=args.split_note)
    except BaseException as exc:
        _status(args.status, "failed", f"{type(exc).__name__}: {exc}")
        raise
    print(json.dumps(metadata["metrics"], sort_keys=True), flush=True)


if __name__ == "__main__":
    main()
