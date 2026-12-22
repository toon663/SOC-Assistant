"""Runtime loader for the approved supervised progression model."""

from __future__ import annotations

from functools import lru_cache
import hashlib
import math
from pathlib import Path

from .model_features import FEATURE_NAMES, extract_features


class ProgressionModelUnavailable(RuntimeError):
    """The optional learned model cannot be used for this forecast."""

    def __init__(self, code):
        self.code = code
        super().__init__(code)


class ProgressionModel:
    def __init__(self, bundle, artifact_sha256):
        if not isinstance(bundle, dict) or bundle.get("model") is None:
            raise ProgressionModelUnavailable("model_bundle_invalid")
        metadata = bundle.get("metadata")
        if not isinstance(metadata, dict) or metadata.get("schema_version") != 1:
            raise ProgressionModelUnavailable("model_metadata_invalid")
        if metadata.get("features") != list(FEATURE_NAMES):
            raise ProgressionModelUnavailable("model_feature_schema_mismatch")
        if metadata.get("label") != "escalates_within_24h":
            raise ProgressionModelUnavailable("model_label_mismatch")
        if not callable(getattr(bundle["model"], "predict_proba", None)):
            raise ProgressionModelUnavailable("model_predictor_invalid")
        self.model = bundle["model"]
        self.metadata = metadata
        self.artifact_sha256 = artifact_sha256

    def predict(self, payload, *, as_of):
        try:
            features = extract_features(payload, as_of=as_of)
        except (TypeError, ValueError) as exc:
            raise ProgressionModelUnavailable("model_feature_extraction_failed") from exc
        return self.predict_features(features)

    def predict_features(self, features):
        vector = [[features.get(name, float("nan")) for name in FEATURE_NAMES]]
        try:
            probability = float(self.model.predict_proba(vector)[0][1])
        except (IndexError, TypeError, ValueError, AttributeError) as exc:
            raise ProgressionModelUnavailable("model_prediction_failed") from exc
        if not math.isfinite(probability) or not 0 <= probability <= 1:
            raise ProgressionModelUnavailable("model_probability_invalid")
        threshold = self.metadata.get("decision_threshold", 0.5)
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
            raise ProgressionModelUnavailable("model_threshold_invalid")
        return {
            "probability": round(probability, 6),
            "risk_score": round(probability * 100, 2),
            "horizon_hours": 24,
            "threshold": round(float(threshold), 6),
            "prediction": "escalation_likely" if probability >= threshold else "escalation_not_likely",
            "method": "supervised_progression_model",
            "model_version": self.metadata.get("model_version"),
            "feature_schema_version": self.metadata.get("feature_schema_version"),
            "artifact_sha256": self.artifact_sha256,
            "features_present": sorted(features),
        }


@lru_cache(maxsize=4)
def load_progression_model(path):
    path = Path(path)
    if not path.is_file():
        raise ProgressionModelUnavailable("model_artifact_missing")
    try:
        raw = path.read_bytes()
        import joblib
        bundle = joblib.load(path)
    except (OSError, ImportError, ValueError, TypeError, EOFError) as exc:
        raise ProgressionModelUnavailable("model_artifact_unreadable") from exc
    return ProgressionModel(bundle, hashlib.sha256(raw).hexdigest())

