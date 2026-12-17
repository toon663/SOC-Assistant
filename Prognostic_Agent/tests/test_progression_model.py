import unittest

from Prognostic_Agent.model_features import FEATURE_NAMES
from Prognostic_Agent.progression_model import ProgressionModel, ProgressionModelUnavailable


class FakeModel:
    def predict_proba(self, rows):
        self.rows = rows
        return [[0.2, 0.8] for _ in rows]


class ProgressionModelTests(unittest.TestCase):
    def bundle(self, **changes):
        metadata = {
            "schema_version": 1,
            "features": list(FEATURE_NAMES),
            "label": "escalates_within_24h",
            "model_version": "test-model",
            "feature_schema_version": 1,
        }
        metadata.update(changes)
        return {"model": FakeModel(), "metadata": metadata}

    def test_prediction_returns_probability_and_provenance(self):
        result = ProgressionModel(self.bundle(), "abc").predict(
            {"events": [], "risk_analysis": {}}, as_of="2026-01-01T00:00:00Z"
        )
        self.assertEqual(result["probability"], 0.8)
        self.assertEqual(result["risk_score"], 80.0)
        self.assertEqual(result["model_version"], "test-model")
        self.assertEqual(result["artifact_sha256"], "abc")

    def test_feature_schema_mismatch_is_rejected(self):
        with self.assertRaisesRegex(ProgressionModelUnavailable, "model_feature_schema_mismatch"):
            ProgressionModel(self.bundle(features=["event_count"]), "abc")

