import unittest

from Prognostic_Agent.model_features import extract_features, validate_features


class ModelFeatureTests(unittest.TestCase):
    def test_extracts_only_prediction_time_features(self):
        result = extract_features({
            "anomaly_score": 0.8,
            "events": [{"timestamp": "2026-01-01T12:00:00Z"}],
            "risk_analysis": {
                "behavioral_score": 70,
                "correlations": [{"incident_id": "other"}],
                "technique_evidence": {"T1059": ["event-1"]},
            },
            "escalation_at": "2026-01-01T13:00:00Z",
        }, as_of="2026-01-01T13:30:00Z")
        self.assertEqual(result["triage_score"], 70.0)
        self.assertEqual(result["detector_score"], 0.8)
        self.assertEqual(result["event_count"], 1)
        self.assertEqual(result["fresh_evidence_ratio"], 1.0)
        self.assertNotIn("escalation_at", result)

    def test_missing_context_is_not_fabricated(self):
        result = extract_features({"risk_analysis": {}, "events": []})
        self.assertEqual(result, {"event_count": 0, "correlation_count": 0})

    def test_rejects_unknown_and_boolean_features(self):
        with self.assertRaises(ValueError):
            validate_features({"future_label": 1})
        with self.assertRaises(ValueError):
            validate_features({"triage_score": True})

