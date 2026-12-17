import unittest

from Prognostic_Agent.retrain_progression import _drift, _quality_gate


class RetrainProgressionTests(unittest.TestCase):
    def test_quality_gate_requires_enough_both_labels(self):
        dataset = {"rows": [{"escalates_within_24h": 1}] * 3 + [{"escalates_within_24h": 0}] * 3}
        with self.assertRaisesRegex(ValueError, "at least 10"):
            _quality_gate(dataset, min_rows=6, min_positive=10, min_negative=2)

    def test_quality_gate_reports_distribution(self):
        dataset = {"rows": [{"escalates_within_24h": 1}] * 2 + [{"escalates_within_24h": 0}] * 3}
        result = _quality_gate(dataset, min_rows=5, min_positive=2, min_negative=3)
        self.assertEqual(result, {"rows": 5, "positive": 2, "negative": 3, "positive_rate": 0.4})

    def test_drift_compares_previous_and_candidate_means(self):
        result = _drift(
            {"metrics": {"train": {"positive_rate": 0.4}}, "feature_stats": {"triage_score": {"mean": 20}}},
            {"metrics": {"train": {"positive_rate": 0.5}}, "feature_stats": {"triage_score": {"mean": 30}}},
        )
        self.assertEqual(result["positive_rate"]["absolute_delta"], 0.1)
        self.assertEqual(result["feature_means"]["triage_score"]["absolute_delta"], 10)

