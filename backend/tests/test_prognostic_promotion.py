import unittest

from backend.prognostic_promotion import evaluate_promotion


class PrognosticPromotionTests(unittest.TestCase):
    def test_shadow_and_advisory_are_non_authoritative(self):
        self.assertEqual(evaluate_promotion("shadow")["effective_engine"], "compare")
        self.assertEqual(evaluate_promotion("analyst")["effective_engine"], "compare")

    def test_higher_stage_requires_approved_artifact(self):
        result = evaluate_promotion("bi", "missing-model.joblib", "missing-approval.json")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["effective_engine"], "legacy")

    def test_invalid_stage_falls_back(self):
        result = evaluate_promotion("uncontrolled", "model", "approval")
        self.assertFalse(result["allowed"])
        self.assertEqual(result["reason"], "invalid_promotion_stage")

