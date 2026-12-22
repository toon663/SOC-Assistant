import unittest
import hashlib
import json
from pathlib import Path
import uuid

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

    def test_metrics_below_gate_block_promotion(self):
        directory = Path.cwd() / (".promotion-test-" + uuid.uuid4().hex)
        directory.mkdir()
        model = directory / "model.joblib"
        approval = directory / "approval.json"
        try:
            model.write_bytes(b"model")
            digest = hashlib.sha256(b"model").hexdigest()
            approval.write_text(json.dumps({
                "stage": "orchestrator", "artifact_sha256": digest, "approved_by": "reviewer",
                "metrics": {"test": {"roc_auc": 0.79, "f1": 0.70, "brier_score": 0.20}},
            }))
            result = evaluate_promotion("orchestrator", model, approval,
                                       {"roc_auc": 0.80, "f1": 0.70, "brier_score": 0.20})
            self.assertFalse(result["allowed"])
            self.assertEqual(result["reason"], "evaluation_metrics_below_gate")
        finally:
            model.unlink(missing_ok=True)
            approval.unlink(missing_ok=True)
            directory.rmdir()

