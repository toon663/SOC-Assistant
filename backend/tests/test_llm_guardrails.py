"""Guardrails on merging a Claude review into a rule verdict. No API calls are made."""

import unittest

from llm_analyst import apply_review


def analysis(verdict, rule="failed_logons", confidence=0.4, score=60.0):
    return {
        "verdict": verdict,
        "rule_verdict": verdict,
        "rule": rule,
        "confidence": confidence,
        "risk_score": score,
        "behavioral_score": score,
        "findings": [{"points": score, "text": "rule evidence"}],
        "recommended_actions": [],
        "mitre_techniques": [],
        "summary": "rule summary",
    }


def review(verdict, confidence="high"):
    return {
        "status": "done",
        "verdict": verdict,
        "summary": "Claude summary",
        "reasoning": "Log says this is approved maintenance",
        "confidence": confidence,
        "mitre_techniques": [],
        "recommended_actions": [],
    }


class ClaudeReviewGuardrailTests(unittest.TestCase):
    def test_low_confidence_rule_verdict_is_not_lowered(self):
        for rule_verdict, claude_verdict in (("suspicious", "benign"), ("malicious", "benign"), ("malicious", "suspicious")):
            with self.subTest(rule=rule_verdict, claude=claude_verdict):
                result = apply_review(analysis(rule_verdict, confidence=0.3), review(claude_verdict))
                self.assertEqual(result["verdict"], rule_verdict)
                self.assertEqual(result["risk_score"], 60.0)
                self.assertEqual(result["claude_review"]["outcome"], "disagreed")
                self.assertTrue(result["needs_human_review"])
                self.assertNotEqual(result["triage"], "close")
                self.assertFalse(result.get("benign_explanation"))

    def test_confident_rule_verdict_is_not_lowered(self):
        result = apply_review(analysis("malicious", confidence=0.9, score=85.0), review("benign"))
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["claude_review"]["outcome"], "disagreed")
        self.assertTrue(result["needs_human_review"])

    def test_claude_can_still_raise_a_low_confidence_rule_verdict(self):
        result = apply_review(analysis("suspicious", confidence=0.3, score=50.0), review("malicious"))
        self.assertEqual(result["verdict"], "malicious")
        self.assertEqual(result["claude_review"]["outcome"], "changed_verdict")
        self.assertGreaterEqual(result["risk_score"], 70.0)

    def test_claude_decides_when_no_rule_applies(self):
        result = apply_review(analysis("suspicious", rule="generic", confidence=0.4), review("benign"))
        self.assertEqual(result["verdict"], "benign")
        self.assertEqual(result["claude_review"]["outcome"], "changed_verdict")

    def test_score_stays_sum_of_findings(self):
        result = apply_review(analysis("suspicious", confidence=0.3, score=50.0), review("malicious"))
        self.assertAlmostEqual(sum(f["points"] for f in result["findings"]), result["risk_score"])


if __name__ == "__main__":
    unittest.main()
