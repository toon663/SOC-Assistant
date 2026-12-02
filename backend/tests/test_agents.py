import unittest

from agents import (
    AnalystAgent,
    DemoExternalSystems,
    PrognosticAgent,
    SecurityEvent,
    SecurityOperationsPipeline,
    SentinelAgent,
    Severity,
    utc_now,
)


class RetriageTests(unittest.TestCase):
    def pending(self):
        events = [SecurityEvent(f"r-{index}", utc_now(), "test", "suspicious_login", user="alice", host="prod-db-01", severity=Severity.CRITICAL) for index in range(5)]
        pipeline = SecurityOperationsPipeline(response_model=None)
        incident = pipeline.run(events)
        self.assertEqual(incident.action_result["status"], "approval_required")
        return pipeline, incident

    def test_rejection_retriages_into_a_new_plan_without_the_rejected_actions(self):
        pipeline, incident = self.pending()
        rejected = {step["action"] for step in incident.response_plan["steps"]}
        pipeline.review_response(incident, "deny", "Ana", "Host is in a maintenance window")
        self.assertEqual(incident.action_result["status"], "approval_required")
        self.assertEqual(incident.action_result["retriage"]["approval"]["reason"], "Host is in a maintenance window")
        self.assertTrue(rejected <= set(incident.rejected_actions))
        self.assertFalse(rejected & {step["action"] for step in incident.response_plan["steps"]})

    def test_benign_after_retriage_is_resolved(self):
        pipeline, incident = self.pending()
        analyze = pipeline.analyst.analyze

        def benign(target, related=()):
            analyze(target, related)
            target.risk_analysis["verdict"] = "benign"
            return target

        pipeline.analyst.analyze = benign
        pipeline.review_response(incident, "deny", "Ana", "Expected admin activity")
        result = incident.action_result
        self.assertEqual(result["status"], "resolved")
        self.assertTrue(result["auto_resolved"])
        self.assertEqual(result["previous_status"], "approval_required")
        self.assertIn("Ana", result["resolution_note"])
        self.assertIn("Expected admin activity", result["resolution_note"])
        self.assertEqual(incident.audit_log[-1]["action"], "resolve_incident")


class AgentUnitTests(unittest.TestCase):
    def event(self, event_id="evt-1", severity=Severity.HIGH):
        return SecurityEvent(
            event_id=event_id,
            timestamp=utc_now(),
            source="test-siem",
            event_type="suspicious_login",
            user="user@example.com",
            host="prod-db-1",
            source_ip="203.0.113.5",
            severity=severity,
        )

    def test_sentinel_rejects_empty_input(self):
        with self.assertRaises(ValueError):
            SentinelAgent().detect_anomaly([])

    def test_sentinel_creates_alert(self):
        incident = SentinelAgent().detect_anomaly([self.event()])
        self.assertEqual(incident.alert["normalized_event_count"], 1)
        self.assertGreater(incident.anomaly_score, 0)

    def test_analyst_enriches_asset_and_risk(self):
        incident = SentinelAgent().detect_anomaly([self.event()])
        AnalystAgent(DemoExternalSystems()).analyze(incident)
        self.assertEqual(incident.asset_context["criticality"], "high")
        self.assertIn("risk_score", incident.risk_analysis)

    def test_prognostic_agent_produces_forecast(self):
        incident = SentinelAgent().detect_anomaly([self.event()])
        systems = DemoExternalSystems()
        AnalystAgent(systems).analyze(incident)
        PrognosticAgent(systems).forecast_risk(incident)
        self.assertIn("risk_path", incident.forecast)

