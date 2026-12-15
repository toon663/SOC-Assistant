import unittest

from agents import (
    AnalystAgent,
    DemoExternalSystems,
    PrognosticAgent,
    SecurityEvent,
    SentinelAgent,
    Severity,
    incident_from_dict,
    incident_to_dict,
    utc_now,
)
from playbooks import asset_weighted_score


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

    def test_asset_weighted_score_raises_only_critical_assets(self):
        forecast = {"forecast_score": 50.0}
        self.assertEqual(asset_weighted_score(forecast, {"criticality": "high"}), 70.0)
        self.assertEqual(asset_weighted_score(forecast, {"criticality": "normal"}), 50.0)
        self.assertEqual(asset_weighted_score({"forecast_score": 90}, {"criticality": "high"}), 100.0)
        self.assertEqual(asset_weighted_score({}, {}), 0.0)

    def test_incidents_stored_with_business_impact_still_load(self):
        stored = incident_to_dict(SentinelAgent().detect_anomaly([self.event()]))
        stored.update(business_impact={"impact_score": 70.0}, metrics={"incident_count": 1})
        self.assertEqual(incident_from_dict(stored).incident_id, stored["incident_id"])

