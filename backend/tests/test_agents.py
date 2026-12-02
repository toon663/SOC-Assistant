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


class FixedScores:
    """Stand-in for the trained model. No features, so decisions never write the real feedback log or model."""

    thresholds = {"isolate_endpoint": 0.5, "disable_user": 0.5, "block_ip": 0.5, "quarantine_file": 0.5}
    info = {"name": "fixed"}

    def __init__(self, **scores):
        self.scores = scores

    def features(self, incident):
        return {}

    def score(self, incident):
        return {action: self.scores.get(action, 0.0) for action in self.thresholds}

    def learn(self, features, labels, save=True):
        pass


class ActFirstTests(unittest.TestCase):
    def run_incident(self, host="ws-17", prefix="af", **scores):
        from integrations import IntegrationHub

        events = [SecurityEvent(f"{prefix}-{index}", utc_now(), "test", "suspicious_login", user="alice", host=host, severity=Severity.CRITICAL) for index in range(5)]
        systems = IntegrationHub()
        pipeline = SecurityOperationsPipeline(systems=systems, response_model=FixedScores(**scores))
        return pipeline.run(events), pipeline, systems, events

    def test_high_score_on_a_normal_host_acts_before_review(self):
        incident, _, systems, _ = self.run_incident(isolate_endpoint=0.95)
        self.assertEqual(incident.action_result["status"], "approval_required")
        first = incident.action_result["executed_first"]
        self.assertEqual([(a["action"], a["target"], a["validated"], a["act_first"]) for a in first], [("isolate_endpoint", "ws-17", True, True)])
        self.assertEqual(len(systems.edr.actions), 1)
        self.assertIn("act_first_response", [entry["action"] for entry in incident.audit_log])

    def test_high_importance_target_waits_for_approval(self):
        incident, _, systems, _ = self.run_incident(host="prod-db-01", isolate_endpoint=0.95)
        self.assertNotIn("executed_first", incident.action_result)
        self.assertEqual(systems.edr.actions, [])
        self.assertIn("high-importance", incident.response_plan["steps"][0]["act_first_reason"])

    def test_score_below_the_act_first_level_waits_for_approval(self):
        incident, _, systems, _ = self.run_incident(isolate_endpoint=0.7)
        self.assertEqual([s["action"] for s in incident.response_plan["steps"]], ["isolate_endpoint"])
        self.assertFalse(incident.response_plan["steps"][0]["act_first"])
        self.assertEqual(systems.edr.actions, [])

    def test_approval_verifies_without_running_the_action_twice(self):
        incident, pipeline, systems, _ = self.run_incident(isolate_endpoint=0.95)
        pipeline.review_response(incident, "approve", "Ana", "Confirmed compromise")
        self.assertEqual(incident.action_result["status"], "executed")
        self.assertEqual(len(systems.edr.actions), 1)
        self.assertTrue(incident.action_result["actions"][0]["act_first"])

    def test_rejection_reverts_then_retriages_without_acting_again(self):
        incident, pipeline, systems, _ = self.run_incident(isolate_endpoint=0.95)
        pipeline.review_response(incident, "deny", "Ana", "Known admin tool")
        self.assertEqual([(r["action"], r["target"]) for r in systems.edr.reverts], [("release_endpoint", "ws-17")])
        reverted = incident.action_result["retriage"]["reverted"]
        self.assertEqual([(r["action"], r["status"]) for r in reverted], [("isolate_endpoint", "reverted")])
        self.assertIn("isolate_endpoint", incident.rejected_actions)
        self.assertNotIn("executed_first", incident.action_result)
        self.assertEqual(len(systems.edr.actions), 1)

    def test_repeated_events_do_not_act_twice(self):
        from agents import incident_to_dict

        incident, pipeline, systems, events = self.run_incident(isolate_endpoint=0.95)
        again = pipeline.run(events, continues=incident_to_dict(incident))
        self.assertEqual(len(systems.edr.actions), 1)
        self.assertEqual(len(again.action_result["executed_first"]), 1)

    def test_a_failed_undo_is_reported_for_manual_follow_up(self):
        incident, pipeline, systems, _ = self.run_incident(isolate_endpoint=0.95)

        def broken(host=None):
            raise RuntimeError("EDR unreachable")

        systems.release_endpoint = broken
        pipeline.review_response(incident, "deny", "Ana", "False positive")
        reverted = incident.action_result["retriage"]["reverted"]
        self.assertEqual(reverted[0]["status"], "revert_failed")
        self.assertIn("EDR unreachable", reverted[0]["error"])

    def test_resolving_as_benign_reverts_what_is_still_in_effect(self):
        incident, pipeline, systems, _ = self.run_incident(isolate_endpoint=0.95)
        pipeline.resolve_benign(incident, "Benign after review")
        self.assertEqual(incident.action_result["status"], "resolved")
        self.assertEqual(incident.action_result["reverted"][0]["status"], "reverted")
        self.assertEqual(len(systems.edr.reverts), 1)


class SafetyControlTests(unittest.TestCase):
    def pipeline(self, **scores):
        from integrations import IntegrationHub

        systems = IntegrationHub()
        return SecurityOperationsPipeline(systems=systems, response_model=FixedScores(**scores)), systems

    def events(self, host, prefix):
        return [SecurityEvent(f"{prefix}-{index}", utc_now(), "test", "suspicious_login", user="alice", host=host, severity=Severity.CRITICAL) for index in range(5)]

    def test_this_machine_and_listed_hosts_are_never_isolated(self):
        import socket
        from models import ActionRequest
        from policy_engine import PolicyConfig, PolicyEngine, default_protected_hosts

        self.assertIn(socket.gethostname().lower().split(".")[0], default_protected_hosts())
        policy = PolicyEngine(PolicyConfig(protected_hosts=frozenset({"soc-01"})))
        request = ActionRequest(action="isolate_endpoint", incident_id="i", target="SOC-01.corp.example", risk_score=95, confidence=99)
        decision = policy.evaluate(request)
        self.assertFalse(decision.allowed)
        self.assertIn("protected", decision.reason)
        self.assertTrue(policy.evaluate(ActionRequest(action="disable_user", incident_id="i", target="alice", risk_score=95, confidence=99)).allowed)

    def test_the_soc_host_is_dropped_from_plans_even_with_approval(self):
        import socket

        pipeline, systems = self.pipeline(isolate_endpoint=0.99)
        incident = pipeline.run(self.events(socket.gethostname(), "self"))
        self.assertNotIn("isolate_endpoint", [s["action"] for s in incident.response_plan["steps"]])
        self.assertIn("protected", incident.response_plan["dropped_steps"][0]["policy"]["reason"])
        pipeline.review_response(incident, "approve", "Ana", "Confirmed")
        self.assertEqual(systems.edr.actions, [])

    def test_the_soc_account_and_listed_accounts_are_never_disabled(self):
        import getpass
        from models import ActionRequest
        from policy_engine import PolicyConfig, PolicyEngine, account_key, default_protected_accounts

        self.assertIn(account_key(getpass.getuser()), default_protected_accounts())
        policy = PolicyEngine(PolicyConfig(protected_accounts=frozenset({"svc-soc"})))
        for target in ["svc-soc", "CORP\\SVC-SOC", "svc-soc@corp.example"]:
            with self.subTest(target=target):
                decision = policy.evaluate(ActionRequest(action="disable_user", incident_id="i", target=target, risk_score=95, confidence=99))
                self.assertFalse(decision.allowed)
                self.assertIn("protected", decision.reason)
        self.assertTrue(policy.evaluate(ActionRequest(action="disable_user", incident_id="i", target="alice", risk_score=95, confidence=99)).allowed)
        self.assertTrue(policy.evaluate(ActionRequest(action="isolate_endpoint", incident_id="i", target="svc-soc", risk_score=95, confidence=99)).allowed)

    def test_the_soc_account_is_dropped_from_plans_even_with_approval(self):
        import getpass

        pipeline, systems = self.pipeline(disable_user=0.99)
        events = [SecurityEvent(f"acct-{index}", utc_now(), "test", "suspicious_login", user=f"CORP\\{getpass.getuser()}", host="ws-17", severity=Severity.CRITICAL) for index in range(5)]
        incident = pipeline.run(events)
        self.assertNotIn("disable_user", [s["action"] for s in incident.response_plan["steps"]])
        self.assertIn("protected", incident.response_plan["dropped_steps"][0]["policy"]["reason"])
        pipeline.review_response(incident, "approve", "Ana", "Confirmed")
        self.assertEqual(systems.iam.actions, [])
        self.assertIn(getpass.getuser().lower(), pipeline.orchestrator.act_first_status()["protected_accounts"])

    def test_kill_switch_makes_act_first_steps_wait(self):
        pipeline, systems = self.pipeline(isolate_endpoint=0.95)
        pipeline.orchestrator.act_first_enabled = False
        incident = pipeline.run(self.events("ws-17", "off"))
        step = incident.response_plan["steps"][0]
        self.assertEqual((step["act_first"], step["act_first_held"]), (False, True))
        self.assertIn("switched off", step["act_first_reason"])
        self.assertNotIn("executed_first", incident.action_result)
        self.assertEqual(systems.edr.actions, [])

    def test_hourly_cap_holds_act_first_once_reached(self):
        pipeline, systems = self.pipeline(isolate_endpoint=0.95)
        pipeline.orchestrator.act_first_max_per_hour = 1
        first = pipeline.run(self.events("ws-17", "cap-a"))
        second = pipeline.run(self.events("ws-18", "cap-b"))
        self.assertIn("executed_first", first.action_result)
        self.assertNotIn("executed_first", second.action_result)
        self.assertIn("limit of 1", second.response_plan["steps"][0]["act_first_reason"])
        self.assertEqual(len(systems.edr.actions), 1)
        self.assertEqual(pipeline.orchestrator.act_first_status()["used_last_hour"], 1)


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

