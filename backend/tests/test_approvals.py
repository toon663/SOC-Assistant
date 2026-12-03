"""Human decisions, persisted state, replay prevention, and concurrent reviews."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
import threading
import unittest
from unittest.mock import patch

import agents
from agents import SecurityEvent, SecurityOperationsPipeline, Severity, utc_now
from database import IncidentRepository
from integrations import IntegrationHub
from orchestrator_model import incident_features

UNBUILT_APPROVAL_REASON = (
    "Unbuilt feature: approval decision API "
    "POST /incidents/{incident_id}/decision and "
    "IncidentRepository.update_pending_incident."
)


def expected_unbuilt_approval(test):
    test.expected_failure_reason = UNBUILT_APPROVAL_REASON
    test.__doc__ = UNBUILT_APPROVAL_REASON
    return unittest.expectedFailure(test)


try:
    from fastapi.testclient import TestClient
    import config
    with patch.object(config, "settings", replace(config.settings, database_path=":memory:")):
        import api
except ImportError:
    TestClient = None


def pending_incident(systems, prefix="review-event", history=None):
    events = [SecurityEvent(
        event_id=f"{prefix}-{index}", timestamp=utc_now(), source="test",
        event_type="suspicious_login", user="alice", host="prod-db-01",
        severity=Severity.CRITICAL,
    ) for index in range(5)]
    # The gate is under test here, not the trained model, so the rule fallback decides.
    pipeline = SecurityOperationsPipeline(systems=systems, response_model=None)
    pipeline.orchestrator.decision_history = history
    return pipeline.run(events)


@unittest.skipIf(TestClient is None, "FastAPI and httpx are optional dependencies")
class ApprovalApiTests(unittest.TestCase):
    def setUp(self):
        self.repository = IncidentRepository(":memory:")
        self.systems = IntegrationHub()
        self.incident = pending_incident(self.systems)
        # Without a model the forecast alone decides; it isolates the host but cannot reach the 85 needed to disable the account.
        self.assertEqual(self.incident.selected_playbook, "contain_endpoint")
        self.repository.save_incident(self.incident)
        with patch.object(api, "IncidentRepository", return_value=self.repository), patch.object(api, "IntegrationHub", return_value=self.systems),                 patch.object(agents.ResponseModel, "load", return_value=None):
            self.client = TestClient(api.create_app())
        self.url = f"/incidents/{self.incident.incident_id}/decision"

    def tearDown(self):
        self.client.close()
        self.repository.close()

    def decide(self, decision="approve", **changes):
        return self.client.post(self.url, json={"decision": decision, "reviewer": " Analyst One ", "reason": " Reviewed evidence ", **changes})

    def test_approval_resumes_stored_response_and_persists_audit(self):
        response = self.decide()
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertEqual(result["action_result"]["status"], "executed")
        self.assertEqual(result["selected_playbook"], self.incident.selected_playbook)
        self.assertEqual(self.systems.edr.actions[0]["target"], "prod-db-01")
        self.assertEqual(self.systems.iam.actions, [])
        self.assertEqual(len(self.systems.ticketing.tickets), 1)
        approval = result["action_result"]["approval"]
        self.assertEqual(approval["reviewer"], "Analyst One")
        self.assertEqual(approval["reason"], "Reviewed evidence")
        self.assertTrue(approval["decided_at"])
        self.assertIn("response_decision", [entry["action"] for entry in result["audit_log"]])
        stored = self.client.get(f"/incidents/{self.incident.incident_id}").json()
        self.assertEqual(stored, result)
        row = self.repository.connection.execute("SELECT payload FROM audit_log WHERE agent = 'human'").fetchone()
        self.assertIn("Analyst One", row[0])

    def test_denial_records_decision_without_response_actions(self):
        response = self.decide("deny")
        self.assertEqual(response.status_code, 200)
        incident = response.json()
        result = incident["action_result"]
        # Denial re-triages: a new plan without the rejected actions waits for a decision.
        self.assertEqual(result["status"], "approval_required")
        self.assertEqual(result["retriage"]["round"], 1)
        self.assertEqual(result["retriage"]["rejected_playbook"], "contain_endpoint")
        self.assertEqual(result["retriage"]["approval"]["decision"], "deny")
        self.assertEqual(result["retriage"]["approval"]["reviewer"], "Analyst One")
        self.assertEqual(incident["rejected_actions"], ["isolate_endpoint"])
        self.assertEqual(incident["selected_playbook"], "monitor_and_investigate")
        actions = [entry["action"] for entry in incident["audit_log"]]
        self.assertIn("response_decision", actions)
        self.assertIn("retriage_after_rejection", actions)
        self.assertGreater(actions.count("analyze_risk_impact"), 1)
        self.assertEqual(self.systems.edr.actions, [])
        self.assertEqual(self.systems.iam.actions, [])

    def test_second_denial_increments_the_retriage_round(self):
        self.assertEqual(self.decide("deny").status_code, 200)
        second = self.decide("deny").json()
        self.assertEqual(second["action_result"]["status"], "approval_required")
        self.assertEqual(second["action_result"]["retriage"]["round"], 2)
        self.assertEqual(second["rejected_actions"], ["isolate_endpoint"])

    def test_repeated_or_conflicting_decisions_do_not_repeat_actions(self):
        self.assertEqual(self.decide().status_code, 200)
        self.assertEqual(self.decide().status_code, 409)
        self.assertEqual(self.decide("deny").status_code, 409)
        self.assertEqual(len(self.systems.edr.actions), 1)
        self.assertEqual(self.systems.iam.actions, [])

    def test_denied_incident_cannot_be_approved_later(self):
        # The rejected plan itself can never run: approving after re-triage runs only the new plan.
        self.assertEqual(self.decide("deny").status_code, 200)
        approved = self.decide()
        self.assertEqual(approved.status_code, 200)
        self.assertEqual(approved.json()["action_result"]["actions"], [])
        self.assertEqual(self.systems.edr.actions, [])
        self.assertEqual(self.systems.iam.actions, [])
        self.assertEqual(self.decide().status_code, 409)

    def test_invalid_input_never_executes_a_response(self):
        for changes in [{"reviewer": " "}, {"reviewer": True}, {"reason": ""}, {"reason": "x" * 2001}, {"decision": "yes"}, {"decision": {"approve": True}}]:
            with self.subTest(changes=changes):
                self.assertEqual(self.decide(**changes).status_code, 422)
        self.assertEqual(self.systems.edr.actions, [])

    def test_unknown_incident_returns_404(self):
        response = self.client.post("/incidents/missing/decision", json={"decision": "deny", "reviewer": "Analyst", "reason": "No evidence"})
        self.assertEqual(response.status_code, 404)

    def test_plan_that_contradicts_its_playbook_is_refused(self):
        self.repository.update_pending_incident(self.incident.incident_id, lambda incident: setattr(incident, "selected_playbook", "monitor_and_investigate"))
        self.assertEqual(self.decide().status_code, 409)
        self.assertEqual(self.systems.edr.actions, [])

    def test_reingestion_preserves_denial_and_decision_audit(self):
        decided = self.decide("deny").json()
        events = [{"event_id": event.event_id, "event_type": event.event_type, "severity": "critical", "host": event.host, "user": event.user} for event in self.incident.events]
        response = self.client.post("/events", json={"events": events})
        self.assertEqual(response.status_code, 200)
        merged = response.json()
        self.assertEqual(merged["incident_id"], decided["incident_id"])
        self.assertEqual(merged["rejected_actions"], decided["rejected_actions"])
        self.assertEqual(merged["action_result"]["retriage"], decided["action_result"]["retriage"])
        self.assertIn("response_decision", [entry["action"] for entry in merged["audit_log"]])
        self.assertEqual(self.decide().status_code, 200)
        self.assertEqual(self.systems.edr.actions, [])
        self.assertEqual(self.systems.iam.actions, [])

    def switch(self, client, enabled, **changes):
        body = {"enabled": enabled, "changed_by": "Ana", "reason": "Testing the kill switch", **changes}
        return client.post("/orchestrator/act-first", json=body)

    def test_kill_switch_turns_act_first_off_and_survives_a_restart(self):
        self.assertTrue(self.client.get("/orchestrator/act-first").json()["enabled"])
        response = self.switch(self.client, False)
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.json()["enabled"])
        self.assertEqual(response.json()["last_change"]["changed_by"], "Ana")
        with patch.object(api, "IncidentRepository", return_value=self.repository), patch.object(agents.ResponseModel, "load", return_value=None):
            restarted = TestClient(api.create_app())
        self.assertFalse(restarted.get("/orchestrator/act-first").json()["enabled"])
        self.assertFalse(restarted.get("/orchestrator/status").json()["act_first"]["enabled"])

    def test_backend_starts_with_quarantine_only_and_widening_survives_a_restart(self):
        self.assertEqual(self.client.get("/orchestrator/act-first").json()["actions"], ["quarantine_file"])
        body = {"actions": ["quarantine_file", "block_ip"], "changed_by": "Ana", "reason": "Quarantine has been reliable"}
        response = self.client.post("/orchestrator/act-first/actions", json=body)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["actions"], ["block_ip", "quarantine_file"])
        with patch.object(api, "IncidentRepository", return_value=self.repository), patch.object(agents.ResponseModel, "load", return_value=None):
            restarted = TestClient(api.create_app())
        self.assertEqual(restarted.get("/orchestrator/act-first").json()["actions"], ["block_ip", "quarantine_file"])
        for bad in [{"actions": "isolate_endpoint"}, {"actions": ["shutdown_host"]}, {"changed_by": ""}, {"reason": " "}]:
            with self.subTest(bad=bad):
                self.assertEqual(self.client.post("/orchestrator/act-first/actions", json={**body, **bad}).status_code, 422)

    def test_deadline_check_can_be_run_on_demand(self):
        response = self.client.post("/orchestrator/verification/check")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"escalated": []})

    def test_kill_switch_input_is_validated(self):
        for changes in [{"enabled": "no"}, {"changed_by": " "}, {"reason": ""}]:
            with self.subTest(changes=changes):
                body = {"enabled": False, "changed_by": "Ana", "reason": "Testing", **changes}
                self.assertEqual(self.client.post("/orchestrator/act-first", json=body).status_code, 422)

    def test_settings_override_cannot_be_turned_back_on(self):
        with patch.object(api, "settings", replace(api.settings, act_first_allowed=False)), \
             patch.object(api, "IncidentRepository", return_value=self.repository), patch.object(agents.ResponseModel, "load", return_value=None):
            client = TestClient(api.create_app())
        self.assertFalse(client.get("/orchestrator/act-first").json()["enabled"])
        self.assertEqual(self.switch(client, True).status_code, 409)

    def test_decisions_become_history_for_matching_incidents(self):
        self.assertEqual(self.decide("deny").status_code, 200)
        rows = self.repository.connection.execute("SELECT decision, rule, action, target FROM decisions").fetchall()
        self.assertEqual([tuple(row) for row in rows], [("deny", self.incident.risk_analysis["rule"], "isolate_endpoint", "prod-db-01")])
        self.assertEqual(self.repository.decision_history(self.incident), {})
        later = pending_incident(self.systems, prefix="later-event", history=self.repository.decision_history)
        self.assertNotEqual(later.incident_id, self.incident.incident_id)
        self.assertEqual(later.decision_history, {"isolate_endpoint": {"approved": 0, "rejected": 1}})
        features = incident_features(later, {})
        self.assertEqual(features["history_rejected_isolate_endpoint"], 0.2)
        self.assertEqual(features["history_approved_isolate_endpoint"], 0.0)

    def test_monitor_playbook_can_be_reviewed_without_containment(self):
        self.incident.selected_playbook = "monitor_and_investigate"
        def monitor_only(incident):
            incident.selected_playbook = "monitor_and_investigate"
            incident.response_plan["steps"] = [{"action": "monitor", "target": "prod-db-01"}]
        self.repository.update_pending_incident(self.incident.incident_id, monitor_only)
        response = self.decide()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["action_result"]["actions"], [])
        self.assertEqual(self.systems.edr.actions, [])


class DecisionConcurrencyTests(unittest.TestCase):
    def test_two_database_connections_can_execute_only_one_decision(self):
        with TemporaryDirectory() as directory:
            path = str(Path(directory) / "approvals.db")
            first, second = IncidentRepository(path), IncidentRepository(path)
            systems = IntegrationHub()
            incident = pending_incident(systems)
            first.save_incident(incident)
            orchestrator = SecurityOperationsPipeline(systems=systems, response_model=None).orchestrator
            barrier = threading.Barrier(2)

            def review(repository):
                barrier.wait(timeout=5)
                try:
                    repository.update_pending_incident(incident.incident_id, lambda pending: orchestrator.review_response(pending, "approve", "Analyst", "Verified"))
                    return "accepted"
                except ValueError:
                    return "conflict"

            try:
                with ThreadPoolExecutor(max_workers=2) as executor:
                    outcomes = list(executor.map(review, [first, second]))
                self.assertCountEqual(outcomes, ["accepted", "conflict"])
                self.assertEqual(len(systems.edr.actions), 1)
                self.assertEqual(systems.iam.actions, [])
            finally:
                first.close()
                second.close()
