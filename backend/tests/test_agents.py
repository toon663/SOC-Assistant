import json
import os
import sys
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

        def broken(host=None, **_):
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


class WidenAndDeadlineTests(unittest.TestCase):
    def run_incident(self, prefix="dl", host="ws-17", **scores):
        from integrations import IntegrationHub

        events = [SecurityEvent(f"{prefix}-{index}", utc_now(), "test", "suspicious_login", user="alice", host=host, severity=Severity.CRITICAL) for index in range(5)]
        systems = IntegrationHub()
        pipeline = SecurityOperationsPipeline(systems=systems, response_model=FixedScores(**scores))
        return pipeline, systems, events

    def test_only_actions_turned_on_act_before_review(self):
        pipeline, systems, events = self.run_incident(isolate_endpoint=0.95)
        pipeline.orchestrator.act_first_actions = {"quarantine_file"}
        incident = pipeline.run(events)
        step = incident.response_plan["steps"][0]
        self.assertEqual((step["action"], step["act_first"], step["act_first_held"]), ("isolate_endpoint", False, True))
        self.assertIn("not turned on for isolate the computer", step["act_first_reason"])
        self.assertEqual(systems.edr.actions, [])
        pipeline.orchestrator.act_first_actions.add("isolate_endpoint")
        self.assertEqual(len(pipeline.run(self.run_incident(prefix="dl2", isolate_endpoint=0.95)[2]).action_result["executed_first"]), 1)

    def test_deadline_is_set_kept_through_repeats_and_escalated_once(self):
        from datetime import datetime, timedelta, timezone
        from agents import incident_to_dict
        from database import IncidentRepository
        from verification import VerificationWatchdog

        pipeline, systems, events = self.run_incident(isolate_endpoint=0.95)
        pipeline.orchestrator.verify_deadline_minutes = 30
        incident = pipeline.run(events)
        deadline = datetime.fromisoformat(incident.action_result["verify_by"])
        self.assertAlmostEqual((deadline - datetime.now(timezone.utc)).total_seconds(), 1800, delta=60)
        again = pipeline.run(events, continues=incident_to_dict(incident))
        self.assertEqual(again.action_result["verify_by"], incident.action_result["verify_by"])

        repository = IncidentRepository(":memory:")
        self.addCleanup(repository.close)
        repository.save_incident(again)
        watchdog = VerificationWatchdog(repository, systems.create_ticket)
        self.assertEqual(watchdog.sweep(), [])
        later = deadline + timedelta(minutes=1)
        self.assertEqual(watchdog.sweep(later), [again.incident_id])
        stored = repository.get_incident(again.incident_id)
        self.assertEqual(stored["action_result"]["status"], "approval_required")
        self.assertTrue(stored["action_result"]["verification"]["overdue"])
        self.assertTrue(stored["action_result"]["verification"]["ticket_id"])
        self.assertIn("verification_overdue", [entry["action"] for entry in stored["audit_log"]])
        self.assertEqual(watchdog.sweep(later), [])
        repository.update_pending_incident(again.incident_id, lambda pending: pipeline.review_response(pending, "approve", "Ana", "Verified"))
        self.assertEqual(watchdog.sweep(later + timedelta(hours=1)), [])
        self.assertEqual(len(systems.edr.actions), 1)

    def test_no_deadline_when_nothing_ran_before_review(self):
        pipeline, _, events = self.run_incident(isolate_endpoint=0.7)
        self.assertNotIn("verify_by", pipeline.run(events).action_result)


class FakeRunner:
    """Stands in for PowerShell: records each call and answers like a successful real action."""

    def __init__(self):
        self.calls = []

    def run(self, body, params, computer, remote):
        from windows_response import SCRIPTS

        name = next(key for key, value in SCRIPTS.items() if value == body)
        self.calls.append({"script": name, "params": params, "computer": computer, "remote": remote})
        target = params.get("target") or params.get("ip") or params.get("file")
        answers = {"isolate": "isolated", "release": "released", "disable_user": "disabled", "enable_user": "enabled",
                   "block_ip": "blocked", "unblock_ip": "unblocked", "quarantine": "quarantined", "restore_file": "restored", "check": "reachable"}
        result = {"status": answers[name], "target": target}
        if name == "disable_user":
            result["was_enabled"] = True
        if name == "quarantine":
            result["sha256"] = "A" * 64
        return result


class WindowsResponseTests(unittest.TestCase):
    def hub(self, **kwargs):
        from windows_response import WindowsResponseHub

        runner = FakeRunner()
        return WindowsResponseHub(["lab-vm"], soc_addresses=kwargs.get("soc", ["192.168.56.1"]), runner=runner), runner

    def test_isolation_blocks_everything_except_the_soc_server_and_loopback(self):
        from windows_response import blocked_ranges

        ranges = blocked_ranges(["192.168.56.1"])
        self.assertIn("0.0.0.0-126.255.255.255", ranges)
        self.assertIn("128.0.0.0-192.168.56.0", ranges)
        self.assertIn("192.168.56.2-255.255.255.255", ranges)
        self.assertFalse(any(r.startswith("127.") for r in ranges))
        self.assertIn("::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", ranges)

    def test_hosts_not_listed_stay_simulated(self):
        hub, runner = self.hub()
        result = hub.isolate_endpoint("other-pc")
        self.assertEqual((result["status"], result["connector"]), ("simulated", "simulated"))
        self.assertEqual(runner.calls, [])

    def test_isolation_runs_for_real_and_comes_with_manual_undo_steps(self):
        hub, runner = self.hub()
        result = hub.isolate_endpoint("LAB-VM.lab.local")
        call = runner.calls[0]
        self.assertEqual((call["script"], call["computer"], call["remote"]), ("isolate", "LAB-VM.lab.local", True))
        self.assertEqual(call["params"]["allow"], ["192.168.56.1"])
        self.assertIn("Remove-NetFirewallRule", call["params"]["release_script"])
        self.assertEqual(result["status"], "isolated")
        for text in ("console", "release-isolation.ps1", "Remove-NetFirewallRule -Group 'SOC Assistant isolation'", "wf.msc"):
            self.assertIn(text, result["manual_revert"])

    def test_isolation_refuses_when_the_soc_address_is_unknown(self):
        hub, runner = self.hub(soc=[])

        def unresolvable(host):
            raise OSError("host not found")

        hub.addresses_for = unresolvable
        result = hub.isolate_endpoint("lab-vm")
        self.assertEqual(result["status"], "failed")
        self.assertIn("SOC_SERVER_ADDRESSES", result["error"])
        self.assertEqual(runner.calls, [])

    def test_only_local_accounts_are_disabled_and_undo_respects_the_previous_state(self):
        from windows_response import parse_account

        self.assertEqual(parse_account("LAB-VM\\bob", "lab-vm"), {"name": "bob"})
        self.assertEqual(parse_account("S-1-5-21-1-2-3-1001", "lab-vm"), {"sid": "S-1-5-21-1-2-3-1001"})
        hub, runner = self.hub()
        self.assertEqual(hub.disable_user("CORP\\bob", host="lab-vm")["status"], "failed")
        self.assertEqual(hub.disable_user("bob@corp.example", host="lab-vm")["status"], "failed")
        self.assertEqual(runner.calls, [])
        hub.enable_user("bob", host="lab-vm", record={"was_enabled": False})
        self.assertEqual(runner.calls[-1]["params"]["was_enabled"], False)

    def test_refusals_for_unsafe_targets(self):
        hub, runner = self.hub()
        self.assertIn("SOC server", hub.block_ip("192.168.56.1", host="lab-vm")["error"])
        self.assertEqual(hub.quarantine_file("lab-vm", "evil.exe")["status"], "failed")
        self.assertEqual(hub.restore_file("lab-vm", "C:\\x.exe", record={})["status"], "failed")
        self.assertEqual(runner.calls, [])
        hub.block_ip("203.0.113.7", host="lab-vm")
        self.assertEqual(runner.calls[-1]["params"], {"ip": "203.0.113.7"})

    def test_act_first_isolation_then_rejection_releases_through_the_connector(self):
        from explain import annotate
        from agents import incident_to_dict

        hub, runner = self.hub()
        events = [SecurityEvent(f"win-{index}", utc_now(), "test", "suspicious_login", user="alice", host="lab-vm", severity=Severity.CRITICAL) for index in range(5)]
        pipeline = SecurityOperationsPipeline(systems=hub, response_model=FixedScores(isolate_endpoint=0.95))
        incident = pipeline.run(events)
        first = incident.action_result["executed_first"][0]
        self.assertEqual((first["status"], first["validated"], first["connector"]), ("isolated", True, "windows"))
        rows = annotate(incident_to_dict(incident))["explanations"]["playbook"]["actions"]
        self.assertIn("release-isolation.ps1", rows[0]["manual_revert"])
        pipeline.review_response(incident, "deny", "Ana", "Lab test")
        self.assertEqual([c["script"] for c in runner.calls], ["isolate", "release"])
        self.assertEqual(incident.action_result["retriage"]["reverted"][0]["status"], "reverted")

    @unittest.skipUnless(sys.platform == "win32", "needs Windows PowerShell")
    def test_every_powershell_script_parses(self):
        import base64
        import subprocess
        from windows_response import RELEASE_SCRIPT, SCRIPTS, WRAPPER

        sources = [WRAPPER.replace("__BODY__", body) for body in SCRIPTS.values()] + [RELEASE_SCRIPT]
        checker = (
            "$failed = 0; foreach ($s in $env:SOC_SOURCES | ConvertFrom-Json) { $e = $null; "
            "[void][System.Management.Automation.Language.Parser]::ParseInput($s, [ref]$null, [ref]$e); "
            "if ($e) { $failed += $e.Count; $e | ForEach-Object { Write-Output $_.Message } } }; Write-Output \"errors=$failed\""
        )
        encoded = base64.b64encode(checker.encode("utf-16-le")).decode()
        out = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
                             capture_output=True, text=True, timeout=120, env={**os.environ, "SOC_SOURCES": json.dumps(sources)}).stdout
        self.assertIn("errors=0", out, out)

    @unittest.skipUnless(sys.platform == "win32", "needs Windows PowerShell")
    def test_read_only_check_runs_for_real_on_this_machine(self):
        import socket
        from windows_response import SCRIPTS, PowerShellRunner

        result = PowerShellRunner().run(SCRIPTS["check"], {}, socket.gethostname(), remote=False)
        self.assertEqual(result.get("status"), "reachable", result)
        self.assertEqual(result["computer"].lower(), socket.gethostname().lower())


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

