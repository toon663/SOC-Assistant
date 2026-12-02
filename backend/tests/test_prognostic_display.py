from copy import deepcopy
from dataclasses import replace
import json
import logging
from pathlib import Path
import sys
import threading
import unittest
from unittest.mock import patch

# Run from backend/ (as the README says), the repository root is not on the path yet.
REPO_ROOT = str(Path(__file__).resolve().parents[2])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from Prognostic_Agent.tests.test_ui_projection import DisplayFixtures  # noqa: E402


class PrognosticDisplayApiTests(DisplayFixtures,unittest.TestCase):
    def setUp(self):
        self.setup_display()
        import agents,api,prognostic_bridge
        from database import IncidentRepository
        from test_prognostic_shadow import systems_with_spies
        self.agents,self.api=agents,api
        self.repository=IncidentRepository(":memory:")
        self.addCleanup(self.repository.close)
        self.systems=systems_with_spies()
        self.observer=prognostic_bridge.SideChannelObserver(directory=self.root/"live-test-receipts")
        self.addCleanup(self.observer.close)
        self.incident.update(forecast={"forecast_score":63},action_result={"status":"approval_required"})
        self.repository.connection.execute("INSERT INTO incidents(incident_id,detected_at,status,risk_score,payload) VALUES(?,?,?,?,?)",
            (self.incident["incident_id"],self.incident["risk_analysis"]["triaged_at"],"approval_required",63,json.dumps(self.incident)))
        self.repository.connection.commit()

    def client(self,mode="shadow"):
        from contextlib import ExitStack
        from fastapi.testclient import TestClient
        stack=ExitStack();self.addCleanup(stack.close)
        stack.enter_context(patch.object(self.api,"settings",replace(self.api.settings,llm_triage="off",prognostic_mode=mode)))
        stack.enter_context(patch.object(self.api,"IncidentRepository",return_value=self.repository))
        stack.enter_context(patch.object(self.api,"IntegrationHub",return_value=self.systems))
        stack.enter_context(patch.object(self.agents.ResponseModel,"load",return_value=None))
        import prognostic_bridge
        stack.enter_context(patch.object(prognostic_bridge,"create_observer",return_value=self.observer))
        app=self.api.create_app()
        app.state.prognostic_display.reader=self.reader
        return stack.enter_context(TestClient(app))

    def test_off_never_reads_incident_or_private_storage(self):
        client=self.client("off")
        with patch.object(self.repository,"get_incident",side_effect=AssertionError("No incident read")),patch.object(self.reader,"read_many",side_effect=AssertionError("No private read")):
            response=client.get('/incidents/unknown/prognostic')
            self.assertFalse(response.json()["enabled"])
            self.assertIsNone(response.json()["risk_score"])
            batch=client.get('/prognostic/summaries',params={"ids":"unknown"})
            self.assertEqual(batch.json()["items"],{})
            self.assertEqual(response.headers["cache-control"],"no-store")

    def test_detail_summary_and_legacy_payload_are_read_only_without_actions_or_logs(self):
        self.seed()
        client=self.client()
        identity=self.incident['incident_id']
        payload_before=self.repository.get_incident(identity)
        changes=self.repository.connection.total_changes
        # SQLite mode=ro may create coordination files on Windows. Database
        # content, receipts and every other private file must remain unchanged.
        sidecars={str(self.history_path)+suffix for suffix in ('-wal','-shm')}
        def files_snapshot():
            return {p:p.read_bytes() for p in self.root.rglob('*') if p.is_file() and str(p) not in sidecars}
        files=files_snapshot()
        from Prognostic_Agent.orchestrator_client import OrchestratorForecastClient
        with patch.object(OrchestratorForecastClient,"assess",side_effect=AssertionError("No forecasting on GET")),patch.object(logging.Logger,"_log") as logs:
            detail=client.get(f'/incidents/{identity}/prognostic')
            self.assertEqual(detail.status_code,200)
            value=detail.json()
            self.assertEqual(value["state"],"complete")
            self.assertEqual(value["risk_score"],72)
            self.assertIn('<script>',value['explanation']['summary'])
            batch=client.get('/prognostic/summaries',params={"ids":identity})
            self.assertIsNone(batch.json()['items'][identity]['explanation'])
            self.assertNotIn('<script>',batch.text)
            self.assertNotIn('not executed',str(logs.call_args_list))
        self.assertEqual(self.repository.get_incident(identity),payload_before)
        self.assertEqual(self.repository.connection.total_changes,changes)
        self.assertEqual(files_snapshot(),files)
        for action in ('isolate_endpoint','disable_user','block_ip','quarantine_file','create_ticket'):
            getattr(self.systems,action).assert_not_called()
        self.assertEqual(self.repository.get_incident(identity)['forecast'],{'forecast_score':63})

    def test_no_record_then_queued_running_then_completed_without_record(self):
        client=self.client()
        identity=self.incident['incident_id'];url=f'/incidents/{identity}/prognostic'
        self.assertEqual(client.get(url).json()['state'],'not_recorded')
        started=threading.Event();release=threading.Event()
        self.addCleanup(release.set)
        def blocked(job):
            started.set();release.wait(5)
            return {'ok':True}
        with patch.object(self.observer,'_call',side_effect=blocked):
            self.observer.submit(deepcopy(self.incident))
            self.assertTrue(started.wait(2))
            self.assertEqual(client.get(url).json()['state'],'pending')
            release.set();self.assertTrue(self.observer.wait_idle(3))
            self.assertEqual(self.observer.display_work_items(),())
            self.assertEqual(client.get(url).json()['state'],'not_recorded')

    def test_unknown_incident_and_batch_cap_do_no_unnecessary_reads(self):
        client=self.client()
        self.assertEqual(client.get('/incidents/unknown/prognostic').status_code,404)
        with patch.object(self.repository,'get_incident',side_effect=AssertionError('No lookup over cap')):
            response=client.get('/prognostic/summaries',params=[('ids',str(i)) for i in range(51)])
            self.assertEqual(response.status_code,422)
        with patch.object(self.reader,'read_many',side_effect=AssertionError('No storage for unknowns')):
            response=client.get('/prognostic/summaries',params=[('ids',str(i)) for i in range(50)])
            self.assertEqual(response.status_code,200)
            self.assertEqual(len(response.json()['items']),50)

    def test_reader_failure_is_generic_and_cannot_escape_into_ingestion(self):
        client=self.client()
        with patch.object(self.reader,'read_many',side_effect=RuntimeError('synthetic confidential explanation')):
            response=client.get(f'/incidents/{self.incident["incident_id"]}/prognostic')
        self.assertEqual(response.json()['state'],'unavailable')
        self.assertIsNone(response.json()['risk_score'])
        self.assertNotIn('confidential',response.text)

    def test_incident_storage_failure_returns_no_details(self):
        client=self.client()
        with patch.object(self.repository,'get_incident',side_effect=RuntimeError('synthetic confidential data')):
            detail=client.get('/incidents/synthetic-id/prognostic')
            batch=client.get('/prognostic/summaries',params={'ids':'synthetic-id'})
        self.assertEqual(detail.json()['reason'],'incident_storage_unavailable')
        self.assertIsNone(detail.json()['risk_score'])
        self.assertNotIn('confidential',detail.text+batch.text)

    def test_shutdown_and_overflow_remove_or_refuse_display_pending_membership(self):
        import prognostic_bridge
        observer=prognostic_bridge.SideChannelObserver(directory=self.root/'bounded',capacity=1)
        self.addCleanup(observer.close)
        started=threading.Event();release=threading.Event();dropped=threading.Event()
        self.addCleanup(release.set)
        original=observer.record_failure
        def failure(reason):
            original(reason)
            if reason=='observer_shutdown_dropped':dropped.set()
        def blocked(job):
            started.set();release.wait(5)
            return {'ok':True}
        with patch.object(observer,'_call',side_effect=blocked),patch.object(observer,'record_failure',side_effect=failure):
            observer.submit(deepcopy(self.incident));self.assertTrue(started.wait(2))
            observer.submit(deepcopy(self.incident))
            self.assertEqual(len(observer.display_work_items()),2)
            self.assertFalse(observer.submit(deepcopy(self.incident)))
            self.assertEqual(len(observer.display_work_items()),2)
            closer=threading.Thread(target=observer.close);closer.start()
            try:
                self.assertTrue(dropped.wait(2))
                self.assertEqual(len(observer.display_work_items()),1)
                release.set();closer.join(3)
                self.assertEqual(observer.display_work_items(),())
            finally:
                release.set();closer.join(3)
