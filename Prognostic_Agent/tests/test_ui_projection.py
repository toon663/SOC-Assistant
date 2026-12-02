from copy import deepcopy
from contextlib import closing
from datetime import datetime, timedelta, timezone
import json
import sqlite3
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from Prognostic_Agent.analyst_adapter import adapt_analyst_incident
from Prognostic_Agent.contracts import AnalystAlert, utc_text, content_hash
from Prognostic_Agent.orchestrator_contract import serialize_forecast
from Prognostic_Agent.orchestrator_shadow_log import ShadowDecisionLog
from Prognostic_Agent.private_paths import PRIVATE_DIR
from Prognostic_Agent.storage import ForecastHistory
from Prognostic_Agent.ui_projection import DisplayReader, incident_binding
from Prognostic_Agent.tests.test_orchestrator_client import incident
from Prognostic_Agent.tests.test_orchestrator_contract import producer_response


class DisplayFixtures:
    def setup_display(self):
        self.work=TemporaryDirectory(dir=PRIVATE_DIR,prefix="test-ui-projection-")
        self.addCleanup(self.work.cleanup)
        self.root=Path(self.work.name)
        self.now=datetime.now(timezone.utc)-timedelta(seconds=1)
        self.incident=incident()
        self.alert=AnalystAlert.from_dict(adapt_analyst_incident(self.incident))
        self.history_path=self.root/"history.db"
        self.logs=self.root/"receipts"
        self.reader=DisplayReader(history_path=self.history_path,log_directory=self.logs)

    def seed(self,status="complete",score=72,explanation_status="deterministic"):
        response=producer_response()
        response.update(alert_id=self.alert.data["alert_id"],analyst_revision=self.alert.data["analyst_revision"],
            input_fingerprint=self.alert.input_fingerprint,environment="test",status=status,risk_score=score,
            generated_at=utc_text(self.now),forecast_as_of=utc_text(self.now),explanation_status=explanation_status,
            shadow_context={"source":"orchestrator_shadow"})
        response["time_horizon"].update(start=utc_text(self.now),end=utc_text(self.now+timedelta(hours=24)))
        if status=="partial":
            response.update(reason="asset_context_incomplete",numeric_assessment_status="partial")
        if score is None:response.update(behavioral_score_source="unknown",risk_score_may_include_asset_impact=None)
        if status=="abstained":
            response.update(reason="unsupported_transition",numeric_assessment_status="partial",predicted_path=None,likelihood=None,risk_score_basis="impact_assessment_only")
        response["explanation"]={"summary":"Synthetic explanation <script>not executed</script>",
            "candidate_explanations":[{"candidate_id":response["predicted_path"]["candidate_id"],"text":"Synthetic host text <img onerror=alert(1)>"}] if response.get("predicted_path") else []}
        with ForecastHistory(self.history_path,environment="test") as history:
            saved,_=history.save(response,self.alert.data,content_hash({"status":status,"score":score,"source":explanation_status}))
        checked=deepcopy(saved)
        if status=="complete" and score is None:checked["status"]="partial"
        contract=serialize_forecast(checked)
        contract["status"]=status
        # Nullable complete scores are projected defensively; write the receipt
        # from a valid partial frame then retain the original producer status.
        if status=="complete" and score is None:contract["status"]="partial"
        row=ShadowDecisionLog(self.logs).record(contract,[],now=self.now)
        if status=="complete" and score is None:
            row["forecast_status"]="complete"
            (self.logs/(row["decision_id"]+".json")).write_text(json.dumps(row))
        return saved


class UIProjectionTests(DisplayFixtures,unittest.TestCase):
    def setUp(self):self.setup_display()

    def read(self,**kwargs):return self.reader.read_many([self.incident],now=self.now,**kwargs)[self.incident["incident_id"]]

    def test_all_forecast_statuses_scores_and_explanation_sources(self):
        for status,score,source in (("complete",72,"deterministic"),("partial",None,"deterministic"),("abstained",72,"deterministic"),("abstained",None,"deterministic"),("complete",0,"llm_selected"),("complete",None,"deterministic")):
            with self.subTest(status=status,score=score,source=source):
                # Independent directory per case prevents receipt timestamp ties.
                self.logs=self.root/(status+str(score)+source)
                self.reader=DisplayReader(history_path=self.history_path,log_directory=self.logs)
                self.seed(status,score,source)
                value=self.read(detail=True)
                self.assertEqual(value["state"],status)
                self.assertEqual(value["risk_score"],score)
                self.assertEqual(value["explanation_status"],source)
                self.assertIsNone(value["probability"])
                self.assertEqual(value["environment"],"test")
                self.assertIn("<script>",value["explanation"]["summary"])

    def test_no_receipt_is_not_recorded_only_exact_queued_input_is_pending(self):
        self.assertEqual(self.read()["state"],"not_recorded")
        job={"kind":"assess","alert_id":self.incident["incident_id"],"environment":"test","incident":self.incident}
        self.assertEqual(self.read(work_items=[json.dumps(job)])["state"],"pending")
        job["incident"]=deepcopy(self.incident)
        job["incident"]["anomaly_score"]+=1
        self.assertEqual(self.read(work_items=[json.dumps(job)])["state"],"not_recorded")

    def test_benign_does_not_read_storage_or_compute_fingerprint(self):
        self.incident["risk_analysis"]["verdict"]="benign"
        with patch.object(self.reader,"_receipts",side_effect=AssertionError("No read")),patch("Prognostic_Agent.ui_projection.incident_binding",side_effect=AssertionError("No fingerprint")):
            self.assertEqual(self.read()["state"],"skipped_benign")

    def test_fingerprint_has_no_inventory_or_write_io(self):
        expected=(self.alert.data["analyst_revision"],self.alert.input_fingerprint)
        with patch("builtins.open",side_effect=AssertionError("No open")),patch("pathlib.Path.read_bytes",side_effect=AssertionError("No read")),patch("pathlib.Path.read_text",side_effect=AssertionError("No read")),patch("sqlite3.connect",side_effect=AssertionError("No DB")),patch("os.mkdir",side_effect=AssertionError("No mkdir")):
            self.assertEqual(incident_binding(self.incident),expected)

    def test_summary_excludes_explanation_path_entity_names_and_input(self):
        self.seed()
        value=self.read()
        self.assertIsNone(value["explanation"])
        self.assertIsNone(value["selected_path"])
        self.assertIsNone(value["blast_radius"])
        self.assertNotIn("<script>",json.dumps(value))
        self.assertNotIn("normalized_events",value)

    def test_current_revision_environment_and_expiration_must_match(self):
        saved=self.seed()
        original=deepcopy(self.incident)
        self.incident["risk_analysis"]["confidence"]-=0.01
        self.assertEqual(self.read()["state"],"not_recorded")
        self.incident=original
        self.reader=DisplayReader(environment="demo",history_path=self.history_path,log_directory=self.logs)
        self.assertEqual(self.read()["state"],"not_recorded")
        self.reader=DisplayReader(history_path=self.history_path,log_directory=self.logs)
        value=self.reader.read_many([self.incident],now=self.now+timedelta(days=2))[self.incident["incident_id"]]
        self.assertEqual(value["state"],"unavailable")

    def test_recorded_errors_and_ambiguous_new_failure_never_resurrect_score(self):
        self.seed()
        row={"schema_version":1,"response_type":"orchestrator_shadow_decision","environment":"test","dry_run":True,"executed_actions":[],
            "created_at":utc_text(self.now),"decision_id":"zz-latest","incident_ref":content_hash(self.incident["incident_id"]),
            "forecast_response_type":"operational_error","forecast_reason":"observer_timeout"}
        (self.logs/"error.json").write_text(json.dumps(row))
        value=self.read(detail=True)
        self.assertEqual(value["state"],"unavailable")
        self.assertEqual(value["reason"],"observer_timeout")
        self.assertIsNone(value["risk_score"])

    def test_reads_preserve_database_content_and_corruption_is_unavailable(self):
        self.seed()
        before=self.history_path.read_bytes()
        for _ in range(2):self.assertEqual(self.read(detail=True)["state"],"complete")
        self.assertEqual(self.history_path.read_bytes(),before)
        # mode=ro protects database content, but SQLite may create WAL/SHM
        # coordination files. Do not assert an absence of filesystem sidecars.
        self.history_path.write_bytes(b"not sqlite")
        self.assertEqual(self.read()["state"],"unavailable")

    def test_sql_writes_are_refused_and_missing_history_is_not_created(self):
        self.seed()
        with closing(self.reader._open_history()) as connection:
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("DELETE FROM forecasts")
        missing=self.root/"missing.db"
        reader=DisplayReader(history_path=missing,log_directory=self.logs)
        with self.assertRaises(sqlite3.OperationalError):reader._open_history()
        self.assertFalse(missing.exists())

    def test_batch_cap_and_schema_field_whitelist(self):
        with self.assertRaises(ValueError):self.reader.read_many([self.incident]*51)
        schema=json.loads((Path(__file__).parents[1]/"schemas/prognostic_display.v1.schema.json").read_text())
        self.seed()
        value=self.read(detail=True)
        self.assertLessEqual(value.keys(),schema["properties"].keys())
        self.assertTrue(set(schema["required"])<=value.keys())

    def test_active_wal_commits_are_read_without_mutating_writer_state(self):
        self.seed()
        with closing(sqlite3.connect(self.history_path)) as writer:
            writer.execute("PRAGMA journal_mode=WAL")
            writer.execute("PRAGMA wal_autocheckpoint=0")
            response=json.loads(writer.execute("SELECT response_json FROM forecasts").fetchone()[0])
            response["explanation"]["summary"]="Synthetic committed WAL explanation"
            writer.execute("UPDATE forecasts SET response_json=?",(json.dumps(response),))
            writer.commit()
            wal=Path(str(self.history_path)+"-wal")
            before=wal.read_bytes()
            self.assertTrue(before)
            result=self.read(detail=True)
            self.assertEqual(result["state"],"complete")
            self.assertEqual(result["explanation"]["summary"],"Synthetic committed WAL explanation")
            self.assertEqual(wal.read_bytes(),before)
            self.assertFalse(writer.in_transaction)

    def test_stored_forecast_identity_cannot_disagree_with_receipt(self):
        self.seed()
        import sqlite3
        from contextlib import closing
        with closing(sqlite3.connect(self.history_path)) as connection:
            original=json.loads(connection.execute('SELECT response_json FROM forecasts').fetchone()[0])
            original['history']['forecast_id']='different-synthetic-id'
            connection.execute('UPDATE forecasts SET response_json=?',(json.dumps(original),))
            connection.commit()
        self.assertEqual(self.read()['state'],'unavailable')
