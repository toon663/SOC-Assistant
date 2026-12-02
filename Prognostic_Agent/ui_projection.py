"""Read-only display projection. No assessment, inventory access or provider calls."""
from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import sqlite3

from .analyst_adapter import adapt_analyst_incident
from .contracts import AnalystAlert, content_hash, parse_time
from .migrations import validate_environment
from .orchestrator_contract import serialize_forecast, validate_contract
from .private_paths import PRIVATE_DIR, private_path

SCHEMA = "prognostic_display.v1"
MAX_BATCH = 50


def incident_binding(incident):
    """Pure normalization/fingerprint, identical to the observer client input."""
    alert = AnalystAlert.from_dict(adapt_analyst_incident(incident))
    return alert.data["analyst_revision"], alert.input_fingerprint


def display_state(state, reason, *, enabled=True, environment=None):
    return {"schema_version":SCHEMA, "enabled":enabled, "state":state, "reason":reason,
            "environment":environment, "incident_revision":None, "input_fingerprint":None,
            "forecast_id":None, "forecast_revision":None, "status":None, "risk_score":None,
            "risk_score_basis":None, "numeric_assessment_status":"unavailable", "explanation_status":"unavailable",
            "selected_path":None, "likelihood_index":None, "probability":None, "heuristic":True,
            "risk_score_may_include_asset_impact":None, "behavioral_score_source":"unknown",
            "blast_radius":None, "time_horizon":None, "generated_at":None, "explanation":None, "issues":[]}


def safe_code(value):
    return value if isinstance(value,str) and re.fullmatch(r"[a-z][a-z0-9_]{0,100}",value) else "forecast_unavailable"


class DisplayReader:
    def __init__(self, *, environment="test", history_path=None, log_directory=None):
        self.environment = validate_environment(environment)
        self.history_path = private_path(history_path or PRIVATE_DIR/"orchestrator/forecast_history.db")
        self.log_directory = private_path(log_directory or PRIVATE_DIR/"orchestrator-observer")
        if self.history_path.name.casefold() == "soc_agents.db":
            raise ValueError("Display reads only agent-owned forecast history")

    def _receipts(self):
        if not self.log_directory.exists():
            return []
        rows, total = [], 0
        for index,path in enumerate(self.log_directory.glob("*.json")):
            if index >= 4096:
                raise ValueError("Receipt limit")
            with path.open("rb") as stream:
                raw = stream.read(65537)
            total += len(raw)
            if len(raw)>65536 or total>8*1024*1024:
                raise ValueError("Receipt size limit")
            row = json.loads(raw)
            if row.get("response_type") != "orchestrator_shadow_decision" or row.get("environment") != self.environment:
                continue
            if row.get("dry_run") is not True or row.get("executed_actions") != []:
                raise ValueError("Invalid receipt")
            rows.append((parse_time(row["created_at"]),str(row.get("decision_id","")),row))
        return rows

    def _open_history(self):
        # Snapshot includes committed WAL data; never use immutable=1 here.
        uri = self.history_path.resolve().as_uri() + "?mode=ro"
        connection = sqlite3.connect(uri, uri=True, timeout=0.25)
        try:
            connection.execute("PRAGMA query_only=ON")
            connection.execute("PRAGMA busy_timeout=250")
            connection.execute("BEGIN")
            return connection
        except BaseException:
            connection.close()
            raise

    def _forecast(self, receipt, cache):
        if cache.get("failed"):
            raise ValueError("History unavailable")
        if "connection" not in cache:
            try:
                cache["connection"]=self._open_history()
            except (OSError,sqlite3.Error,ValueError):
                cache["failed"]=True
                raise
        row = cache["connection"].execute("SELECT response_json FROM forecasts WHERE forecast_id=? AND environment=?",
                                        (receipt["forecast_id"],self.environment)).fetchone()
        if row is None:
            raise ValueError("Missing forecast")
        return json.loads(row[0])

    def read_many(self, incidents, *, work_items=(), detail=False, now=None):
        if len(incidents)>MAX_BATCH:
            raise ValueError("Batch limit exceeded")
        if not incidents:
            return {}
        now = now or datetime.now(timezone.utc)
        try:
            receipts = self._receipts() if any((i.get("risk_analysis") or {}).get("verdict")!="benign" for i in incidents) else []
        except (OSError,ValueError,TypeError,KeyError,AttributeError):
            receipts = None
        queued = set()
        requested = {i.get("incident_id") for i in incidents if (i.get("risk_analysis") or {}).get("verdict")!="benign"}
        for encoded in work_items:
            try:
                job = json.loads(encoded)
                if job.get("kind")=="assess" and job.get("alert_id") in requested and job.get("environment")==self.environment:
                    queued.add((job["alert_id"],*incident_binding(job["incident"])))
            except (ValueError,TypeError,KeyError,AttributeError):
                continue
        cache={}
        try:
            return {i["incident_id"]:self._one(i,receipts,queued,detail,now,cache) for i in incidents}
        finally:
            if "connection" in cache:cache["connection"].close()

    def _one(self, incident, receipts, queued, detail, now, cache):
        def state(name,reason):
            return display_state(name,reason,environment=self.environment)
        if (incident.get("risk_analysis") or {}).get("verdict")=="benign":
            return state("skipped_benign","skipped_benign")
        try:
            revision,fingerprint = incident_binding(incident)
        except (ValueError,TypeError,KeyError,AttributeError):
            return state("unavailable","invalid_analyst_input")
        identity = incident["incident_id"]
        if (identity,revision,fingerprint) in queued:
            result=state("pending","observer_work_pending")
        elif receipts is None:
            result=state("unavailable","observer_receipts_unavailable")
        else:
            relevant=[]
            for created,decision_id,row in receipts:
                if row.get("incident_ref")!=content_hash(identity):continue
                bound = row.get("analyst_revision_ref")==content_hash(revision)
                unbound_error = (row.get("analyst_revision_ref") is None and row.get("forecast_response_type")=="operational_error"
                                 and created>=parse_time(incident["risk_analysis"]["triaged_at"]))
                if bound or unbound_error:relevant.append((created,decision_id,row))
            if not relevant:
                result=state("not_recorded","no_forecast_recorded")
            else:
                created,_,row=max(relevant,key=lambda x:(x[0],x[1]))
                if created>now:
                    result=state("unavailable","invalid_observer_receipt")
                elif row.get("forecast_response_type")!="risk_forecast":
                    result=state("unavailable",safe_code(row.get("forecast_reason")))
                else:
                    try:
                        response=self._forecast(row,cache)
                        if response.get("shadow_context",{}).get("source")!="orchestrator_shadow":
                            raise ValueError("Not an observer assessment")
                        original_status=response.get("status")
                        checked=response
                        # The display contract permits Not scored even when an
                        # older producer labeled a nullable assessment complete.
                        # Validate all other fields without inventing a number.
                        if original_status=="complete" and response.get("risk_score") is None:
                            checked=deepcopy(response)
                            checked["status"]="partial"
                        contract=serialize_forecast(checked)
                        validate_contract(contract,expected_alert_id=identity,expected_revision=revision,
                                          expected_fingerprint=fingerprint,expected_environment=self.environment,now=now)
                        if (row.get("forecast_id")!=contract["forecast_id"] or row.get("forecast_revision")!=contract["forecast_revision"] or row.get("forecast_status")!=original_status
                            or row.get("forecast_reason")!=contract["reason"]):
                            raise ValueError("Receipt mismatch")
                        result=state(original_status,contract["reason"])
                        for key in ("forecast_id","forecast_revision","status","risk_score","risk_score_basis",
                                    "numeric_assessment_status","explanation_status","risk_score_may_include_asset_impact",
                                    "behavioral_score_source","time_horizon","generated_at","issues"):
                            result[key]=contract[key]
                        result["status"]=original_status
                        if not detail:
                            result["issues"]=[{"code":safe_code(i["code"]),"detail":"See incident forecast details."} for i in contract["issues"]]
                        if detail:
                            result.update(selected_path=contract["selected_path"],likelihood_index=contract["likelihood_index"],
                                          blast_radius=contract["blast_radius"])
                            explanation=response.get("explanation") or {}
                            selected=(contract.get("selected_path") or {}).get("candidate_id")
                            comments=[c.get("text","") for c in explanation.get("candidate_explanations",[]) if c.get("candidate_id")==selected]
                            summary=explanation.get("summary","")
                            if not isinstance(summary,str) or any(not isinstance(t,str) for t in comments):
                                raise ValueError("Invalid explanation")
                            result["explanation"]={"summary":summary[:65536],"text":"\n".join(comments)[:65536]}
                    except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,AttributeError):
                        result=state("unavailable","stored_forecast_unavailable")
        result.update(incident_revision=revision,input_fingerprint=fingerprint)
        return result
