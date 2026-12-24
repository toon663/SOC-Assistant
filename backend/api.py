""""Optional FastAPI interface for submitting and reviewing incidents."""
from __future__ import annotations

from pathlib import Path
import logging
from fastapi.staticfiles import StaticFiles



from typing import Any, Optional

from analyst_model import VerdictModel
from agents import SecurityEvent, SecurityOperationsPipeline, Severity, incident_from_dict, incident_to_dict, utc_now
from config import settings
from database import IncidentRepository
from explain import annotate, readable_title, warm_up
from file_scan import ScanUnavailable
from integrations import IntegrationHub
from live_detection import LiveDetector
from sentinel_learning import score_labels
from llm_analyst import ClaudeAnalyst, ReviewWorker
from windows_ingest import DEFAULT_THRESHOLD, IngestUnavailable, WindowsIngestService

try:
    from fastapi import FastAPI, HTTPException, Query, Request, Response
    from pydantic import BaseModel, Field
except ImportError:  # pragma: no cover - exercised only without optional dependencies
    FastAPI = None
    HTTPException = RuntimeError
    BaseModel = object
    Request = None
    Response = None
    Query = Field = lambda *args, **kwargs: None

MAX_UPLOAD_BYTES = 128 * 1024 * 1024


class WindowsCollectionRequest(BaseModel):
    logs: list[str] = Field(default=["Security", "System", "Application"], min_length=1, max_length=10)
    hours: int = Field(default=24, ge=1, le=720)
    max_events_per_log: int = Field(default=500, ge=1, le=5000)
    threshold: float = Field(default=DEFAULT_THRESHOLD, gt=0, le=1)


class ResolveRequest(BaseModel):
    note: str = Field(default="", max_length=4000)


class PrognosticOutcomeRequest(BaseModel):
    evidence_ref: str = Field(min_length=1, max_length=256)
    continuous_observation_through: Optional[str] = None
    escalation_at: Optional[str] = None
    observed_stage: Optional[str] = Field(default=None, max_length=256)
    contained_at: Optional[str] = None
    recorded_at: Optional[str] = None


class ScanPathRequest(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    host: str = Field(default="localhost", min_length=1, max_length=255)


def create_app():
    if FastAPI is None:
        raise RuntimeError("FastAPI is not installed; run: pip install -r requirements.txt")

    app = FastAPI(title=settings.app_name)
    warm_up()

    @app.get("/")
    def root():
        return {
            "name": "SOC Multi-Agent Platform",
            "status": "running",
            "frontend": "/app/",
            "docs": "/docs",
        }


    systems = IntegrationHub()
    repository = IncidentRepository(settings.database_path)
    from prognostic_promotion import evaluate_promotion
    promotion = evaluate_promotion(
        settings.prognostic_promotion_stage,
        settings.prognostic_model_path,
        settings.prognostic_approval_path,
        minimum_metrics={
            "roc_auc": settings.prognostic_min_roc_auc,
            "f1": settings.prognostic_min_f1,
            "brier_score": settings.prognostic_max_brier_score,
            "average_precision": settings.prognostic_min_average_precision,
        },
        minimum_recall=settings.prognostic_min_recall,
        minimum_ci_lower=settings.prognostic_min_roc_auc_ci_lower,
        maximum_ci_width=settings.prognostic_max_roc_auc_ci_width,
        maximum_p95_latency_ms=settings.prognostic_max_p95_latency_ms,
        allow_metric_override=settings.prognostic_allow_metric_override,
    )
    prognostic_engine = None
    prognostic_comparison = None
    if settings.prognostic_engine == "legacy":
        effective_engine = "legacy"
    elif settings.prognostic_promotion_stage in {"bi", "orchestrator"}:
        effective_engine = promotion["effective_engine"]
    else:
        effective_engine = "compare"
    if effective_engine in {"new", "compare"}:
        try:
            from prognostic_service import NewPrognosticService
            candidate = NewPrognosticService(
                environment=settings.prognostic_environment,
                inventory_path=settings.prognostic_inventory_path,
                model_path=settings.prognostic_model_path,
                model_mode="active",
            )
            if effective_engine == "new":
                prognostic_engine = candidate
            else:
                prognostic_comparison = candidate
        except Exception:
            logging.getLogger(__name__).exception("New Prognostic_Agent unavailable; using legacy engine")
            effective_engine = "legacy"
    training_recorder = None
    if settings.prognostic_training_enabled:
        try:
            from prognostic_training import PrognosticTrainingRecorder
            training_recorder = PrognosticTrainingRecorder(
                settings.prognostic_training_db,
                environment=settings.prognostic_environment,
            )
        except Exception:
            logging.getLogger(__name__).exception("Prognostic training recorder unavailable")
    pipeline = SecurityOperationsPipeline(
        systems=systems,
        require_approval=settings.require_human_approval,
        training_recorder=training_recorder,
        prognostic_engine=prognostic_engine,
        prognostic_comparison=prognostic_comparison,
        prognostic_stage=settings.prognostic_promotion_stage,
        verdict_model=VerdictModel.load() if settings.analyst_network else None,
    )
    if training_recorder is not None:
        app.router.add_event_handler("shutdown", training_recorder.close)

    @app.get("/prognostic/status")
    def prognostic_status():
        active = prognostic_engine or prognostic_comparison
        learned = getattr(active, "learned_model", None)
        return {"effective_engine": effective_engine, "stage": settings.prognostic_promotion_stage,
                "model_loaded": learned is not None,
                "model_version": learned.metadata.get("model_version") if learned else None,
                "artifact_sha256": learned.artifact_sha256 if learned else None,
                "promotion": promotion, "require_human_approval": settings.require_human_approval}
    observer = None
    observer_initialization_error = False
    if settings.prognostic_mode != "off":
        try:
            if settings.prognostic_mode != "shadow":
                raise ValueError("Unsupported observer mode")
            from prognostic_bridge import create_observer
            observer = create_observer(settings)
            def close_observer():
                try:
                    observer.close()
                except Exception:
                    try:
                        observer.record_failure("observer_shutdown_failed")
                    except Exception:
                        pass  # Observer cleanup must not break legacy shutdown.
            # Registered on the router: FastAPI no longer has app.add_event_handler.
            # Registered before wiring, so a later failure still closes the observer.
            app.router.add_event_handler("shutdown", close_observer)
            pipeline.orchestrator.prognostic_observer = observer
            app.state.prognostic_observer = observer
        except Exception:
            # Retained in process memory and exposed by /orchestrator/status.
            # Do not put observer failures into Incident or backend storage.
            observer_initialization_error = True

    def observer_status(payload):
        if observer is not None:
            try:
                payload["prognostic_observer"] = observer.status()
            except Exception:
                payload["prognostic_observer"] = {"mode":"unavailable", "environment":"test", "reason":"observer_status_failed"}
        elif observer_initialization_error:
            payload["prognostic_observer"] = {"mode":"unavailable", "environment":"test", "reason":"observer_initialization_failed"}
        return payload

    from prognostic_display import PrognosticDisplay
    display = PrognosticDisplay(mode=settings.prognostic_mode,environment=settings.prognostic_environment,observer=observer)
    app.state.prognostic_display = display

    pipeline.sentinel.labels_for = repository.sentinel_labels
    pipeline.analyst.decisions_for = repository.past_decisions
    windows_ingest = WindowsIngestService(pipeline, repository)
    live = LiveDetector(windows_ingest)
    reviews = None
    if settings.llm_triage != "off":
        analyst = ClaudeAnalyst(
            model=settings.llm_model,
            effort=settings.llm_effort,
            ip_reputation=systems.lookup_ip_reputation,
            get_incident=repository.get_incident,
        )
        reviews = ReviewWorker(
            analyst, repository, pipeline, windows_ingest.related_activity,
            mode=settings.llm_triage, max_per_hour=settings.llm_max_reviews_per_hour,
        )
        windows_ingest.reviews = reviews

    @app.get("/llm/status")
    def llm_status() -> dict[str, Any]:
        """Whether Claude review is on, and its queue and outcome counts."""
        return reviews.status() if reviews else {"mode": "off"}

    @app.post("/incidents/{incident_id}/review")
    def request_review(incident_id: str) -> dict[str, Any]:
        """Ask Claude to review one incident now, whatever the rules decided."""
        if reviews is None:
            raise HTTPException(status_code=409, detail="Claude review is off; start the backend with SOC_LLM_TRIAGE=auto")
        stored = repository.get_incident(incident_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="incident not found")
        incident = incident_from_dict(stored)
        # Fresh rule triage, so the new review is not merged on top of an earlier one.
        pipeline.analyst.analyze(incident, windows_ingest.related_activity(incident))
        incident.risk_analysis["claude_review"] = {"status": "pending", "queued_at": utc_now(), "requested": True}
        repository.save_incident(incident)
        reviews.enqueue(incident_id)
        return annotate(incident_to_dict(incident))

    @app.get("/live/status")
    def live_status() -> dict[str, Any]:
        """Live detection state: running, last/next poll, and running totals."""
        return live.status()

    @app.post("/live/start")
    def live_start() -> dict[str, Any]:
        """Poll this host's Event Viewer every 30 seconds until stopped."""
        try:
            return live.start()
        except IngestUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/live/stop")
    def live_stop() -> dict[str, Any]:
        return live.stop()

    @app.post("/ingest/windows")
    def ingest_windows(request: WindowsCollectionRequest) -> dict[str, Any]:
        """Collect from this host's Event Viewer, detect anomalies, and open incidents."""
        try:
            return windows_ingest.collect_and_ingest(
                logs=request.logs,
                hours=request.hours,
                max_events_per_log=request.max_events_per_log,
                threshold=request.threshold,
            )
        except IngestUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc

    @app.post("/ingest/document")
    def ingest_document(
        document: dict[str, Any],
        threshold: float = Query(default=DEFAULT_THRESHOLD, gt=0, le=1),
    ) -> dict[str, Any]:
        """Process a saved gatherer JSON export, for example from another machine."""
        try:
            return windows_ingest.ingest_document(document, threshold=threshold)
        except IngestUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/scan/status")
    def scan_status() -> dict[str, Any]:
        """Whether the Sentinel malware scanner and its models are loaded."""
        return windows_ingest.file_scan.status()

    @app.post("/scan/path")
    def scan_path(request: ScanPathRequest) -> dict[str, Any]:
        """Statically scan a file on this server; a flagged file opens an incident."""
        try:
            result = windows_ingest.file_scan.scan_path(request.path)
        except ScanUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        except (FileNotFoundError, PermissionError) as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        return windows_ingest.ingest_scan_result(result, host=request.host, origin="api-path")

    @app.post("/scan/upload")
    async def scan_upload(
        request: Request,
        filename: str = Query(default="upload.bin", min_length=1, max_length=255),
        host: str = Query(default="uploaded-sample", min_length=1, max_length=255),
    ) -> dict[str, Any]:
        """Scan a file sent as the raw request body (application/octet-stream). It is never executed."""
        declared = int(request.headers.get("content-length") or 0)
        if declared > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="file too large")
        data = await request.body()
        if not data:
            raise HTTPException(status_code=400, detail="request body is empty")
        if len(data) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="file too large")
        try:
            result = windows_ingest.file_scan.scan_bytes(data, filename)
        except ScanUnavailable as exc:
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        return windows_ingest.ingest_scan_result(result, host=host, origin="api-upload")

    @app.get("/dev/status")
    def dev_status() -> dict[str, Any]:
        """Whether dev mode (SOC_DEV_MODE=1) is on, and which test scenarios it offers."""
        if not settings.dev_mode:
            return {"enabled": False}
        import dev_tools

        return {"enabled": True, "scenarios": dev_tools.list_scenarios(), "malware_samples": dev_tools.malware_samples()}

    if settings.dev_mode:
        # Registered only in dev mode, so these test hooks do not exist otherwise.
        import dev_tools

        @app.post("/dev/scenarios/{name}")
        def run_scenario(name: str, host: str = Query(default=dev_tools.DEFAULT_HOST, min_length=1, max_length=255)) -> dict[str, Any]:
            """Inject a synthetic attack scenario through the full ingest pipeline."""
            try:
                document = dev_tools.build_scenario(name, host)
            except KeyError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
            try:
                return windows_ingest.ingest_document(document, source=f"dev-scenario:{name}")
            except IngestUnavailable as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc

        @app.post("/dev/malware-demo")
        def malware_demo(
            sample: str = Query(default="", max_length=64),
            host: str = Query(default=dev_tools.DEFAULT_HOST, min_length=1, max_length=255),
        ) -> dict[str, Any]:
            """Score a stored EMBER2024 test-set malware vector and open the resulting incident."""
            try:
                result = dev_tools.malware_demo_result(windows_ingest.file_scan.scanner, sample or None)
            except ScanUnavailable as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            except FileNotFoundError as exc:
                raise HTTPException(status_code=503, detail=str(exc)) from exc
            return windows_ingest.ingest_scan_result(result, host=host, origin="dev-demo")

        @app.post("/dev/reset")
        def dev_reset(scope: str = Query(pattern="^(events|all)$")) -> dict[str, Any]:
            """events: forget processed log records so they can be replayed. all: also delete every incident."""
            if scope == "all":
                return {"scope": scope, "incidents_deleted": repository.wipe_all()}
            return {"scope": scope, "events_forgotten": repository.forget_processed_events()}

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "environment": settings.environment}

    @app.post("/events")
    def submit_events(payload: dict[str, Any]) -> dict[str, Any]:
        raw_events = payload.get("events", [])
        if not raw_events:
            raise HTTPException(status_code=400, detail="events must contain at least one event")
        try:
            events = [
                SecurityEvent(
                    event_id=str(item["event_id"]),
                    timestamp=item.get("timestamp", utc_now()),
                    source=str(item.get("source", "api")),
                    event_type=str(item["event_type"]),
                    user=item.get("user"),
                    host=item.get("host"),
                    source_ip=item.get("source_ip"),
                    destination=item.get("destination"),
                    message=item.get("message", ""),
                    severity=Severity(item.get("severity", "low")),
                    metadata=item.get("metadata", {}),
                )
                for item in raw_events
            ]
            # Re-sent events must not overwrite an incident a human already decided.
            stored = repository.get_incident(pipeline.sentinel.detect_anomaly(events).incident_id)
            if stored and stored.get("action_result", {}).get("status") not in {None, "open", "approval_required"}:
                return annotate(stored)
            incident = pipeline.run(events, approved=False)
            queued = reviews is not None and reviews.mark_pending(incident)
            repository.save_incident(incident)
            if queued:
                reviews.enqueue(incident.incident_id)
            return annotate(incident_to_dict(incident))
        except (KeyError, ValueError, TypeError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc

    @app.get("/incidents")
    def list_incidents(limit: int = 100) -> list[dict[str, Any]]:
        return [annotate(item) for item in repository.list_incidents(max(1, min(limit, 500)))]

    @app.get("/prognostic/summaries")
    def prognostic_summaries(response: Response, ids: list[str] = Query(...)) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        if not 1 <= len(ids) <= 50 or any(not value.strip() or len(value)>128 for value in ids):
            raise HTTPException(status_code=422, detail="Supply between 1 and 50 incident identifiers, each at most 128 characters", headers={"Cache-Control":"no-store"})
        if not display.enabled:
            return {"schema_version":"prognostic_display.v1","enabled":False,"items":{}}
        found,items = [],{}
        for identity in dict.fromkeys(ids):
            try:
                incident = repository.get_incident(identity)
            except Exception:
                items[identity]=display.unavailable("incident_storage_unavailable")
                continue
            if incident is None:items[identity]=display.unavailable("incident_unavailable")
            else:found.append(incident)
        items.update(display.read(found))
        return {"schema_version":"prognostic_display.v1","enabled":True,"items":items}

    @app.get("/incidents/{incident_id}/prognostic")
    def incident_prognostic(incident_id: str, response: Response) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        if not display.enabled:
            return display.unavailable()
        try:
            incident = repository.get_incident(incident_id)
        except Exception:
            return display.unavailable("incident_storage_unavailable")
        if incident is None:
            raise HTTPException(status_code=404,detail="Forecast unavailable",headers={"Cache-Control":"no-store"})
        return display.read([incident],detail=True)[incident_id]

    @app.get("/incidents/{incident_id}")
    def get_incident(incident_id: str) -> dict[str, Any]:
        incident = repository.get_incident(incident_id)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return annotate(incident)

    @app.post("/incidents/{incident_id}/resolve")
    def resolve_incident(incident_id: str, request: Optional[ResolveRequest] = None) -> dict[str, Any]:
        """Close an incident from the analyst console, with the analyst's reasoning; it leaves the active queue."""
        note = request.note.strip() if request else ""
        incident = repository.resolve_incident(incident_id, resolved_at=utc_now(), note=note)
        if incident is None:
            raise HTTPException(status_code=404, detail="incident not found")
        return annotate(incident)

    @app.post("/incidents/{incident_id}/prognostic-outcome")
    def record_prognostic_outcome(incident_id: str, request: PrognosticOutcomeRequest) -> dict[str, Any]:
        """Record reviewed follow-up evidence for the 24-hour progression label."""
        if training_recorder is None:
            raise HTTPException(status_code=503, detail="prognostic training collection is disabled")
        if repository.get_incident(incident_id) is None:
            raise HTTPException(status_code=404, detail="incident not found")
        payload = request.dict(exclude_none=True)
        try:
            training_recorder.record_outcome_for_incident(incident_id, payload)
        except (ValueError, KeyError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        return {"incident_id": incident_id, "recorded": True}

    @app.post("/incidents/{incident_id}/decision")
    def decide_incident(incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Human verification gate: approve runs the plan, deny sends it back for re-triage, false_alarm closes it."""
        decision = payload.get("decision")
        reviewer = payload.get("reviewer")
        reason = payload.get("reason")
        if not isinstance(decision, str) or decision not in {"approve", "deny", "false_alarm"}:
            raise HTTPException(status_code=422, detail="decision must be approve, deny, or false_alarm")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 200:
            raise HTTPException(status_code=422, detail="reviewer must contain 1 to 200 characters")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
            raise HTTPException(status_code=422, detail="reason must contain 1 to 2000 characters")
        try:
            return annotate(repository.update_pending_incident(
                incident_id,
                lambda incident: pipeline.review(incident, decision, reviewer, reason),
                feedback_label=pipeline.decision_label,
            ))
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc

    @app.get("/sentinel/feedback")
    def sentinel_feedback() -> dict[str, Any]:
        """Analyst labels recorded for Sentinel, and the score adjustment each alert pattern has learned."""
        return {
            "labels": repository.sentinel_feedback_counts(),
            "patterns": [{"pattern": pattern, **score_labels(repository.sentinel_labels(pattern))} for pattern in repository.sentinel_patterns()],
        }

    @app.get("/sentinel/withheld")
    def sentinel_withheld(limit: int = Query(default=100, ge=1, le=500)) -> dict[str, Any]:
        """Alerts Sentinel investigated and is watching or has dismissed, newest first, with its reasons."""
        alerts = repository.list_withheld(limit=limit)
        for alert in alerts:
            alert["title"] = readable_title(alert)
        return {"counts": repository.withheld_counts(), "alerts": alerts}

    @app.post("/sentinel/withheld/{withheld_id}/open")
    def open_withheld(withheld_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Overrule Sentinel: open an incident for an alert it withheld."""
        reviewer = payload.get("reviewer")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 200:
            raise HTTPException(status_code=422, detail="reviewer must contain 1 to 200 characters")
        try:
            return windows_ingest.open_withheld(withheld_id, reviewer.strip())
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc

    @app.get("/analyst/status")
    def analyst_status() -> dict[str, Any]:
        """What the Analyst remembers, whether its verdict network is in use, and how many decisions that learned from."""
        model = pipeline.analyst.verdict_model
        return {"memory": repository.remembered_kinds(), "network_loaded": model is not None, **(model.info if model else {})}

    @app.get("/orchestrator/status")
    def orchestrator_status() -> dict[str, Any]:
        """Whether the trained response model is loaded, and how many analyst decisions it has learned from."""
        model = pipeline.orchestrator.model
        if model is None:
            return observer_status({"model_loaded": False, "decided_by": "rules_fallback", "prognostic_engine": effective_engine,
                                    "prognostic_promotion": promotion})
        return observer_status({"model_loaded": True, "decided_by": "model", "prognostic_engine": effective_engine,
                                "prognostic_promotion": promotion, **model.info, "thresholds": model.thresholds})



    frontend_dir = Path(__file__).resolve().parent / "frontend"

    app.mount(
        "/app",
        StaticFiles(directory=frontend_dir, html=True),
        name="frontend",
    )


    
    return app

    



app = create_app() if FastAPI is not None else None
