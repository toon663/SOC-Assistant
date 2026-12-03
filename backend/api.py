""""Optional FastAPI interface for submitting and reviewing incidents."""
from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
import logging
from fastapi.staticfiles import StaticFiles



from dataclasses import asdict
from typing import Any, Optional

from agents import SecurityEvent, SecurityOperationsPipeline, Severity, incident_from_dict, incident_to_dict, utc_now
from playbooks import RESPONSE_ACTIONS
from config import settings
from database import IncidentRepository
from explain import annotate, warm_up
from file_scan import ScanUnavailable
from integrations import IntegrationHub
from live_detection import LiveDetector
from security_log import gather_security_events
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


class ScanPathRequest(BaseModel):
    path: str = Field(min_length=1, max_length=1024)
    host: str = Field(default="localhost", min_length=1, max_length=255)


def create_app():
    if FastAPI is None:
        raise RuntimeError("FastAPI is not installed; run: pip install -r requirements.txt")

    startup_callbacks = []
    shutdown_callbacks = []

    # Starlette 1.x dropped add_event_handler; startup and shutdown work run through lifespan instead.
    @asynccontextmanager
    async def lifespan(_app):
        for callback in startup_callbacks:
            callback()
        yield
        for callback in shutdown_callbacks:
            callback()

    app = FastAPI(title=settings.app_name, lifespan=lifespan)
    warm_up()

    @app.get("/")
    def root():
        return {
            "name": "SOC Multi-Agent Platform",
            "status": "running",
            "frontend": "/app/",
            "docs": "/docs",
        }


    if settings.response_mode == "windows":
        from windows_response import WindowsResponseHub
        systems = WindowsResponseHub(settings.response_targets, settings.soc_server_addresses)
    else:
        systems = IntegrationHub()
    repository = IncidentRepository(settings.database_path)
    pipeline = SecurityOperationsPipeline(systems=systems, require_approval=settings.require_human_approval)
    pipeline.orchestrator.decision_history = repository.decision_history
    orchestrator = pipeline.orchestrator
    # Kill switch: SOC_ACT_FIRST=0 always wins; otherwise the last change made from the dashboard, kept across restarts.
    act_first_allowed = settings.act_first_allowed
    act_first_change = repository.get_control("act_first")
    orchestrator.act_first_enabled = act_first_allowed and (act_first_change or {}).get("enabled", True)
    orchestrator.act_first_max_per_hour = settings.act_first_max_per_hour
    # Act-first per action: the last change from the dashboard, else SOC_ACT_FIRST_ACTIONS (quarantine only).
    actions_change = repository.get_control("act_first_actions")
    orchestrator.act_first_actions = set(actions_change["actions"] if actions_change else
                                         [a for a in settings.act_first_actions if a in RESPONSE_ACTIONS])
    orchestrator.verify_deadline_minutes = settings.verify_deadline_minutes
    from verification import VerificationWatchdog
    watchdog = VerificationWatchdog(repository, systems.create_ticket)
    startup_callbacks.append(watchdog.start)
    shutdown_callbacks.append(watchdog.stop)

    def act_first_view() -> dict[str, Any]:
        return {**orchestrator.act_first_status(), "allowed_by_settings": act_first_allowed, "last_change": repository.get_control("act_first"),
                "last_actions_change": repository.get_control("act_first_actions")}
    observer = None
    observer_initialization_error = False
    if settings.prognostic_mode != "off":
        try:
            if settings.prognostic_mode != "shadow":
                raise ValueError("Unsupported observer mode")
            from prognostic_bridge import create_observer
            observer = create_observer(settings)
            pipeline.orchestrator.prognostic_observer = observer
            app.state.prognostic_observer = observer
            def close_observer():
                try:
                    observer.close()
                except Exception:
                    try:
                        observer.record_failure("observer_shutdown_failed")
                    except Exception:
                        pass  # Observer cleanup must not break legacy shutdown.
            shutdown_callbacks.append(close_observer)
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

    @app.post("/scan")
    def scan_computer() -> dict[str, Any]:
        """Scan the backend host on demand; persist an incident only for findings."""
        try:
            batch = gather_security_events()
        except PermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except (RuntimeError, OSError) as exc:
            logging.getLogger(__name__).exception("Computer scan failed")
            raise HTTPException(status_code=503, detail=str(exc)) from exc
        events = pipeline.sentinel.inspect_computer(batch)
        incident = None
        if events:
            # A repeat scan must not overwrite an incident a human already decided.
            stored = repository.get_incident(pipeline.sentinel.detect_anomaly(events).incident_id)
            if stored and stored.get("action_result", {}).get("status") not in {None, "open", "approval_required"}:
                incident = annotate(stored)
            else:
                run = pipeline.run(events, approved=False, continues=stored)
                repository.save_incident(run)
                incident = annotate(incident_to_dict(run))
        return {
            "snapshot": asdict(batch),
            "anomalies": [event.metadata for event in events],
            "incident": incident,
        }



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
            # Re-sent events keep the stored audit trail and the actions a reviewer rejected.
            incident = pipeline.run(events, approved=False, continues=stored)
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

    @app.post("/incidents/{incident_id}/decision")
    def decide_incident(incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Human verification gate: approve runs the Orchestrator's plan; deny re-triages and proposes a new plan without the rejected actions."""
        decision = payload.get("decision")
        reviewer = payload.get("reviewer")
        reason = payload.get("reason")
        if not isinstance(decision, str) or decision not in {"approve", "deny"}:
            raise HTTPException(status_code=422, detail="decision must be approve or deny")
        if not isinstance(reviewer, str) or not reviewer.strip() or len(reviewer) > 200:
            raise HTTPException(status_code=422, detail="reviewer must contain 1 to 200 characters")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
            raise HTTPException(status_code=422, detail="reason must contain 1 to 2000 characters")
        stored = repository.get_incident(incident_id)
        if stored is None:
            raise HTTPException(status_code=404, detail="incident not found")
        related = windows_ingest.related_activity(incident_from_dict(stored)) if decision == "deny" else ()
        queued = False

        def decide(incident):
            nonlocal queued
            pipeline.review_response(incident, decision, reviewer, reason, related)
            # A rejected plan always gets a second opinion, unless re-triage already found it benign and resolved it.
            queued = (
                decision == "deny" and reviews is not None
                and incident.action_result.get("status") == "approval_required"
                and reviews.mark_pending(incident, force=True)
            )

        try:
            result = repository.update_pending_incident(incident_id, decide)
        except LookupError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        if queued:
            reviews.enqueue(incident_id)
        return annotate(result)

    @app.get("/orchestrator/status")
    def orchestrator_status() -> dict[str, Any]:
        """Whether the trained response model is loaded, and how many analyst decisions it has learned from."""
        model = pipeline.orchestrator.model
        if model is None:
            return observer_status({"model_loaded": False, "decided_by": "rules_fallback", "act_first": act_first_view()})
        return observer_status({"model_loaded": True, "decided_by": "model", **model.info, "thresholds": model.thresholds, "act_first": act_first_view()})

    @app.post("/orchestrator/act-first/actions")
    def set_act_first_actions(payload: dict[str, Any]) -> dict[str, Any]:
        """Choose which actions may act first (widen one at a time). Kept across restarts."""
        actions, changed_by, reason = payload.get("actions"), payload.get("changed_by"), payload.get("reason")
        if not isinstance(actions, list) or any(not isinstance(a, str) or a not in RESPONSE_ACTIONS for a in actions):
            raise HTTPException(status_code=422, detail=f"actions must be a list drawn from {sorted(RESPONSE_ACTIONS)}")
        if not isinstance(changed_by, str) or not changed_by.strip() or len(changed_by) > 200:
            raise HTTPException(status_code=422, detail="changed_by must contain 1 to 200 characters")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
            raise HTTPException(status_code=422, detail="reason must contain 1 to 2000 characters")
        chosen = sorted(set(actions))
        change = {"actions": chosen, "changed_by": changed_by.strip(), "reason": reason.strip(), "changed_at": utc_now()}
        repository.set_control("act_first_actions", change)
        orchestrator.act_first_actions = set(chosen)
        logging.getLogger(__name__).warning("Act-first actions set to %s by %s: %s", chosen or "none", change["changed_by"], change["reason"])
        return act_first_view()

    @app.post("/orchestrator/verification/check")
    def check_verification_deadlines() -> dict[str, Any]:
        """Run the deadline check now (it also runs every minute in the background)."""
        return {"escalated": watchdog.sweep()}

    @app.get("/response/status")
    def response_status() -> dict[str, Any]:
        """Whether responses are simulated or really run, and on which hosts."""
        return systems.status() if hasattr(systems, "status") else {"mode": "simulated", "targets": []}

    @app.post("/response/check")
    def response_check(host: str = Query(min_length=1, max_length=255)) -> dict[str, Any]:
        """Read-only check that a target host can be reached and managed (connection, admin rights, firewall)."""
        if not hasattr(systems, "check"):
            raise HTTPException(status_code=409, detail="Responses are simulated; start the backend with SOC_RESPONSE_MODE=windows")
        return systems.check(host)

    @app.get("/orchestrator/act-first")
    def act_first_status() -> dict[str, Any]:
        """The act-first kill switch, the hourly cap and how much of it was used, and the protected hosts."""
        return act_first_view()

    @app.post("/orchestrator/act-first")
    def set_act_first(payload: dict[str, Any]) -> dict[str, Any]:
        """Kill switch: turn act-first off (or back on). Takes effect at once and is kept across restarts."""
        enabled, changed_by, reason = payload.get("enabled"), payload.get("changed_by"), payload.get("reason")
        if not isinstance(enabled, bool):
            raise HTTPException(status_code=422, detail="enabled must be true or false")
        if not isinstance(changed_by, str) or not changed_by.strip() or len(changed_by) > 200:
            raise HTTPException(status_code=422, detail="changed_by must contain 1 to 200 characters")
        if not isinstance(reason, str) or not reason.strip() or len(reason) > 2000:
            raise HTTPException(status_code=422, detail="reason must contain 1 to 2000 characters")
        if enabled and not act_first_allowed:
            raise HTTPException(status_code=409, detail="Act-first is turned off by SOC_ACT_FIRST=0 and cannot be turned on from here")
        change = {"enabled": enabled, "changed_by": changed_by.strip(), "reason": reason.strip(), "changed_at": utc_now()}
        repository.set_control("act_first", change)
        orchestrator.act_first_enabled = enabled
        logging.getLogger(__name__).warning("Act-first turned %s by %s: %s", "on" if enabled else "off", change["changed_by"], change["reason"])
        return act_first_view()



    frontend_dir = Path(__file__).resolve().parent / "frontend"

    app.mount(
        "/app",
        StaticFiles(directory=frontend_dir, html=True),
        name="frontend",
    )


    
    return app

    



app = create_app() if FastAPI is not None else None
