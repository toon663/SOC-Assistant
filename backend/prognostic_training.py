"""Opt-in bridge for collecting Prognostic training snapshots and outcomes."""

from __future__ import annotations

from pathlib import Path
import sqlite3

from agents import Incident, incident_to_dict, utc_now
from Prognostic_Agent.model_features import extract_features
from Prognostic_Agent.training_dataset import initialize, record_outcome, record_snapshot


REPO_ROOT = Path(__file__).resolve().parent.parent
PRIVATE_ROOT = (REPO_ROOT / "Prognostic_Agent" / "private").resolve()
DEFAULT_PATH = PRIVATE_ROOT / "training" / "progression.sqlite3"


class PrognosticTrainingRecorder:
    """Best-effort writer for agent-owned, labeled progression data."""

    def __init__(self, path: str | Path = DEFAULT_PATH, environment: str = "test"):
        candidate = Path(path)
        if not candidate.is_absolute():
            candidate = REPO_ROOT / candidate
        self.path = candidate.resolve()
        if not self.path.is_relative_to(PRIVATE_ROOT):
            raise ValueError("training database must be below Prognostic_Agent/private")
        self.environment = environment
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.connection = sqlite3.connect(self.path, timeout=5)
        initialize(self.connection)

    def has_snapshot(self, incident_id: str) -> bool:
        row = self.connection.execute(
            "SELECT 1 FROM progression_snapshots WHERE environment=? AND incident_id=?",
            (self.environment, incident_id),
        ).fetchone()
        return row is not None

    def record_snapshot_for_incident(self, incident: Incident) -> bool:
        if self.has_snapshot(incident.incident_id):
            return False
        forecast_at = utc_now()
        payload = incident_to_dict(incident)
        features = extract_features(payload, as_of=forecast_at)
        record_snapshot(self.connection, self.environment, {
            "incident_id": incident.incident_id,
            "group_id": incident.alert.get("fingerprint", incident.incident_id),
            "forecast_at": forecast_at,
            "features": features,
            "baseline_score": incident.forecast.get("forecast_score"),
        })
        return True

    def record_outcome_for_incident(self, incident_id: str, payload: dict) -> None:
        record_outcome(self.connection, self.environment, {
            **payload,
            "incident_id": incident_id,
            "recorded_at": payload.get("recorded_at") or utc_now(),
        })

    def close(self) -> None:
        self.connection.close()

