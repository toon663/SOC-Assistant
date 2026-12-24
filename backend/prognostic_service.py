"""Backend adapter making the standalone Prognostic_Agent canonical."""

from __future__ import annotations

from pathlib import Path
import sys

from agents import Incident, incident_to_dict

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from Prognostic_Agent import ForecastConfig, build_risk_forecast
from Prognostic_Agent.analyst_adapter import adapt_analyst_incident
from Prognostic_Agent.asset_context import LocalJSONAssetProvider
from Prognostic_Agent.progression_model import load_progression_model


class NewPrognosticService:
    def __init__(self, *, environment="test", inventory_path="", model_path="", model_mode="active"):
        self.config = ForecastConfig(
            environment=environment,
            progression_model_path=Path(model_path) if model_path else None,
            progression_mode=model_mode,
        )
        self.provider = LocalJSONAssetProvider(inventory_path) if inventory_path else None
        # Validate before reporting activation, rather than failing lazily on the first incident.
        self.learned_model = load_progression_model(str(Path(model_path).resolve())) if model_path else None

    def forecast_risk(self, incident: Incident) -> Incident:
        alert = adapt_analyst_incident(incident_to_dict(incident))
        response = build_risk_forecast(alert, config=self.config, asset_provider=self.provider)
        if response.get("response_type") != "risk_forecast":
            raise RuntimeError(response.get("reason", "new_prognostic_forecast_failed"))
        paths = response.get("candidate_paths") or []
        selected = paths[0] if paths else None
        incident.forecast = {
            "forecast_score": response.get("risk_score"),
            "risk_path": [step.get("name", step.get("technique_id")) for step in (selected or {}).get("steps", [])],
            "confidence": (response.get("confidence") or {}).get("value"),
            "status": response.get("status"),
            "reason": response.get("reason"),
            "candidate_paths": paths,
            "learned_prediction": response.get("learned_prediction"),
            "shadow_evaluation": response.get("shadow_evaluation"),
            "engine": "Prognostic_Agent",
            "response": response,
        }
        incident.record("prognostic", "forecast_risk_path", forecast=incident.forecast, engine="Prognostic_Agent")
        return incident

