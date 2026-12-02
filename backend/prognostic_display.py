"""Optional, read-only display gateway. Never runs forecasting or actions."""
import importlib
import importlib.util
from pathlib import Path
import sys

MAX_BATCH = 50


class PrognosticDisplay:
    def __init__(self, *, mode, environment, observer):
        self.enabled = mode == "shadow"
        self.environment = environment if environment in {"test","demo","production"} else None
        self.observer = observer
        self.reader = None
        if not self.enabled or observer is None:
            return
        try:
            # Startup-only optional import, including when launched in backend/.
            if "Prognostic_Agent" not in sys.modules:
                package = Path(__file__).resolve().parent.parent/"Prognostic_Agent"
                spec = importlib.util.spec_from_file_location("Prognostic_Agent",package/"__init__.py",submodule_search_locations=[str(package)])
                module = importlib.util.module_from_spec(spec)
                sys.modules[spec.name] = module
                try:
                    spec.loader.exec_module(module)
                except Exception:
                    sys.modules.pop(spec.name,None)
                    raise
            self.reader = importlib.import_module("Prognostic_Agent.ui_projection").DisplayReader(environment=environment)
        except Exception:
            pass  # No exception content or private paths reach logs/responses.

    def unavailable(self, reason="display_read_unavailable"):
        return {"schema_version":"prognostic_display.v1","enabled":self.enabled,
                "state":"unavailable" if self.enabled else "disabled",
                "reason":reason if self.enabled else "observer_off", "environment":self.environment if self.enabled else None,
                "risk_score":None,"probability":None,"explanation":None}

    def read(self, incidents, *, detail=False):
        if len(incidents)>MAX_BATCH:
            raise ValueError("Batch exceeds 50")
        if not incidents:
            return {}
        if not self.enabled:
            return {i["incident_id"]:self.unavailable() for i in incidents}
        try:
            if self.reader is None or self.observer is None:
                raise RuntimeError("Unavailable")
            work = self.observer.display_work_items()
            return self.reader.read_many(incidents,work_items=work,detail=detail)
        except Exception:
            return {i["incident_id"]:self.unavailable() for i in incidents}
