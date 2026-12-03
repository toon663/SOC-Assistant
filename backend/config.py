"""Environment-backed configuration for the cybersecurity agent service."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

# Fixed location, so starting the backend from another folder does not create a second database.
DEFAULT_DATABASE_PATH = str(Path(__file__).resolve().parent / "soc_agents.db")


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "SOC Multi-Agent Platform"
    environment: str = "development"
    database_path: str = DEFAULT_DATABASE_PATH
    require_human_approval: bool = True
    api_key: str = ""
    log_level: str = "INFO"
    memory_limit: int = 1000
    retrieval_top_k: int = 5
    # Enables /dev endpoints (synthetic scenarios, malware demo, resets). Never enable in production.
    dev_mode: bool = False
    # Claude review of incidents the triage rules leave unresolved: off, auto, or all.
    # Sends incident evidence (log messages, usernames, hosts, IPs) to the Claude API.
    llm_triage: str = "off"
    llm_model: str = "claude-opus-5-5"
    llm_effort: str = "medium"
    llm_max_reviews_per_hour: int = 30
    # Act-first tier: SOC_ACT_FIRST=0 turns it off and the dashboard cannot turn it back on.
    act_first_allowed: bool = True
    act_first_max_per_hour: int = 10
    # Actions allowed to act first until changed on the dashboard; widened one action at a time.
    act_first_actions: tuple = ("quarantine_file",)
    # Minutes to verify an act-first action before the incident is escalated.
    verify_deadline_minutes: int = 60
    # Response connectors: "simulated" (default) or "windows" (Windows Firewall and PowerShell remoting).
    # In windows mode only hosts in SOC_RESPONSE_TARGETS are really changed; the rest stay simulated.
    response_mode: str = "simulated"
    response_targets: tuple = ()
    soc_server_addresses: tuple = ()

    # Parse optional observer bounds only inside the guarded API initializer.
    # Bad observer settings must not prevent legacy ingestion from starting.
    prognostic_mode: str = "off"
    prognostic_environment: str = "test"
    prognostic_inventory_path: str = ""
    prognostic_timeout_seconds: float | str = 3.0
    prognostic_queue_size: int | str = 64

    @classmethod
    def from_env(cls) -> "Settings":
        return cls(
            app_name=os.getenv("SOC_APP_NAME", cls.app_name),
            environment=os.getenv("SOC_ENVIRONMENT", cls.environment),
            database_path=os.getenv("SOC_DATABASE_PATH", cls.database_path),
            require_human_approval=_bool("SOC_REQUIRE_HUMAN_APPROVAL", True),
            api_key=os.getenv("SOC_API_KEY", ""),
            log_level=os.getenv("SOC_LOG_LEVEL", "INFO"),
            memory_limit=int(os.getenv("SOC_MEMORY_LIMIT", "1000")),
            retrieval_top_k=int(os.getenv("SOC_RETRIEVAL_TOP_K", "5")),
            dev_mode=_bool("SOC_DEV_MODE", False),
            llm_triage=os.getenv("SOC_LLM_TRIAGE", cls.llm_triage).strip().lower(),
            llm_model=os.getenv("SOC_LLM_MODEL", cls.llm_model),
            llm_effort=os.getenv("SOC_LLM_EFFORT", cls.llm_effort),
            llm_max_reviews_per_hour=int(os.getenv("SOC_LLM_MAX_REVIEWS_PER_HOUR", "30")),
            act_first_allowed=_bool("SOC_ACT_FIRST", True),
            act_first_max_per_hour=int(os.getenv("SOC_ACT_FIRST_MAX_PER_HOUR", "10")),
            act_first_actions=tuple(a.strip() for a in os.getenv("SOC_ACT_FIRST_ACTIONS", "quarantine_file").split(",") if a.strip()),
            verify_deadline_minutes=int(os.getenv("SOC_VERIFY_DEADLINE_MINUTES", "60")),
            response_mode=os.getenv("SOC_RESPONSE_MODE", "simulated").strip().lower(),
            response_targets=tuple(t.strip() for t in os.getenv("SOC_RESPONSE_TARGETS", "").split(",") if t.strip()),
            soc_server_addresses=tuple(t.strip() for t in os.getenv("SOC_SERVER_ADDRESSES", "").split(",") if t.strip()),
            prognostic_mode=os.getenv("SOC_PROGNOSTIC_MODE", "off").strip().lower(),
            prognostic_environment=os.getenv("SOC_PROGNOSTIC_ENVIRONMENT", "test").strip().lower(),
            prognostic_inventory_path=os.getenv("SOC_PROGNOSTIC_INVENTORY_PATH", ""),
            prognostic_timeout_seconds=os.getenv("SOC_PROGNOSTIC_TIMEOUT_SECONDS", "3"),
            prognostic_queue_size=os.getenv("SOC_PROGNOSTIC_QUEUE_SIZE", "64"),
        )


settings = Settings.from_env()
