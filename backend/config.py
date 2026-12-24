"""Environment-backed configuration for the cybersecurity agent service."""

from __future__ import annotations

import os
from dataclasses import dataclass


def _bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "SOC Multi-Agent Platform"
    environment: str = "development"
    database_path: str = "soc_agents.db"
    require_human_approval: bool = True
    api_key: str = ""
    log_level: str = "INFO"
    memory_limit: int = 1000
    retrieval_top_k: int = 5
    # Enables /dev endpoints (synthetic scenarios, malware demo, resets). Never enable in production.
    dev_mode: bool = False
    # The Analyst's verdict network (analyst_model.py) helps set the starting odds of its investigations.
    analyst_network: bool = True
    # Claude review of incidents the triage rules leave unresolved: off, auto, or all.
    # Sends incident evidence (log messages, usernames, hosts, IPs) to the Claude API.
    llm_triage: str = "off"
    llm_model: str = "claude-opus-5-5"
    llm_effort: str = "medium"
    llm_max_reviews_per_hour: int = 30

    # Parse optional observer bounds only inside the guarded API initializer.
    # Bad observer settings must not prevent legacy ingestion from starting.
    prognostic_mode: str = "off"
    prognostic_environment: str = "test"
    prognostic_inventory_path: str = ""
    prognostic_timeout_seconds: float | str = 3.0
    prognostic_queue_size: int | str = 64
    prognostic_training_enabled: bool = False
    prognostic_training_db: str = "Prognostic_Agent/private/training/progression.sqlite3"
    prognostic_engine: str = "legacy"
    prognostic_model_path: str = ""
    prognostic_promotion_stage: str = "shadow"
    prognostic_approval_path: str = ""
    prognostic_allow_metric_override: bool = False
    prognostic_min_roc_auc: float = 0.80
    prognostic_min_f1: float = 0.70
    prognostic_max_brier_score: float = 0.20
    prognostic_min_average_precision: float = 0.70
    prognostic_min_recall: float = 0.75
    prognostic_min_roc_auc_ci_lower: float = 0.70
    prognostic_max_roc_auc_ci_width: float = 0.20
    prognostic_max_p95_latency_ms: float = 500.0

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
            analyst_network=_bool("SOC_ANALYST_NETWORK", cls.analyst_network),
            llm_triage=os.getenv("SOC_LLM_TRIAGE", cls.llm_triage).strip().lower(),
            llm_model=os.getenv("SOC_LLM_MODEL", cls.llm_model),
            llm_effort=os.getenv("SOC_LLM_EFFORT", cls.llm_effort),
            llm_max_reviews_per_hour=int(os.getenv("SOC_LLM_MAX_REVIEWS_PER_HOUR", "30")),
            prognostic_mode=os.getenv("SOC_PROGNOSTIC_MODE", "off").strip().lower(),
            prognostic_environment=os.getenv("SOC_PROGNOSTIC_ENVIRONMENT", "test").strip().lower(),
            prognostic_inventory_path=os.getenv("SOC_PROGNOSTIC_INVENTORY_PATH", ""),
            prognostic_timeout_seconds=os.getenv("SOC_PROGNOSTIC_TIMEOUT_SECONDS", "3"),
            prognostic_queue_size=os.getenv("SOC_PROGNOSTIC_QUEUE_SIZE", "64"),
            prognostic_training_enabled=_bool("SOC_PROGNOSTIC_TRAINING", False),
            prognostic_training_db=os.getenv("SOC_PROGNOSTIC_TRAINING_DB", cls.prognostic_training_db),
            prognostic_engine=os.getenv("SOC_PROGNOSTIC_ENGINE", "legacy").strip().lower(),
            prognostic_model_path=os.getenv("SOC_PROGNOSTIC_MODEL_PATH", ""),
            prognostic_promotion_stage=os.getenv("SOC_PROGNOSTIC_PROMOTION_STAGE", "shadow").strip().lower(),
            prognostic_approval_path=os.getenv("SOC_PROGNOSTIC_APPROVAL_PATH", ""),
            prognostic_allow_metric_override=_bool("SOC_PROGNOSTIC_ALLOW_METRIC_OVERRIDE", False),
            prognostic_min_roc_auc=float(os.getenv("SOC_PROGNOSTIC_MIN_ROC_AUC", "0.80")),
            prognostic_min_f1=float(os.getenv("SOC_PROGNOSTIC_MIN_F1", "0.70")),
            prognostic_max_brier_score=float(os.getenv("SOC_PROGNOSTIC_MAX_BRIER", "0.20")),
            prognostic_min_average_precision=float(os.getenv("SOC_PROGNOSTIC_MIN_PR_AUC", "0.70")),
            prognostic_min_recall=float(os.getenv("SOC_PROGNOSTIC_MIN_RECALL", "0.75")),
            prognostic_min_roc_auc_ci_lower=float(os.getenv("SOC_PROGNOSTIC_MIN_ROC_AUC_CI_LOWER", "0.70")),
            prognostic_max_roc_auc_ci_width=float(os.getenv("SOC_PROGNOSTIC_MAX_ROC_AUC_CI_WIDTH", "0.20")),
            prognostic_max_p95_latency_ms=float(os.getenv("SOC_PROGNOSTIC_MAX_P95_LATENCY_MS", "500")),
        )


settings = Settings.from_env()
