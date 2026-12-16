"""Validated response-action and policy-decision models.

The Orchestrator's proposed actions pass through these before the policy engine
checks them. Events and incidents are defined in ``agents.py``.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Optional


class ModelValidationError(ValueError):
    """Raised when untrusted data does not satisfy a model's constraints."""


class ActionType(str, Enum):
    MONITOR = "monitor"
    CREATE_TICKET = "create_ticket"
    ISOLATE_ENDPOINT = "isolate_endpoint"
    DISABLE_USER = "disable_user"
    BLOCK_IP = "block_ip"
    QUARANTINE_FILE = "quarantine_file"
    DELETE_DATA = "delete_data"


def _required(value: Any, field_name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ModelValidationError(f"{field_name} must be a non-empty string")
    return value.strip()


def _score(value: Any, field_name: str) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ModelValidationError(f"{field_name} must be numeric") from exc
    if not 0 <= number <= 100:
        raise ModelValidationError(f"{field_name} must be between 0 and 100")
    return round(number, 2)


@dataclass
class ActionRequest:
    """A proposed action before it reaches an external system."""

    action: ActionType
    incident_id: str
    target: str
    risk_score: float
    confidence: float
    requested_by: str = "orchestrator"
    approved_by: Optional[str] = None
    reason: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if isinstance(self.action, str):
            try:
                self.action = ActionType(self.action.lower())
            except ValueError as exc:
                raise ModelValidationError("invalid action") from exc
        if not isinstance(self.action, ActionType):
            raise ModelValidationError("action must be an ActionType value")
        self.incident_id = _required(self.incident_id, "incident_id")
        self.target = _required(self.target, "target")
        self.requested_by = _required(self.requested_by, "requested_by")
        self.risk_score = _score(self.risk_score, "risk_score")
        self.confidence = _score(self.confidence, "confidence")


@dataclass(frozen=True)
class PolicyDecision:
    """Auditable result of evaluating an action request."""

    allowed: bool
    requires_approval: bool
    reason: str
    policy_id: str
    action: str
    incident_id: str

    @property
    def executable(self) -> bool:
        return self.allowed and not self.requires_approval
