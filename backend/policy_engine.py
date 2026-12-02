"""Deterministic safety and approval policies for agent actions."""

from __future__ import annotations

from dataclasses import dataclass, field
import getpass
import ipaddress
import os
import socket
from typing import FrozenSet, Iterable, Set

from models import ActionRequest, ActionType, PolicyDecision


def host_key(host: str) -> str:
    """Compare host names without case or domain suffix; IP addresses are kept whole."""
    value = host.strip().lower()
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        return value.split(".")[0]


def default_protected_hosts() -> FrozenSet[str]:
    """This machine (the one running the SOC Assistant) plus SOC_PROTECTED_HOSTS (comma-separated).

    Isolating the SOC server would cut it off, so it could no longer undo anything or see new events.
    """
    names = {"localhost", "127.0.0.1", "::1", socket.gethostname(), socket.getfqdn()}
    names.update(item for item in os.getenv("SOC_PROTECTED_HOSTS", "").split(",") if item.strip())
    return frozenset(host_key(name) for name in names if name)


def account_key(account: str) -> str:
    """Compare accounts without case or domain: CORP\\name, name@corp.local and name all match."""
    value = account.strip().lower()
    return value.rsplit("\\", 1)[-1].split("@", 1)[0]


def default_protected_accounts() -> FrozenSet[str]:
    """The account running the SOC Assistant plus SOC_PROTECTED_ACCOUNTS (comma-separated).

    Disabling the service's own account would stop it working, including undoing other actions.
    """
    names = set(item for item in os.getenv("SOC_PROTECTED_ACCOUNTS", "").split(",") if item.strip())
    try:
        names.add(getpass.getuser())
    except Exception:  # no login name in some service contexts; the configured list still applies
        pass
    return frozenset(account_key(name) for name in names if name)


@dataclass(frozen=True)
class PolicyConfig:
    """Thresholds controlling when an action may be executed."""

    approval_required_actions: Set[ActionType] = frozenset(
        {
            ActionType.ISOLATE_ENDPOINT,
            ActionType.DISABLE_USER,
            ActionType.BLOCK_IP,
            ActionType.QUARANTINE_FILE,
        }
    )
    minimum_confidence_for_approval: float = 60.0
    minimum_risk_for_approval: float = 50.0
    prohibited_actions: Set[ActionType] = frozenset({ActionType.DELETE_DATA})
    # Hosts that are never isolated, with or without approval.
    protected_hosts: FrozenSet[str] = field(default_factory=default_protected_hosts)
    # Accounts that are never disabled, with or without approval.
    protected_accounts: FrozenSet[str] = field(default_factory=default_protected_accounts)

    def __post_init__(self) -> None:
        if not 0 <= self.minimum_confidence_for_approval <= 100:
            raise ValueError("minimum_confidence_for_approval must be 0..100")
        if not 0 <= self.minimum_risk_for_approval <= 100:
            raise ValueError("minimum_risk_for_approval must be 0..100")


class PolicyEngine:
    """Evaluate proposed actions before any external side effect occurs.

    The engine is intentionally deterministic. Model output can recommend an
    action, but it cannot override these rules.
    """

    POLICY_ID = "soc-safety-v1"

    def __init__(self, config: PolicyConfig | None = None):
        self.config = config or PolicyConfig()

    def evaluate(self, request: ActionRequest) -> PolicyDecision:
        action = request.action
        if action in self.config.prohibited_actions:
            return self._deny(request, "action is prohibited by policy")

        if action in {ActionType.ISOLATE_ENDPOINT, ActionType.DISABLE_USER, ActionType.BLOCK_IP, ActionType.QUARANTINE_FILE}:
            if request.target.strip().lower() in {"unknown", "none", "null", "*"}:
                return self._deny(request, "dangerous action requires a specific target")
            if action == ActionType.ISOLATE_ENDPOINT and host_key(request.target) in self.config.protected_hosts:
                return self._deny(request, "this host is protected and is never isolated (it runs the SOC Assistant or is listed in SOC_PROTECTED_HOSTS)")
            if action == ActionType.DISABLE_USER and account_key(request.target) in self.config.protected_accounts:
                return self._deny(request, "this account is protected and is never disabled (it runs the SOC Assistant or is listed in SOC_PROTECTED_ACCOUNTS)")
            if request.risk_score < self.config.minimum_risk_for_approval:
                return self._deny(request, "risk score is below the action threshold")
            if request.confidence < self.config.minimum_confidence_for_approval:
                return self._deny(request, "confidence is below the action threshold")
            return self._decision(
                request,
                allowed=True,
                requires_approval=action in self.config.approval_required_actions,
                reason="action is eligible but requires human approval",
            )

        return self._decision(
            request,
            allowed=True,
            requires_approval=False,
            reason="low-risk action permitted",
        )

    def evaluate_many(self, requests: Iterable[ActionRequest]) -> list[PolicyDecision]:
        return [self.evaluate(request) for request in requests]

    def approve(self, request: ActionRequest, approver: str) -> PolicyDecision:
        """Re-evaluate a request after recording a human approver."""
        if not approver or not approver.strip():
            raise ValueError("approver is required")
        if request.approved_by != approver:
            return self._deny(request, "request does not contain the approving identity")
        decision = self.evaluate(request)
        if decision.allowed and decision.requires_approval:
            return self._decision(
                request,
                allowed=True,
                requires_approval=False,
                reason=f"approved by {approver}",
            )
        return decision

    def _decision(
        self,
        request: ActionRequest,
        *,
        allowed: bool,
        requires_approval: bool,
        reason: str,
    ) -> PolicyDecision:
        return PolicyDecision(
            allowed=allowed,
            requires_approval=requires_approval,
            reason=reason,
            policy_id=self.POLICY_ID,
            action=request.action.value,
            incident_id=request.incident_id,
        )

    def _deny(self, request: ActionRequest, reason: str) -> PolicyDecision:
        return self._decision(request, allowed=False, requires_approval=False, reason=reason)