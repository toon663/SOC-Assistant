"""Verification deadlines for act-first responses.

When the Orchestrator acts before review it sets ``action_result["verify_by"]``. If no
reviewer verifies or rejects the response by then, the incident is escalated once:
marked overdue, recorded in the audit log, and given an escalation ticket. The actions
stay in place, since leaving a threat running is worse than a containment that waits
a little longer for its reviewer.
"""

from __future__ import annotations

from datetime import datetime, timezone
import logging
import threading
from typing import Any, Callable, List, Optional

from agents import Incident, utc_now

log = logging.getLogger(__name__)


def is_overdue(action_result: dict[str, Any], now: Optional[datetime] = None) -> bool:
    deadline = action_result.get("verify_by")
    if action_result.get("status") != "approval_required" or not deadline:
        return False
    return datetime.fromisoformat(deadline) <= (now or datetime.now(timezone.utc))


class VerificationWatchdog:
    """Checks pending act-first incidents every ``interval`` seconds and escalates overdue ones."""

    def __init__(self, repository: Any, create_ticket: Callable[[Incident], str], interval: float = 60.0):
        self.repository = repository
        self.create_ticket = create_ticket
        self.interval = interval
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def sweep(self, now: Optional[datetime] = None) -> List[str]:
        """Escalate every overdue, not yet escalated incident; returns their IDs."""
        now = now or datetime.now(timezone.utc)
        escalated = []
        for stored in self.repository.list_incidents(500):
            result = stored.get("action_result") or {}
            if not is_overdue(result, now) or (result.get("verification") or {}).get("escalated_at"):
                continue

            def escalate(incident: Incident) -> None:
                # Re-checked inside the decision transaction, so a reviewer who just decided wins.
                if not is_overdue(incident.action_result, now) or (incident.action_result.get("verification") or {}).get("escalated_at"):
                    raise ValueError("no longer overdue")
                ticket = self.create_ticket(incident)
                done = [a["action"] for a in incident.action_result.get("executed_first", []) if a.get("validated")]
                incident.action_result["verification"] = {
                    "overdue": True, "escalated_at": utc_now(), "verify_by": incident.action_result["verify_by"], "ticket_id": ticket,
                }
                incident.record("orchestrator", "verification_overdue", verify_by=incident.action_result["verify_by"],
                                actions_in_effect=done, ticket_id=ticket)

            try:
                self.repository.update_pending_incident(stored["incident_id"], escalate)
                escalated.append(stored["incident_id"])
            except (LookupError, ValueError):
                continue  # decided, resolved or already escalated in the meantime
        if escalated:
            log.warning("Escalated %d act-first response(s) not verified in time", len(escalated))
        return escalated

    def start(self) -> None:
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="verification-watchdog", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def _run(self) -> None:
        while not self._stop.wait(self.interval):
            try:
                self.sweep()
            except Exception:  # keep checking deadlines even if one sweep fails
                log.exception("Verification deadline check failed")
