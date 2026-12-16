"""Simulated SIEM, EDR, IAM, firewall, and ticketing adapters."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from agents import DemoExternalSystems


@dataclass
class MockSIEM:
    """Simulated Security Information and Event Management system."""

    events: list[dict[str, Any]] = field(default_factory=list)

    def ingest(self, event: dict[str, Any]) -> None:
        self.events.append(dict(event))

    def query(self, limit: int = 100) -> list[dict[str, Any]]:
        return self.events[-limit:]


@dataclass
class MockEDR:
    """Simulated Endpoint Detection and Response system."""

    actions: list[dict[str, Any]] = field(default_factory=list)

    def isolate(self, host: str) -> dict[str, Any]:
        result = {
            "action": "isolate_endpoint",
            "target": host,
            "status": "simulated",
        }
        self.actions.append(result)
        return result


@dataclass
class MockIAM:
    """Simulated Identity and Access Management system."""

    actions: list[dict[str, Any]] = field(default_factory=list)

    def disable(self, user: str) -> dict[str, Any]:
        result = {
            "action": "disable_user",
            "target": user,
            "status": "simulated",
        }
        self.actions.append(result)
        return result


@dataclass
class MockFirewall:
    """Simulated perimeter/host firewall."""

    actions: list[dict[str, Any]] = field(default_factory=list)

    def block(self, ip: str) -> dict[str, Any]:
        result = {"action": "block_ip", "target": ip, "status": "simulated"}
        self.actions.append(result)
        return result


@dataclass
class MockTicketing:
    """Simulated incident ticketing system."""

    tickets: list[dict[str, Any]] = field(default_factory=list)

    def create(self, title: str, description: str) -> str:
        ticket_id = f"SOC-{len(self.tickets) + 1:05d}"

        self.tickets.append({
            "id": ticket_id,
            "title": title,
            "description": description,
        })

        return ticket_id


class IntegrationHub(DemoExternalSystems):
    """Local adapter for SIEM, EDR, IAM, and ticketing systems."""

    def __init__(self):
        self.siem = MockSIEM()
        self.edr = MockEDR()
        self.iam = MockIAM()
        self.firewall = MockFirewall()
        self.ticketing = MockTicketing()

    def create_ticket(self, incident) -> str:
        return self.ticketing.create(
            incident.alert.get("title", "Security incident"),
            f"Incident {incident.incident_id}",
        )

    def isolate_endpoint(self, host=None):
        return self.edr.isolate(host or "unknown")

    def disable_user(self, user=None):
        return self.iam.disable(user or "unknown")

    def block_ip(self, source_ip=None):
        return self.firewall.block(source_ip or "unknown")

    def quarantine_file(self, host=None, file=None):
        result = {"action": "quarantine_file", "target": file or "unknown", "host": host, "status": "simulated"}
        self.edr.actions.append(result)
        return result
