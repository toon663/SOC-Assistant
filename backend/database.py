"""SQLite persistence for events, incidents, and audit records."""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Callable, Iterable, Optional

from agents import Incident, incident_from_dict, incident_to_dict
from event_search import EventStore


class IncidentRepository:
    def __init__(self, path: str = "soc_agents.db"):
        self.path = path
        self.connection = sqlite3.connect(path, check_same_thread=False)
        self._lock = threading.RLock()
        self.connection.row_factory = sqlite3.Row
        self._create_schema()
        self.events = EventStore(self.connection, self._lock)

    def _create_schema(self) -> None:
        with self._lock:
            self.connection.executescript(
                """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                detected_at TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score REAL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                incident_id TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                agent TEXT NOT NULL,
                action TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS ingested_events (
                event_id TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_groups (
                group_key TEXT PRIMARY KEY,
                incident_id TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sentinel_feedback (
                incident_id TEXT PRIMARY KEY,
                decided_at TEXT NOT NULL,
                label TEXT NOT NULL,
                weight REAL NOT NULL,
                detection TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sentinel_withheld (
                withheld_id TEXT PRIMARY KEY,
                host TEXT,
                status TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                payload TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS sentinel_baseline (
                host TEXT NOT NULL,
                item TEXT NOT NULL,
                day TEXT NOT NULL,
                PRIMARY KEY (host, item, day)
            );
                """
            )
            self.connection.commit()

    def is_event_ingested(self, event_id: str) -> bool:
        with self._lock:
            row = self.connection.execute("SELECT 1 FROM ingested_events WHERE event_id = ?", (event_id,)).fetchone()
        return row is not None

    def count_events_in_resolved(self, event_ids: Iterable[str]) -> int:
        """How many of these already-processed events belong to incidents a person closed."""
        ids = list(event_ids)
        total = 0
        with self._lock:
            # Chunked to stay under SQLite's bound-parameter limit.
            for start in range(0, len(ids), 500):
                chunk = ids[start:start + 500]
                placeholders = ",".join("?" * len(chunk))
                total += self.connection.execute(
                    f"""SELECT COUNT(*) FROM ingested_events e
                        JOIN incidents i ON i.incident_id = e.incident_id
                        WHERE i.status IN ('resolved', 'false_alarm') AND e.event_id IN ({placeholders})""",
                    chunk,
                ).fetchone()[0]
        return total

    def find_open_incident(self, group_key: str) -> Optional[dict[str, Any]]:
        """Return the unresolved incident for a group; acted-on incidents are not reopened."""
        with self._lock:
            row = self.connection.execute(
                """SELECT i.payload FROM incident_groups g
                   JOIN incidents i ON i.incident_id = g.incident_id
                   WHERE g.group_key = ? AND i.status IN ('open', 'approval_required')""",
                (group_key,),
            ).fetchone()
        return json.loads(row["payload"]) if row else None

    def _write_incident(self, incident: Incident) -> dict[str, Any]:
        """Replace an incident and its audit rows; the caller holds the lock and commits."""
        payload = incident_to_dict(incident)
        self.connection.execute(
            "INSERT OR REPLACE INTO incidents VALUES (?, ?, ?, ?, ?)",
            (incident.incident_id, incident.detected_at, incident.action_result.get("status", "open"), incident.forecast.get("forecast_score", 0), json.dumps(payload)),
        )
        self.connection.execute("DELETE FROM audit_log WHERE incident_id = ?", (incident.incident_id,))
        self.connection.executemany(
            "INSERT INTO audit_log (incident_id, timestamp, agent, action, payload) VALUES (?, ?, ?, ?, ?)",
            [(incident.incident_id, item.get("timestamp", ""), item.get("agent", ""), item.get("action", ""), json.dumps(item)) for item in incident.audit_log],
        )
        return payload

    def save_incident(
        self,
        incident: Incident,
        *,
        ingested_event_ids: Iterable[str] = (),
        group_key: Optional[str] = None,
    ) -> None:
        """Persist an incident, its processed event IDs, and its repeat-event group."""
        with self._lock:
            self._write_incident(incident)
            self.connection.executemany(
                "INSERT OR IGNORE INTO ingested_events (event_id, incident_id) VALUES (?, ?)",
                [(event_id, incident.incident_id) for event_id in ingested_event_ids],
            )
            if group_key is not None:
                self.connection.execute(
                    "INSERT OR REPLACE INTO incident_groups (group_key, incident_id) VALUES (?, ?)",
                    (group_key, incident.incident_id),
                )
            self.connection.commit()

    def update_pending_incident(
        self,
        incident_id: str,
        update: Callable[[Incident], None],
        feedback_label: Optional[Callable[[Incident], Optional[dict[str, Any]]]] = None,
    ) -> dict[str, Any]:
        """Serialize decisions across connections and reject repeated decisions.

        ``feedback_label`` turns the decided incident into a Sentinel label, saved in the
        same transaction so a label never exists without its decision.
        """
        with self._lock, self.connection:
            self.connection.execute("BEGIN IMMEDIATE")
            row = self.connection.execute("SELECT payload FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if row is None:
                raise LookupError("incident not found")
            payload = json.loads(row["payload"])
            if payload.get("action_result", {}).get("status") != "approval_required":
                raise ValueError("This incident is no longer awaiting approval")
            incident = incident_from_dict(payload)
            update(incident)
            payload = self._write_incident(incident)
            label = feedback_label(incident) if feedback_label else None
            if label:
                self.connection.execute(
                    "INSERT OR REPLACE INTO sentinel_feedback VALUES (?, ?, ?, ?, ?)",
                    (label["incident_id"], label["decided_at"], label["label"], label["weight"], json.dumps(label["detection"])),
                )
            return payload

    def sentinel_labels(self, pattern: str) -> list[dict[str, Any]]:
        """Analyst labels recorded for one alert pattern."""
        with self._lock:
            rows = self.connection.execute(
                "SELECT label, weight, decided_at FROM sentinel_feedback WHERE json_extract(detection, '$.pattern') = ?",
                (pattern,),
            ).fetchall()
        return [dict(row) for row in rows]

    def past_decisions(self, kind: str) -> list[dict[str, Any]]:
        """Human decisions on one kind of incident, for the Analyst's memory (analyst_memory.py)."""
        with self._lock:
            rows = self.connection.execute(
                """SELECT incident_id, decided_at, label, weight, json_extract(detection, '$.reviewer') AS reviewer,
                          json_extract(detection, '$.reason') AS reason
                   FROM sentinel_feedback WHERE json_extract(detection, '$.kind') = ?""",
                (kind,),
            ).fetchall()
        return [dict(row) for row in rows]

    def remembered_kinds(self) -> dict[str, int]:
        with self._lock:
            row = self.connection.execute(
                "SELECT COUNT(DISTINCT json_extract(detection, '$.kind')), COUNT(json_extract(detection, '$.kind')) FROM sentinel_feedback"
            ).fetchone()
        return {"kinds_of_incident": row[0], "decisions": row[1]}

    def sentinel_patterns(self) -> list[str]:
        with self._lock:
            rows = self.connection.execute(
                "SELECT DISTINCT json_extract(detection, '$.pattern') FROM sentinel_feedback WHERE json_extract(detection, '$.pattern') IS NOT NULL ORDER BY 1"
            ).fetchall()
        return [row[0] for row in rows]

    def save_withheld(self, withheld: dict[str, Any], event_ids: Iterable[str]) -> None:
        """Store an alert Sentinel watched or dismissed, replacing its earlier record."""
        with self._lock:
            self.connection.execute(
                "INSERT OR REPLACE INTO sentinel_withheld VALUES (?, ?, ?, ?, ?)",
                (withheld["withheld_id"], withheld["host"], withheld["status"], withheld["last_seen"], json.dumps(withheld)),
            )
            self.connection.executemany(
                "INSERT OR IGNORE INTO ingested_events (event_id, incident_id) VALUES (?, ?)",
                [(event_id, withheld["withheld_id"]) for event_id in event_ids],
            )
            self.connection.commit()

    def get_withheld(self, withheld_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self.connection.execute("SELECT payload FROM sentinel_withheld WHERE withheld_id = ?", (withheld_id,)).fetchone()
        return json.loads(row["payload"]) if row else None

    def list_withheld(self, *, host: Optional[str] = None, status: Optional[str] = None, limit: int = 200) -> list[dict[str, Any]]:
        """Newest withheld alerts, optionally for one host or status."""
        with self._lock:
            rows = self.connection.execute(
                """SELECT payload FROM sentinel_withheld
                   WHERE (? IS NULL OR host = ?) AND (? IS NULL OR status = ?) ORDER BY last_seen DESC LIMIT ?""",
                (host, host, status, status, limit),
            ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def withheld_counts(self) -> dict[str, int]:
        with self._lock:
            rows = self.connection.execute("SELECT status, COUNT(*) FROM sentinel_withheld GROUP BY status").fetchall()
        return {"watch": 0, "dismiss": 0, **{row[0]: row[1] for row in rows}}

    def release_withheld(self, withheld_id: str, incident_id: str) -> None:
        """The alert now has an incident: drop the record and point its events at the incident."""
        with self._lock:
            self.connection.execute("UPDATE ingested_events SET incident_id = ? WHERE incident_id = ?", (incident_id, withheld_id))
            self.connection.execute("DELETE FROM sentinel_withheld WHERE withheld_id = ?", (withheld_id,))
            self.connection.commit()

    def record_baseline(self, seen: Iterable[tuple[str, str, str]]) -> None:
        """Remember (host, item, day) triples Sentinel has seen."""
        with self._lock:
            self.connection.executemany("INSERT OR IGNORE INTO sentinel_baseline VALUES (?, ?, ?)", list(seen))
            self.connection.commit()

    def baseline_days(self, host: str, items: Iterable[str], before_day: str) -> tuple[list[int], int]:
        """On how many earlier days each item was seen on the host, and how many days the host has."""
        with self._lock:
            def days(where: str, *values: str) -> int:
                return self.connection.execute(
                    f"SELECT COUNT(DISTINCT day) FROM sentinel_baseline WHERE host = ? AND day < ? {where}", (host, before_day, *values)
                ).fetchone()[0]
            return [days("AND item = ?", item) for item in items], days("")

    def exclusive(self) -> threading.RLock:
        """Hold this lock to read, change and save an incident without a decision landing in between."""
        return self._lock

    def sentinel_feedback_counts(self) -> dict[str, int]:
        """How many analyst labels Sentinel has collected, by label."""
        with self._lock:
            rows = self.connection.execute("SELECT label, COUNT(*) FROM sentinel_feedback GROUP BY label").fetchall()
        return {"real_threat": 0, "false_alarm": 0, **{row[0]: row[1] for row in rows}}

    def get_incident(self, incident_id: str) -> Optional[dict[str, Any]]:
        with self._lock:
            row = self.connection.execute("SELECT payload FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
        return json.loads(row["payload"]) if row else None

    def resolve_incident(self, incident_id: str, *, resolved_at: str, note: str = "") -> Optional[dict[str, Any]]:
        """Mark an incident resolved; a later repeat of its events opens a new incident."""
        with self._lock:
            row = self.connection.execute("SELECT payload FROM incidents WHERE incident_id = ?", (incident_id,)).fetchone()
            if row is None:
                return None
            payload = json.loads(row["payload"])
            previous = payload.get("action_result", {}).get("status", "open")
            payload["action_result"] = {**payload.get("action_result", {}), "status": "resolved", "previous_status": previous, "resolved_at": resolved_at, "resolution_note": note}
            entry = {"timestamp": resolved_at, "agent": "analyst", "action": "resolve_incident", "previous_status": previous, "note": note}
            payload.setdefault("audit_log", []).append(entry)
            self.connection.execute(
                "UPDATE incidents SET status = 'resolved', payload = ? WHERE incident_id = ?",
                (json.dumps(payload), incident_id),
            )
            self.connection.execute(
                "INSERT INTO audit_log (incident_id, timestamp, agent, action, payload) VALUES (?, ?, ?, ?, ?)",
                (incident_id, resolved_at, "analyst", "resolve_incident", json.dumps(entry)),
            )
            self.connection.commit()
        return payload

    def forget_processed_events(self) -> int:
        """Dev mode: let the next collection treat already-seen log records as new.

        Incidents are kept; group links are cleared so replayed records open fresh
        incidents instead of merging into existing ones.
        """
        with self._lock:
            count = self.connection.execute("SELECT COUNT(*) FROM ingested_events").fetchone()[0]
            for table in ("ingested_events", "incident_groups", "sentinel_withheld"):
                self.connection.execute(f"DELETE FROM {table}")
            self.connection.commit()
        return count

    def wipe_all(self) -> int:
        """Dev mode: delete every incident, audit record, stored event and processed-event record. Sentinel labels are kept."""
        with self._lock:
            count = self.connection.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            for table in ("incidents", "audit_log", "ingested_events", "incident_groups", "sentinel_withheld", "sentinel_baseline", "events"):
                self.connection.execute(f"DELETE FROM {table}")
            self.connection.commit()
        return count

    def open_incidents(self, limit: int = 200) -> list[dict[str, Any]]:
        """Newest incidents nobody has decided yet."""
        with self._lock:
            rows = self.connection.execute(
                "SELECT payload FROM incidents WHERE status IN ('open', 'approval_required') ORDER BY detected_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def recent_incidents_on_host(self, host: Optional[str], limit: int = 200) -> list[dict[str, Any]]:
        """Newest incidents whose primary event is on this host, for Analyst correlation."""
        return [item for item in self.list_incidents(limit) if item.get("events") and item["events"][0].get("host") == host]

    def list_incidents(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            rows = self.connection.execute("SELECT payload FROM incidents ORDER BY detected_at DESC LIMIT ?", (limit,)).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def close(self) -> None:
        self.connection.close()
