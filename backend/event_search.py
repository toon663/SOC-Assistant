"""Searchable record of ordinary events, so the Analyst can look around an incident.

Sentinel keeps only the events it flags. What explains an incident is often an ordinary
event next to it: the logon that followed the failures, the program a session started,
the share an account opened. This module keeps a small row for each event that can
answer such a question, flagged or not.

Only fields are kept (account, logon session, program, command line, target, address),
never the full message. Event types that are frequent and say little on their own, such as
handle closes and library loads, are skipped, and so are file, registry and process access
events unless they touch something an attacker would want. Rows expire after KEEP_DAYS,
and the oldest go first above MAX_ROWS.

Windows reuses process IDs, and logon IDs restart at boot, so callers must always search
them within a time window on one computer.
"""

from __future__ import annotations

import re
import sqlite3
import time
from dataclasses import astuple, dataclass, fields
from datetime import datetime
from typing import Any, Callable, Iterable, Optional, Sequence

from analyst import DEFENDER, SECURITY, SYSMON, message_field, parse_time


KEEP_DAYS = 30
MAX_ROWS = 300_000
MAX_TEXT = 1000

# Event kinds, named for what happened rather than for the event ID that reports it.
LOGON, LOGON_FAILED, EXPLICIT_LOGON, PRIVILEGES = "logon", "logon_failed", "explicit_logon", "privileges"
PROCESS_START, CONNECTION, SHARE_ACCESS = "process_start", "connection", "share_access"
SENSITIVE_ACCESS, REMOTE_THREAD, FILE_CREATED, AUTOSTART = "sensitive_access", "remote_thread", "file_created", "autostart"
SERVICE_INSTALLED, TASK_CREATED, WMI_SUBSCRIPTION = "service_installed", "task_created", "wmi_subscription"
ACCOUNT_CREATED, GROUP_ADD, LOG_CLEARED, AUDIT_CHANGED = "account_created", "group_add", "log_cleared", "audit_changed"

# Credential stores: the SAM and SECURITY hives, the domain database, and LSASS memory.
SENSITIVE_TARGET = re.compile(
    r"\\lsass\.exe$|\\ntds\.dit$|\\config\\(?:sam|security)$|\\registry\\machine\\(?:sam|security)(?:\\|$)", re.I
)
AUTOSTART_KEY = re.compile(
    r"\\currentversion\\run(?:once)?\\|\\winlogon\\(?:shell|userinit)|\\userinitmprlogonscript|\\image file execution options\\.*\\debugger"
    r"|\\services\\[^\\]+\\(?:imagepath|parameters\\servicedll)|\\policies\\explorer\\run\\", re.I
)
RUNNABLE_FILE = re.compile(r"\.(?:exe|dll|sys|scr|ps1|psm1|bat|cmd|vbs|vbe|js|jse|wsf|hta|sct|msi|xll|chm|cpl|inf|lnk|dmp|kirbi)$", re.I)
# Process access rights that allow reading memory (PROCESS_VM_READ).
READ_MEMORY = 0x10
NO_SESSION = {None, "0x0"}


@dataclass
class EventRecord:
    event_id: str
    host: str
    time: float
    kind: str
    windows_event_id: int
    user: Optional[str] = None
    logon_id: Optional[str] = None
    source_ip: Optional[str] = None
    process_id: Optional[int] = None
    parent_id: Optional[int] = None
    program: Optional[str] = None
    parent_program: Optional[str] = None
    command: Optional[str] = None
    target: Optional[str] = None
    # Logon type, port, or access rights, depending on the kind.
    detail: Optional[str] = None


COLUMNS = [item.name for item in fields(EventRecord)]
# The index for a search on each column. Left alone, SQLite prefers an index in time order,
# which is slow when few rows match. All but the first two also need a host.
INDEXES = {
    "user": "events_by_user", "source_ip": "events_by_address", "logon_id": "events_by_session",
    "process_id": "events_by_process", "parent_id": "events_by_parent", "program": "events_by_program",
}


def _number(text: Optional[str]) -> Optional[int]:
    try:
        return int(text or "", 0)
    except ValueError:
        return None


def _session(text: Optional[str]) -> Optional[str]:
    value = (text or "").lower() or None
    return None if value in NO_SESSION else value


def _account(text: Optional[str]) -> Optional[str]:
    """``DOMAIN\\name`` and ``name@domain`` to ``name``, in lower case so that logs agree."""
    name = (text or "").split("\\")[-1].split("@")[0].strip().lower()
    return name if name and name != "-" else None


def _address(text: Optional[str]) -> Optional[str]:
    value = (text or "").strip().removeprefix("::ffff:")
    return None if value in {"", "-", "::1", "127.0.0.1", "0.0.0.0", "::"} else value


# Parsers --------------------------------------------------------------------
# Each takes a field reader and returns the row's fields, or None to skip the event.

Read = Callable[..., Optional[str]]


def _logon(read: Read) -> Optional[dict[str, Any]]:
    return dict(kind=LOGON, user=_account(read("Account Name", "New Logon")), logon_id=_session(read("Logon ID", "New Logon")),
                source_ip=_address(read("Source Network Address")), program=read("Process Name"), detail=read("Logon Type"))


def _logon_failed(read: Read) -> Optional[dict[str, Any]]:
    return dict(kind=LOGON_FAILED, user=_account(read("Account Name", "Account For Which Logon Failed")),
                source_ip=_address(read("Source Network Address")), program=read("Caller Process Name"), detail=read("Logon Type"))


def _kerberos_failed(read: Read) -> Optional[dict[str, Any]]:
    return dict(kind=LOGON_FAILED, user=_account(read("Account Name", "Account Information")), source_ip=_address(read("Client Address")))


def _ntlm_check(read: Read) -> Optional[dict[str, Any]]:
    if _number(read("Error Code")) in {0, None}:
        return None
    return dict(kind=LOGON_FAILED, user=_account(read("Logon Account")), target=read("Source Workstation"))


def _explicit_logon(read: Read) -> Optional[dict[str, Any]]:
    return dict(kind=EXPLICIT_LOGON, user=_account(read("Account Name", "Account Whose Credentials Were Used")), logon_id=_session(read("Logon ID", "Subject")),
                process_id=_number(read("Process ID")), program=read("Process Name"), target=read("Target Server Name"))


def _process_start(read: Read) -> Optional[dict[str, Any]]:
    # "Target Subject" is filled in only when the program starts as another account.
    other = _session(read("Logon ID", "Target Subject"))
    section = "Target Subject" if other else "Creator Subject" if read("Logon ID", "Creator Subject") else "Subject"
    return dict(kind=PROCESS_START, user=_account(read("Account Name", section)), logon_id=_session(read("Logon ID", section)),
                process_id=_number(read("New Process ID")), parent_id=_number(read("Creator Process ID")), program=read("New Process Name"),
                parent_program=read("Creator Process Name"), command=read("Process Command Line"))


def _sysmon_process(read: Read) -> Optional[dict[str, Any]]:
    return dict(kind=PROCESS_START, user=_account(read("User")), logon_id=_session(read("LogonId")), process_id=_number(read("ProcessId")),
                parent_id=_number(read("ParentProcessId")), program=read("Image"), parent_program=read("ParentImage"), command=read("CommandLine"))


def _sysmon_connection(read: Read) -> Optional[dict[str, Any]]:
    target = _address(read("DestinationIp"))
    if not target or (read("Initiated") or "true").lower() != "true":
        return None
    return dict(kind=CONNECTION, user=_account(read("User")), process_id=_number(read("ProcessId")), program=read("Image"),
                target=target, detail=read("DestinationPort"))


def _firewall_connection(read: Read) -> Optional[dict[str, Any]]:
    target = _address(read("Destination Address"))
    if not target or read("Direction") not in {"Outbound", "%%14593"}:
        return None
    return dict(kind=CONNECTION, process_id=_number(read("Process ID")), program=read("Application Name"), target=target, detail=read("Destination Port"))


def _share_access(read: Read) -> Optional[dict[str, Any]]:
    share, name = read("Share Name"), read("Relative Target Name")
    return dict(kind=SHARE_ACCESS, user=_account(read("Account Name", "Subject")), logon_id=_session(read("Logon ID", "Subject")),
                source_ip=_address(read("Source Address")), target=f"{share}\\{name}" if share and name else share)


def _object_access(read: Read) -> Optional[dict[str, Any]]:
    target = read("Object Name") or ""
    if not SENSITIVE_TARGET.search(target):
        return None
    return dict(kind=SENSITIVE_ACCESS, user=_account(read("Account Name", "Subject")), logon_id=_session(read("Logon ID", "Subject")),
                process_id=_number(read("Process ID")), program=read("Process Name"), target=target, detail=read("Access Mask"))


def _sysmon_access(read: Read) -> Optional[dict[str, Any]]:
    target, rights = read("TargetImage") or "", _number(read("GrantedAccess")) or 0
    if not SENSITIVE_TARGET.search(target) or not rights & READ_MEMORY:
        return None
    return dict(kind=SENSITIVE_ACCESS, process_id=_number(read("SourceProcessId")), program=read("SourceImage"), target=target, detail=hex(rights))


def _sysmon_thread(read: Read) -> Optional[dict[str, Any]]:
    return dict(kind=REMOTE_THREAD, process_id=_number(read("SourceProcessId")), program=read("SourceImage"), target=read("TargetImage"))


def _sysmon_file(read: Read) -> Optional[dict[str, Any]]:
    target = read("TargetFilename") or ""
    if not RUNNABLE_FILE.search(target) and not SENSITIVE_TARGET.search(target):
        return None
    return dict(kind=FILE_CREATED, process_id=_number(read("ProcessId")), program=read("Image"), target=target)


def _sysmon_registry(read: Read) -> Optional[dict[str, Any]]:
    target = read("TargetObject") or ""
    if not AUTOSTART_KEY.search(target):
        return None
    return dict(kind=AUTOSTART, process_id=_number(read("ProcessId")), program=read("Image"), target=target, command=read("Details"))


def _by_subject(kind: str, target: str, section: Optional[str] = None, command: Optional[str] = None) -> Callable[[Read], Optional[dict[str, Any]]]:
    """A change made by the account in the message's Subject section."""
    def parse(read: Read) -> Optional[dict[str, Any]]:
        return dict(kind=kind, user=_account(read("Account Name", "Subject") or read("Account Name")), logon_id=_session(read("Logon ID", "Subject")),
                    target=read(target, section) if target else None, command=read(command) if command else None)
    return parse


_group_add = _by_subject(GROUP_ADD, "Group Name", "Group")
PARSERS: dict[tuple[str, int], Callable[[Read], Optional[dict[str, Any]]]] = {
    (SECURITY, 4624): _logon,
    (SECURITY, 4625): _logon_failed,
    (SECURITY, 4771): _kerberos_failed,
    (SECURITY, 4776): _ntlm_check,
    (SECURITY, 4648): _explicit_logon,
    (SECURITY, 4672): _by_subject(PRIVILEGES, ""),
    (SECURITY, 4688): _process_start,
    (SECURITY, 5140): _share_access,
    (SECURITY, 5145): _share_access,
    (SECURITY, 5156): _firewall_connection,
    (SECURITY, 4656): _object_access,
    (SECURITY, 4663): _object_access,
    (SECURITY, 4697): _by_subject(SERVICE_INSTALLED, "Service Name", command="Service File Name"),
    (SECURITY, 4698): _by_subject(TASK_CREATED, "Task Name"),
    (SECURITY, 4702): _by_subject(TASK_CREATED, "Task Name"),
    (SECURITY, 4720): _by_subject(ACCOUNT_CREATED, "Account Name", "New Account"),
    (SECURITY, 4728): _group_add,
    (SECURITY, 4732): _group_add,
    (SECURITY, 4756): _group_add,
    (SECURITY, 4719): _by_subject(AUDIT_CHANGED, "Subcategory"),
    (SECURITY, 1102): _by_subject(LOG_CLEARED, ""),
    ("system", 104): _by_subject(LOG_CLEARED, ""),
    ("system", 7045): _by_subject(SERVICE_INSTALLED, "Service Name", command="Service File Name"),
    (SYSMON, 1): _sysmon_process,
    (SYSMON, 3): _sysmon_connection,
    (SYSMON, 8): _sysmon_thread,
    (SYSMON, 10): _sysmon_access,
    (SYSMON, 11): _sysmon_file,
    (SYSMON, 13): _sysmon_registry,
    (SYSMON, 20): lambda read: dict(kind=WMI_SUBSCRIPTION, user=_account(read("User")), target=read("Name"), command=read("Destination")),
}


def parse_event(event_id: str, host: Optional[str], log_name: Optional[str], windows_event_id: Any, timestamp: Optional[str], message: Optional[str]) -> Optional[EventRecord]:
    """The searchable row for one Windows event, or None if it is not worth keeping."""
    parser = PARSERS.get((str(log_name or "").lower(), windows_event_id)) if isinstance(windows_event_id, int) else None
    moment = parse_time(timestamp)
    if parser is None or not host or not message or moment is None:
        return None
    found = parser(lambda label, section=None: message_field(message, label, section))
    if not found:
        return None
    found = {key: value[:MAX_TEXT] if isinstance(value, str) else value for key, value in found.items()}
    return EventRecord(event_id=event_id, host=host, time=moment.timestamp(), windows_event_id=windows_event_id, **found)


def from_raw(raw: dict[str, Any], computer_name: Optional[str]) -> Optional[EventRecord]:
    """Parse a gatherer event. The ID matches the one windows_ingest gives a flagged event."""
    host, log_name, timestamp = computer_name or raw.get("machineName"), raw.get("logName"), raw.get("timeCreatedUtc")
    return parse_event(f"{host}:{log_name}:{raw.get('recordId')}:{timestamp}", host, log_name, raw.get("eventId"), timestamp, raw.get("message"))


def from_security_event(event: Any) -> Optional[EventRecord]:
    """Parse an event an incident already holds."""
    meta = event.metadata
    return parse_event(event.event_id, event.host, meta.get("log_name"), meta.get("windows_event_id"), event.timestamp, event.message)


class EventStore:
    """The searchable rows, in the same SQLite database as the incidents."""

    def __init__(self, connection: sqlite3.Connection, lock: Any):
        self.connection = connection
        self._lock = lock
        with self._lock:
            self.connection.executescript(
                """
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY, host TEXT NOT NULL, time REAL NOT NULL, kind TEXT NOT NULL,
                windows_event_id INTEGER NOT NULL, user TEXT, logon_id TEXT, source_ip TEXT,
                process_id INTEGER, parent_id INTEGER, program TEXT, parent_program TEXT,
                command TEXT, target TEXT, detail TEXT, stored_at REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS events_by_host ON events (host, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_kind ON events (kind, time);
            CREATE INDEX IF NOT EXISTS events_by_user ON events (user, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_address ON events (source_ip, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_session ON events (host, logon_id, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_process ON events (host, process_id, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_parent ON events (host, parent_id, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_program ON events (host, program, kind, time);
            CREATE INDEX IF NOT EXISTS events_by_age ON events (stored_at);
                """
            )
            self.connection.commit()

    def add(self, records: Iterable[Optional[EventRecord]]) -> list[EventRecord]:
        """Save rows that are not stored yet, drop expired ones, and return those that were new."""
        now = time.time()
        rows = [record for record in records if record is not None]
        insert = f"INSERT OR IGNORE INTO events VALUES ({','.join('?' * (len(COLUMNS) + 1))})"
        with self._lock:
            added = [record for record in rows if self.connection.execute(insert, (*astuple(record), now)).rowcount == 1]
            # By storage date, not event date: an old log that was just uploaded is still wanted.
            self.connection.execute("DELETE FROM events WHERE stored_at < ?", (now - KEEP_DAYS * 86400,))
            excess = self.count() - MAX_ROWS
            if excess > 0:
                self.connection.execute("DELETE FROM events WHERE event_id IN (SELECT event_id FROM events ORDER BY stored_at, time LIMIT ?)", (excess,))
            self.connection.commit()
        return added

    def count(self) -> int:
        with self._lock:
            return self.connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def recorded(self, kinds: Sequence[str], host: Optional[str], after: float, before: float) -> bool:
        """Whether any event of these kinds is stored for the host (or any host, for None)."""
        where, values = ("host = ? AND ", [host]) if host is not None else ("", [])
        # One kind at a time, so that each lookup stops at the first row of an index.
        with self._lock:
            return any(
                self.connection.execute(f"SELECT 1 FROM events WHERE {where}kind = ? AND time BETWEEN ? AND ? LIMIT 1", (*values, kind, after, before)).fetchone()
                for kind in kinds
            )

    def search(
        self,
        *,
        kinds: Sequence[str] = (),
        host: Optional[str] = None,
        not_host: Optional[str] = None,
        after: Optional[float] = None,
        before: Optional[float] = None,
        newest_first: bool = False,
        limit: int = 500,
        **equals: Any,
    ) -> list[EventRecord]:
        """Rows matching every filter, oldest first. ``equals`` takes column names, e.g. ``user="alice"``."""
        where, values = [], []
        if kinds:
            where.append(f"kind IN ({','.join('?' * len(kinds))})")
            values.extend(kinds)
        for clause, value in (("host = ?", host), ("host <> ?", not_host), ("time >= ?", after), ("time <= ?", before)):
            if value is not None:
                where.append(clause)
                values.append(value)
        for column, value in equals.items():
            if column not in COLUMNS:
                raise ValueError(f"unknown column {column}")
            where.append(f"{column} = ?")
            values.append(value.lower() if column in {"user", "logon_id"} and isinstance(value, str) else value)
        if not where:
            raise ValueError("a search needs at least one filter")
        index = next((INDEXES[column] for column in equals if column in {"user", "source_ip"} or (host is not None and column in INDEXES)), None)
        with self._lock:
            rows = self.connection.execute(
                f"SELECT {','.join(COLUMNS)} FROM events {f'INDEXED BY {index}' if index else ''} WHERE {' AND '.join(where)} ORDER BY time {'DESC' if newest_first else 'ASC'} LIMIT ?",
                (*values, limit),
            ).fetchall()
        return [EventRecord(*row) for row in rows]

    def clear(self) -> None:
        with self._lock:
            self.connection.execute("DELETE FROM events")
            self.connection.commit()
