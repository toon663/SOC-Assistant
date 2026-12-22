"""The Analyst's investigation: work out what happened, and how far it went.

Sentinel asks whether an alert deserves attention. The Analyst asks what explains it. It
holds several explanations at once (a guessed password, a stolen account, a mistyped
password, a broken service...), with starting odds from the triage rule. Then it repeats:

1. List every question it could ask about the leads it has. A lead is an account, a logon
   session, a program or a source address.
2. Ask the one expected to separate the explanations best. Once an attack looks likely,
   questions about how far it went are worth asking too.
3. Update the odds, and add any new leads the answer revealed: the session behind a
   program, the programs a session ran, the parent of a program.

It stops when no question is worth asking or its budget is spent. It then reports the most
likely explanation, the timeline, what it ruled out and why, and what it could not find out.

Limits:

* It only reads the event store (event_search.py) and never changes anything.
* It never lowers a verdict that a triage rule reached. It may raise one, and it may settle
  an incident that no rule covers.
* "No" counts as an answer only if this computer records that kind of event. Otherwise the
  question is listed as one it could not answer, and the odds do not move.
* Asking one question about several leads counts once, with the most incriminating answer,
  so a long trail cannot add up to an attack by itself. The same goes for questions that can
  turn up the same clue: a command line counts once, whether it was found through the
  program, its parent or its session.
* Finding nothing is not enough to call an incident that no rule covers harmless. Its program
  must be a recorded launch from a protected folder that does one fixed job. Shells, script
  hosts, administration tools and Office programs do what they are told, so they are never
  settled this way.

The odds in QUESTIONS are judgement, not trained: no data set here labels incidents with
what happened. See the README for how they were checked.
"""

from __future__ import annotations

import math
import re
import statistics
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from typing import Any, Callable, Iterable, Mapping, Optional, Sequence

import event_search as es
from analyst import (
    BENIGN, COMMAND_INDICATORS, LOGON_TYPES, MALICIOUS, OFFICE_PARENT, SERVICE_INTERPRETER, SHELL_CHILD, SUSPICIOUS,
    TRUSTED_PATH, USER_WRITABLE_PATH, Outcome, _basename, _plural, decode_powershell, is_external, message_field, parse_time,
)


BUDGET = 14
MAX_LEADS = 14
MAX_DEPTH = 3
MIN_GAIN = 0.02
# Once an attack is this likely, finding out how far it went is worth a question by itself.
LIKELY_ATTACK = 0.6
SCOPE_VALUE = 0.05
DEPTH_DISCOUNT = 0.7

RAISE_TO_SUSPICIOUS = 0.75
RAISE_TO_MALICIOUS = 0.95
SETTLE_AS_BENIGN = 0.10
# How many separate answers must point the same way before the verdict may change.
MIN_SUPPORT = {SUSPICIOUS: 2, MALICIOUS: 3}
# An answer this many times likelier under one side than the other points that way.
POINTS_TO = 3.0
# Unless attack or normal is this many times likelier than the other, a person must decide.
CLEAR_LEAD = 2.0

HOUR, DAY = 3600.0, 86400.0
HISTORY_DAYS = 3
MANY_FAILURES = 5

LOGON, PROCESS = "logon", "process"
EXPLANATIONS: dict[str, dict[str, tuple[str, bool]]] = {
    # key -> (label, is it an attack)
    LOGON: {
        "password_guessing": ("Someone is guessing the password", True),
        "stolen_account": ("Someone else is using this account", True),
        "mistyped_password": ("The user mistyped or forgot the password", False),
        "misconfigured_service": ("A service or device keeps using an old password", False),
        "routine_use": ("Normal use of the account", False),
    },
    PROCESS: {
        "malicious_program": ("An attacker's program or script is running", True),
        "remote_control": ("Someone is running commands from another computer", True),
        "admin_work": ("An administrator is doing maintenance", False),
        "routine_program": ("Normal Windows or application activity", False),
    },
}
# How the attack and normal shares of the starting odds are split.
SPLIT = {
    "failed_logon": {"password_guessing": 0.7, "stolen_account": 0.3, "mistyped_password": 0.6, "misconfigured_service": 0.3, "routine_use": 0.1},
    LOGON: {"password_guessing": 0.1, "stolen_account": 0.9, "mistyped_password": 0.05, "misconfigured_service": 0.05, "routine_use": 0.9},
    PROCESS: {"malicious_program": 0.6, "remote_control": 0.4, "admin_work": 0.25, "routine_program": 0.75},
}
STARTING_ATTACK = {MALICIOUS: 0.75, SUSPICIOUS: 0.5, BENIGN: 0.15}
NO_RULE_ATTACK = 0.35

SYSTEM_SESSIONS = {"0x3e7", "0x3e4", "0x3e5"}
SYSTEM_ACCOUNTS = {"system", "local service", "network service", "anonymous logon", "iusr"}
# Windows and Defender programs that read credential stores as part of their work.
TRUSTED_READERS = {
    "svchost.exe", "lsass.exe", "csrss.exe", "wininit.exe", "services.exe", "wmiprvse.exe", "smss.exe", "winlogon.exe",
    "taskhostw.exe", "msmpeng.exe", "mssense.exe", "sensendr.exe", "system", "lsm.exe", "ntoskrnl.exe", "vmtoolsd.exe",
}
# Programs that run a command for someone on another computer.
REMOTE_HOSTS = {
    "wmiprvse.exe": ("Windows Management Instrumentation", "T1047"),
    "wsmprovhost.exe": ("PowerShell remoting", "T1021.006"),
    "winrshost.exe": ("Windows Remote Shell", "T1021.006"),
    "psexesvc.exe": ("PsExec", "T1569.002"),
}
# Windows programs that can run someone else's code, with the technique for doing so.
PROXY_PROGRAMS = {
    "mshta.exe": "T1218.005", "regsvr32.exe": "T1218.010", "installutil.exe": "T1218.004", "cmstp.exe": "T1218.003",
    "hh.exe": "T1218.001", "msbuild.exe": "T1127.001", "bitsadmin.exe": "T1197", "mavinject.exe": "T1218.013",
    "wmic.exe": "T1047", "certutil.exe": "T1140", "wscript.exe": "T1059.005", "cscript.exe": "T1059.005",
    "psexec.exe": "T1569.002", "ntdsutil.exe": "T1003.003", "esentutl.exe": "T1003.003", "regasm.exe": "T1218.009", "regsvcs.exe": "T1218.009",
}
INTERPRETERS = {"powershell.exe", "pwsh.exe", "cmd.exe", "rundll32.exe", *PROXY_PROGRAMS}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe", "explorer.exe", "powershell_ise.exe"}
ADMIN_TOOLS = {
    "net.exe", "net1.exe", "reg.exe", "regedit.exe", "sc.exe", "schtasks.exe", "wevtutil.exe", "auditpol.exe", "netsh.exe", "at.exe",
    "nltest.exe", "dsquery.exe", "vssadmin.exe", "bcdedit.exe", "taskkill.exe", "rundll32.exe", "scrcons.exe", "mmc.exe", "dllhost.exe",
    "taskmgr.exe", "whoami.exe", "runas.exe", "fsutil.exe", "icacls.exe", "takeown.exe", "wbadmin.exe", "curl.exe", "ftp.exe", "ssh.exe",
}
ADMIN_SHARE = re.compile(r"\\(?:admin|[a-z])\$(?:\\|$)", re.I)
REMOTE_PIPE = re.compile(r"\\ipc\$\\(?:svcctl|atsvc|winreg|samr)$", re.I)
POLICY_SHARE = re.compile(r"\\(?:sysvol|netlogon|ipc\$)(?:\\|$)", re.I)
CHANGES = {
    es.ACCOUNT_CREATED: ("created the account {}", "T1136"),
    es.GROUP_ADD: ("added a member to the group {}", "T1098"),
    es.SERVICE_INSTALLED: ("installed the service {}", "T1543.003"),
    es.TASK_CREATED: ("created the scheduled task {}", "T1053.005"),
    es.LOG_CLEARED: ("cleared the event log", "T1070.001"),
    es.AUDIT_CHANGED: ("changed the audit policy for {}", "T1562.002"),
    es.WMI_SUBSCRIPTION: ("set up a WMI event subscription {}", "T1546.003"),
}


@dataclass(frozen=True)
class Question:
    name: str
    lead: str
    text: str
    # answer -> {explanation or "attack" or "normal": probability of that answer}
    odds: Mapping[str, Mapping[str, float]]
    # True if the answer also shows how far an attack went.
    scope: bool = False
    # Questions that can turn up the same clue share a name here, and count as one.
    clue: str = ""


ACCOUNT, SESSION, PROGRAM, ADDRESS = "account", "session", "program", "address"
QUESTIONS = (
    Question("failures", ACCOUNT, "How many logons failed for this account around then?", {
        "many": {"password_guessing": 0.88, "stolen_account": 0.10, "mistyped_password": 0.10, "misconfigured_service": 0.80, "routine_use": 0.01, "attack": 0.1, "normal": 0.02},
        "few": {"password_guessing": 0.09, "stolen_account": 0.15, "mistyped_password": 0.85, "misconfigured_service": 0.15, "routine_use": 0.07, "attack": 0.1, "normal": 0.08},
        "none": {"password_guessing": 0.03, "stolen_account": 0.75, "mistyped_password": 0.05, "misconfigured_service": 0.05, "routine_use": 0.92, "attack": 0.8, "normal": 0.90},
    }),
    Question("rhythm", ACCOUNT, "Do the failures look like a person, a guessing tool or a stuck service?", {
        "rapid": {"password_guessing": 0.65, "misconfigured_service": 0.12, "mistyped_password": 0.05, "attack": 0.3, "normal": 0.1},
        "steady": {"password_guessing": 0.10, "misconfigured_service": 0.75, "mistyped_password": 0.05, "attack": 0.1, "normal": 0.1},
        "irregular": {"password_guessing": 0.25, "misconfigured_service": 0.13, "mistyped_password": 0.90, "attack": 0.6, "normal": 0.8},
    }),
    Question("success_after", ACCOUNT, "Did a logon succeed after the failures?", {
        "yes": {"password_guessing": 0.45, "misconfigured_service": 0.10, "mistyped_password": 0.85, "attack": 0.7, "normal": 0.8},
        "no": {"password_guessing": 0.55, "misconfigured_service": 0.90, "mistyped_password": 0.15, "attack": 0.3, "normal": 0.2},
    }, scope=True),
    Question("other_accounts", ADDRESS, "Did the same address fail against other accounts?", {
        "yes": {"password_guessing": 0.50, "stolen_account": 0.06, "attack": 0.2, "normal": 0.02},
        "no": {"password_guessing": 0.50, "stolen_account": 0.94, "attack": 0.8, "normal": 0.98},
    }),
    Question("usual_source", ACCOUNT, "Has this account signed in this way before?", {
        "new": {"attack": 0.75, "normal": 0.15},
        "usual": {"attack": 0.25, "normal": 0.85},
    }),
    Question("session_programs", SESSION, "What did this logon session run?", {
        "tooling": {"attack": 0.45, "normal": 0.01, "admin_work": 0.06},
        "unusual": {"attack": 0.20, "normal": 0.05, "admin_work": 0.25},
        "ordinary": {"attack": 0.35, "normal": 0.94, "admin_work": 0.69},
    }, scope=True, clue="command line"),
    Question("other_computers", ACCOUNT, "Did this account go on to other computers?", {
        "admin_access": {"attack": 0.30, "normal": 0.03, "admin_work": 0.12},
        "signed_in": {"attack": 0.25, "normal": 0.17, "admin_work": 0.28},
        "no": {"attack": 0.45, "normal": 0.80, "admin_work": 0.60},
    }, scope=True),
    Question("changes", ACCOUNT, "Did this account change accounts, services, tasks or logging?", {
        "yes": {"attack": 0.30, "normal": 0.03, "admin_work": 0.25},
        "no": {"attack": 0.70, "normal": 0.97, "admin_work": 0.75},
    }, scope=True),
    Question("command", PROGRAM, "Does its command line look like attacker tooling?", {
        "tooling": {"malicious_program": 0.50, "remote_control": 0.40, "admin_work": 0.04, "attack": 0.4, "normal": 0.005},
        "unusual": {"malicious_program": 0.20, "remote_control": 0.30, "admin_work": 0.26, "attack": 0.2, "normal": 0.045},
        "ordinary": {"malicious_program": 0.30, "remote_control": 0.30, "admin_work": 0.70, "attack": 0.4, "normal": 0.95},
    }, clue="command line"),
    Question("started_by", PROGRAM, "What started it?", {
        "document_or_script": {"malicious_program": 0.30, "remote_control": 0.05, "attack": 0.2, "normal": 0.01},
        "remote_service": {"malicious_program": 0.06, "remote_control": 0.70, "admin_work": 0.08, "attack": 0.2, "normal": 0.01},
        "shell": {"malicious_program": 0.42, "remote_control": 0.13, "admin_work": 0.62, "attack": 0.3, "normal": 0.15},
        "usual": {"malicious_program": 0.22, "remote_control": 0.12, "admin_work": 0.28, "attack": 0.3, "normal": 0.83},
    }),
    Question("location", PROGRAM, "Does it run from a normal install folder?", {
        "user_folder": {"malicious_program": 0.35, "remote_control": 0.12, "admin_work": 0.07, "attack": 0.3, "normal": 0.06},
        "normal_folder": {"malicious_program": 0.65, "remote_control": 0.88, "admin_work": 0.93, "attack": 0.7, "normal": 0.94},
    }),
    Question("started", PROGRAM, "What did it start?", {
        "tooling": {"attack": 0.35, "normal": 0.005, "admin_work": 0.05},
        "unusual": {"attack": 0.20, "normal": 0.045, "admin_work": 0.25},
        "ordinary": {"attack": 0.45, "normal": 0.95, "admin_work": 0.70},
    }, scope=True, clue="command line"),
    Question("touched", PROGRAM, "Did it touch credentials, other programs or autostart settings?", {
        "yes": {"malicious_program": 0.40, "remote_control": 0.20, "attack": 0.3, "normal": 0.02},
        "no": {"malicious_program": 0.60, "remote_control": 0.80, "attack": 0.7, "normal": 0.98},
    }, scope=True),
    Question("wrote", PROGRAM, "Did it write a program or script to disk?", {
        "yes": {"attack": 0.25, "normal": 0.05},
        "no": {"attack": 0.75, "normal": 0.95},
    }, scope=True),
    Question("connected", PROGRAM, "Where did it connect?", {
        "script_to_internet": {"malicious_program": 0.35, "remote_control": 0.12, "attack": 0.2, "normal": 0.01},
        "script_to_network": {"malicious_program": 0.25, "remote_control": 0.15, "attack": 0.2, "normal": 0.03},
        "expected": {"malicious_program": 0.40, "remote_control": 0.73, "attack": 0.6, "normal": 0.96},
    }, scope=True),
    Question("origin", PROGRAM, "What kind of logon was it running under?", {
        "from_network": {"malicious_program": 0.12, "remote_control": 0.65, "attack": 0.3, "normal": 0.06},
        "on_this_computer": {"malicious_program": 0.88, "remote_control": 0.35, "attack": 0.7, "normal": 0.94},
    }),
    Question("seen_before", PROGRAM, "Has this program run on this computer before?", {
        "new": {"attack": 0.60, "normal": 0.12, "admin_work": 0.30},
        "known": {"attack": 0.40, "normal": 0.88, "admin_work": 0.70},
    }),
)


@dataclass(frozen=True)
class Lead:
    kind: str
    host: str
    value: str
    # When the lead was seen; process and logon IDs mean something only near that time.
    time: float
    label: str
    depth: int = 0
    program: Optional[str] = None
    record: Optional[es.EventRecord] = field(default=None, compare=False, hash=False)

    @property
    def key(self) -> tuple[str, str, str]:
        return self.kind, self.host, self.value


@dataclass
class Answer:
    """``outcome`` is None when the logs cannot answer the question."""

    outcome: Optional[str]
    found: str
    records: Sequence[es.EventRecord] = ()
    leads: Sequence[Lead] = ()
    techniques: Mapping[str, Sequence[es.EventRecord]] = field(default_factory=dict)


def is_person(user: Optional[str]) -> bool:
    return bool(user) and not user.endswith("$") and user.lower() not in SYSTEM_ACCOUNTS and not user.upper().startswith("S-1-")


def command_rating(record: es.EventRecord) -> tuple[str, list[str], list[str]]:
    """How much a program launch looks like attacker tooling, why, and the techniques it shows."""
    name = _basename(record.program)
    text = f"{record.program or ''} {record.command or ''}"
    decoded = decode_powershell(text)
    hits = [item for item in COMMAND_INDICATORS if item.pattern.search(f"{text}\n{decoded or ''}")]
    reasons, techniques = [item.text for item in hits], [t for item in hits for t in item.techniques]
    points = sum(item.points for item in hits)
    if name in PROXY_PROGRAMS and len((record.command or "").split()) > 1:
        reasons.append(f"{name} can run other people's code")
        techniques.append(PROXY_PROGRAMS[name])
        points += 10
    return "tooling" if points >= 25 else "unusual" if points else "ordinary", reasons, techniques


def _short(text: Optional[str], limit: int = 160) -> str:
    value = " ".join((text or "").split())
    return value if len(value) <= limit else value[:limit] + "..."


def _names(values: Iterable[Optional[str]], limit: int = 4) -> str:
    items = list(dict.fromkeys(value for value in values if value))
    return ", ".join(items[:limit]) + (f" and {len(items) - limit} more" if len(items) > limit else "")


def describe(record: es.EventRecord) -> str:
    """One timeline line for a stored event."""
    who, program, target = record.user or "an account", _basename(record.program) or "a program", record.target or "something"
    kind = record.kind
    if kind == es.PROCESS_START:
        return f"{record.user or 'Windows'} started {program}{f': {_short(record.command, 120)}' if record.command else ''}"
    if kind == es.LOGON:
        way = LOGON_TYPES.get(record.detail or "", "unknown type")
        return f"{who} signed in ({way}){f' from {record.source_ip}' if record.source_ip else ''}"
    if kind == es.LOGON_FAILED:
        return f"Logon failed for {who}{f' from {record.source_ip}' if record.source_ip else ''}"
    if kind in CHANGES:
        return f"{who} {CHANGES[kind][0].format(target)}"
    return {
        es.EXPLICIT_LOGON: f"{program} used {who}'s password for {target}",
        es.SHARE_ACCESS: f"{who} opened {target}{f' from {record.source_ip}' if record.source_ip else ''}",
        es.PRIVILEGES: f"{who} received administrator privileges",
        es.CONNECTION: f"{program} connected to {target}{f' port {record.detail}' if record.detail else ''}",
        es.SENSITIVE_ACCESS: f"{program} opened {target}",
        es.REMOTE_THREAD: f"{program} started code inside {_basename(target)}",
        es.FILE_CREATED: f"{program} wrote {target}",
        es.AUTOSTART: f"{program} set the autostart entry {target}",
    }[kind]


class AnalystInvestigation:
    """One investigation of one incident."""

    def __init__(self, incident: Any, outcome: Outcome, rule: str, store: es.EventStore, adjust: Optional[Callable[[float], float]] = None):
        self.store = store
        self.primary = incident.events[0]
        self.host = self.primary.host
        times = [moment.timestamp() for moment in (parse_time(event.timestamp) for event in incident.events) if moment]
        self.first, self.last = (min(times), max(times)) if times else (0.0, 0.0)
        self.occurrences = int(incident.alert.get("occurrence_count") or len(incident.events))
        self.own = [record for record in map(es.from_security_event, incident.events) if record]
        self.record = es.from_security_event(self.primary)
        self.leads: list[Lead] = []
        self.family = self._opening_leads()
        self.asked: set[tuple[str, tuple[str, str, str]]] = set()
        self.answers: dict[str, list[str]] = {}
        self.steps: list[dict[str, Any]] = []
        self.unanswered: list[dict[str, str]] = []
        self.timeline: dict[str, es.EventRecord] = {}
        self.techniques: dict[str, dict[str, None]] = {}
        self.reached: list[str] = []
        self.no_rule = rule == "generic"
        self.adjust = adjust
        self.start = self._starting_odds(outcome.verdict)
        self._leanings: dict[tuple[str, str], float] = {}

    # Setting up ---------------------------------------------------------------

    def _opening_leads(self) -> Optional[str]:
        """The accounts, sessions, programs and addresses the incident itself names."""
        if not self.host or not self.last:
            return None
        record, message = self.record, self.primary.message
        logon = record is not None and record.kind in {es.LOGON, es.LOGON_FAILED, es.EXPLICIT_LOGON, es.PRIVILEGES}
        # Events the store does not keep can still name the program that caused them.
        pid = record.process_id if record else next(
            (es._number(value) for value in (message_field(message, label) for label in ("SourceProcessId", "ProcessId", "Process ID")) if value), None)
        program = record.program if record else next(
            (value for value in (message_field(message, label) for label in ("SourceImage", "Image", "Process Name", "Application Name")) if value), None)
        user = record.user if record else es._account(self.primary.user)
        session = record.logon_id if record else es._session(message_field(message, "Logon ID") or message_field(message, "LogonId"))
        moment = record.time if record else self.last

        if pid and not logon:
            start = record if record and record.kind == es.PROCESS_START else self._start_of(self.host, pid, moment, program)
            self._add_lead(Lead(PROGRAM, self.host, str(pid), moment, _basename(program or (start.program if start else None)) or f"process {pid}", 0, program, start))
        self._follow_account(user, session, self.host, moment, 0)
        address = record.source_ip if record else self.primary.source_ip
        if address and logon:
            self._add_lead(Lead(ADDRESS, self.host, address, moment, address))
        if pid and not logon:
            return PROCESS
        return LOGON if any(lead.kind == ACCOUNT for lead in self.leads) else None

    def _starting_odds(self, verdict: str) -> dict[str, float]:
        if self.family is None:
            return {}
        attack = NO_RULE_ATTACK if self.no_rule else STARTING_ATTACK[verdict]
        if self.adjust:
            attack = self.adjust(attack)
        failed = self.record is not None and self.record.kind == es.LOGON_FAILED
        split = SPLIT["failed_logon" if failed else self.family]
        return {key: share * (attack if EXPLANATIONS[self.family][key][1] else 1 - attack) for key, share in split.items()}

    def _add_lead(self, lead: Lead) -> bool:
        if len(self.leads) >= MAX_LEADS or lead.depth > MAX_DEPTH or any(lead.key == known.key for known in self.leads):
            return False
        self.leads.append(lead)
        return True

    def _account_leads(self, user: Optional[str], session: Optional[str], host: str, moment: float, depth: int) -> list[Lead]:
        if not is_person(user):
            return []
        found = [Lead(ACCOUNT, host, user, moment, user, depth)]
        if session and session not in SYSTEM_SESSIONS:
            found.append(Lead(SESSION, host, session, moment, f"{user}'s session", depth))
        return found

    def _follow_account(self, *details: Any) -> None:
        for lead in self._account_leads(*details):
            self._add_lead(lead)

    def _program_lead(self, record: es.EventRecord, depth: int) -> Lead:
        return Lead(PROGRAM, record.host, str(record.process_id), record.time, _basename(record.program) or "a program", depth, record.program, record)

    # Searching ----------------------------------------------------------------

    def _start_of(self, host: str, pid: int, moment: float, program: Optional[str] = None) -> Optional[es.EventRecord]:
        """The launch of a process: the newest one with its ID before it was seen."""
        launches = self.store.search(kinds=[es.PROCESS_START], host=host, process_id=pid, after=moment - DAY, before=moment + 1, newest_first=True, limit=1)
        if launches and program and _basename(launches[0].program) != _basename(program):
            return None  # the ID was reused, and the launch we want was not recorded
        return launches[0] if launches else None

    def _recorded(self, host: Optional[str], *kinds: str) -> bool:
        """Whether this computer (or any, for None) logs these events, so that finding none means something."""
        return self.store.recorded(kinds, host, self.first - 7 * DAY, self.last + DAY)

    def _by_program(self, lead: Lead, *kinds: str) -> list[es.EventRecord]:
        """What a process did: its own events until an hour after it was seen."""
        begin = lead.record.time if lead.record else lead.time - HOUR
        found = self.store.search(kinds=kinds, host=lead.host, process_id=int(lead.value), after=begin - 1, before=lead.time + HOUR)
        return [item for item in found if not lead.program or _basename(item.program) == _basename(lead.program)]

    def _failures(self, lead: Lead) -> list[es.EventRecord]:
        found = self.store.search(kinds=[es.LOGON_FAILED], host=lead.host, user=lead.value, after=self.first - HOUR, before=self.last + HOUR)
        known = {item.event_id for item in found}
        return sorted(found + [item for item in self.own if item.kind == es.LOGON_FAILED and item.user == lead.value and item.event_id not in known], key=lambda item: item.time)

    # Questions ----------------------------------------------------------------

    def _ask_failures(self, lead: Lead) -> Answer:
        failures = self._failures(lead)
        own_failures = self.record is not None and self.record.kind == es.LOGON_FAILED and self.record.user == lead.value
        count = max(len(failures), self.occurrences if own_failures else 0)
        if not count:
            if not self._recorded(lead.host, es.LOGON, es.LOGON_FAILED):
                return Answer(None, "This computer's logon events are not recorded")
            return Answer("none", f"No failed logons for {lead.label} within an hour")
        sources = _names(item.source_ip for item in failures)
        techniques = {"T1110.001": failures} if count >= MANY_FAILURES else {}
        return Answer("many" if count >= MANY_FAILURES else "few", f"{_plural(count, 'failed logon')} for {lead.label} within an hour{f', from {sources}' if sources else ''}", [*failures[:1], *failures[-1:]], techniques=techniques)

    def _ask_rhythm(self, lead: Lead) -> Answer:
        failures = self._failures(lead)
        gaps = [b.time - a.time for a, b in zip(failures, failures[1:])]
        if len(gaps) < MANY_FAILURES - 1:
            return Answer(None, "Too few failures to see a pattern")
        typical = statistics.median(gaps)
        if typical < 2:
            return Answer("rapid", f"They came about {max(typical, 0.1):.1f} seconds apart, faster than a person types")
        if typical >= 20 and statistics.pstdev(gaps) <= 0.15 * statistics.mean(gaps):
            return Answer("steady", f"They repeat every {typical:.0f} seconds, like a program retrying")
        return Answer("irregular", f"They came at uneven intervals, about {typical:.0f} seconds apart")

    def _ask_success_after(self, lead: Lead) -> Answer:
        failures = self._failures(lead)
        if not failures:
            return Answer(None, "There were no failures to follow")
        if not self._recorded(lead.host, es.LOGON):
            return Answer(None, "Successful logons are not recorded on this computer")
        logons = self.store.search(kinds=[es.LOGON], host=lead.host, user=lead.value, after=failures[0].time, before=failures[-1].time + HOUR)
        sources = {item.source_ip for item in failures}
        hits = [item for item in logons if item.source_ip in sources]
        if not hits:
            return Answer("no", f"No logon for {lead.label} succeeded from the same place in the next hour")
        leads = [more for item in hits[:2] for more in self._account_leads(item.user, item.logon_id, item.host, item.time, lead.depth + 1)]
        return Answer("yes", f"{lead.label} signed in{f' from {hits[0].source_ip}' if hits[0].source_ip else ''} after {_plural(len([f for f in failures if f.time <= hits[0].time]), 'failure')}", hits[:2], leads, {"T1078": hits[:2]})

    def _ask_other_accounts(self, lead: Lead) -> Answer:
        if not self._recorded(None, es.LOGON_FAILED):
            return Answer(None, "Failed logons are not recorded")
        failures = self.store.search(kinds=[es.LOGON_FAILED], source_ip=lead.value, after=self.first - HOUR, before=self.last + HOUR)
        others = sorted({item.user for item in failures if item.user} - {self.record.user if self.record else None})
        if len(others) < 2:
            return Answer("no", f"{lead.label} did not fail against several other accounts")
        hits = [item for item in failures if item.user in others]
        return Answer("yes", f"{lead.label} also failed against {_names(others)}", hits[:4], techniques={"T1110.003": hits})

    def _ask_usual_source(self, lead: Lead) -> Answer:
        logons = self.store.search(kinds=[es.LOGON], host=lead.host, user=lead.value, before=self.last, newest_first=True)
        now = next((item for item in [self.record, *logons] if item and item.user == lead.value and item.time >= self.first - HOUR and (item.source_ip or item.detail)), None)
        earlier = [item for item in logons if item.time < self.first - DAY / 2]
        if now is None or not earlier:
            return Answer(None, f"No earlier logons by {lead.label} on this computer to compare with")
        way = f"{LOGON_TYPES.get(now.detail or '', 'this kind of')} logon{f' from {now.source_ip}' if now.source_ip else ''}"
        if any(item.source_ip == now.source_ip and item.detail == now.detail for item in earlier):
            return Answer("usual", f"{lead.label} has used the same {way} before")
        return Answer("new", f"First {way} by {lead.label} here, against {_plural(len(earlier), 'earlier logon')}")

    def _rated(self, launches: list[es.EventRecord], nothing: str, depth: int, how: str) -> Answer:
        rated = [(record, *command_rating(record)) for record in launches]
        worst = next((level for level in ("tooling", "unusual") if any(item[1] == level for item in rated)), "ordinary")
        if worst == "ordinary":
            return Answer("ordinary", f"{how} {_names(_basename(item.program) for item in launches)}" if launches else nothing)
        hits = [item for item in rated if item[1] == worst]
        techniques: dict[str, list[es.EventRecord]] = {}
        for record, _, _, shown in hits:
            for technique in shown:
                techniques.setdefault(technique, []).append(record)
        record, _, reasons, _ = hits[0]
        return Answer(worst, f"{how} {_names(_basename(item[0].program) for item in hits)}: {_names(reasons, 3)}. Command: {_short(record.command)}",
                      [item[0] for item in hits[:4]], [self._program_lead(item[0], depth + 1) for item in hits[:3] if item[0].process_id], techniques)

    def _ask_session_programs(self, lead: Lead) -> Answer:
        if not self._recorded(lead.host, es.PROCESS_START):
            return Answer(None, "Program launches are not recorded on this computer")
        launches = self.store.search(kinds=[es.PROCESS_START], host=lead.host, logon_id=lead.value, after=self.first - HOUR, before=self.last + HOUR)
        return self._rated(launches, "It started no programs that were recorded", lead.depth, "It ran")

    def _ask_other_computers(self, lead: Lead) -> Answer:
        begin, end = self.first - HOUR / 6, self.last + HOUR
        if not self._recorded(None, es.SHARE_ACCESS, es.LOGON, es.EXPLICIT_LOGON):
            return Answer(None, "Logons and share access are not recorded")
        away = self.store.search(kinds=[es.LOGON, es.SHARE_ACCESS], not_host=lead.host, user=lead.value, after=begin, before=end)
        here = self.store.search(kinds=[es.EXPLICIT_LOGON], host=lead.host, user=lead.value, after=begin, before=end)
        own = lead.host.split(".")[0].lower()
        outward = [item for item in here if (item.target or "localhost").split(".")[0].lower() not in {"localhost", own}]
        admin = [item for item in away if item.kind == es.SHARE_ACCESS and (ADMIN_SHARE.search(item.target or "") or REMOTE_PIPE.search(item.target or ""))]
        signed_in = [item for item in away if item.kind == es.LOGON] + outward
        signed_in += [item for item in away if item.kind == es.SHARE_ACCESS and item not in admin and not POLICY_SHARE.search(item.target or "")]
        hits = admin or signed_in
        if not hits:
            return Answer("no", f"No sign of {lead.label} on another computer within an hour")
        places = [item.target if item.kind == es.EXPLICIT_LOGON else item.host for item in hits]
        self.reached.extend(place for place in places if place not in self.reached)
        # Only the session over there: the account's own questions already cover every computer.
        leads = [more for item in hits[:3] if item.host != lead.host
                 for more in self._account_leads(item.user, item.logon_id, item.host, item.time, lead.depth + 1) if more.kind == SESSION]
        if admin:
            return Answer("admin_access", f"{lead.label} opened administrative shares on {_names(places)}: {_names(item.target for item in admin)}", admin[:4], leads, {"T1021.002": admin})
        return Answer("signed_in", f"{lead.label} also signed in to {_names(places)}", hits[:3], leads)

    def _ask_changes(self, lead: Lead) -> Answer:
        if not self._recorded(lead.host, es.LOGON, es.PRIVILEGES, *CHANGES):
            return Answer(None, "Account and service changes are not recorded on this computer")
        found = self.store.search(kinds=list(CHANGES), user=lead.value, after=self.first - HOUR / 6, before=self.last + HOUR)
        own = {item.event_id for item in self.own}
        hits = [item for item in found if item.event_id not in own and not (item.kind == es.TASK_CREATED and (item.target or "").lower().startswith("\\microsoft\\"))]
        if not hits:
            return Answer("no", f"{lead.label} made no such change within an hour")
        techniques: dict[str, list[es.EventRecord]] = {}
        for item in hits:
            techniques.setdefault(CHANGES[item.kind][1], []).append(item)
        return Answer("yes", f"{lead.label} {_names((CHANGES[item.kind][0].format(item.target or '') for item in hits), 3)}", hits[:4], techniques=techniques)

    def _ask_command(self, lead: Lead) -> Answer:
        if lead.record is None or not lead.record.command:
            return Answer(None, f"The command line of {lead.label} was not recorded")
        answer = self._rated([lead.record], "", lead.depth, "It is")
        if answer.outcome == "ordinary":
            answer.found = f"Nothing unusual: {_short(lead.record.command)}"
        answer.leads = ()
        return answer

    def _ask_started_by(self, lead: Lead) -> Answer:
        if lead.record is None:
            return Answer(None, f"The start of {lead.label} was not recorded")
        record = lead.record
        parent = self._start_of(lead.host, record.parent_id, record.time) if record.parent_id else None
        path = record.parent_program or (parent.program if parent else None)
        if not path:
            return Answer(None, f"What started {lead.label} was not recorded")
        name, child = _basename(path), _basename(record.program)
        leads = [self._program_lead(parent, lead.depth + 1)] if parent and _basename(parent.program) == name else []
        if name in REMOTE_HOSTS and child not in {"wmiprvse.exe", "conhost.exe", "werfault.exe"}:
            how, technique = REMOTE_HOSTS[name]
            return Answer("remote_service", f"{name}, which runs commands sent through {how}", [record], leads, {technique: [record]})
        if name == "services.exe" and SERVICE_INTERPRETER.search(f"{record.program} {record.command}") and child in INTERPRETERS:
            return Answer("remote_service", f"{name} started {child} as a service, which is how remote execution tools run commands", [record], leads, {"T1569.002": [record]})
        if (OFFICE_PARENT.search(path) and SHELL_CHILD.search(record.program or "")) or name in PROXY_PROGRAMS:
            return Answer("document_or_script", f"{name}, which is not a normal way to start {child}", [record], leads, {"T1204.002": [record]} if OFFICE_PARENT.search(path) else {PROXY_PROGRAMS[name]: [record]})
        return Answer("shell" if name in SHELLS else "usual", f"{name} started it", (), leads)

    def _ask_location(self, lead: Lead) -> Answer:
        path = lead.program or (lead.record.program if lead.record else None)
        if not path or "\\" not in path:
            return Answer(None, f"The folder of {lead.label} was not recorded")
        if USER_WRITABLE_PATH.search(path) and not TRUSTED_PATH.search(path):
            return Answer("user_folder", f"It runs from {path}, where any user can write files", [lead.record] if lead.record else ())
        return Answer("normal_folder", f"It runs from {path}")

    def _ask_started(self, lead: Lead) -> Answer:
        if not self._recorded(lead.host, es.PROCESS_START):
            return Answer(None, "Program launches are not recorded on this computer")
        begin = lead.record.time if lead.record else lead.time - HOUR
        children = self.store.search(kinds=[es.PROCESS_START], host=lead.host, parent_id=int(lead.value), after=begin - 1, before=lead.time + HOUR)
        children = [item for item in children if not item.parent_program or not lead.program or _basename(item.parent_program) == _basename(lead.program)]
        return self._rated(children, "It started no other programs that were recorded", lead.depth, "It started")

    def _ask_touched(self, lead: Lead) -> Answer:
        kinds = (es.SENSITIVE_ACCESS, es.REMOTE_THREAD, es.AUTOSTART)
        if not self._recorded(lead.host, *kinds):
            return Answer(None, "Access to credentials and other programs is not recorded on this computer")
        if _basename(lead.program) in TRUSTED_READERS:
            return Answer(None, f"{lead.label} does this as part of Windows, so it would not tell us anything")
        hits = self._by_program(lead, *kinds)
        if not hits:
            return Answer("no", f"{lead.label} did none of these within an hour")
        techniques: dict[str, list[es.EventRecord]] = {}
        for item in hits:
            techniques.setdefault(self._access_technique(item), []).append(item)
        return Answer("yes", f"{_names((describe(item) for item in hits), 3)}", hits[:4], techniques=techniques)

    @staticmethod
    def _access_technique(record: es.EventRecord) -> str:
        if record.kind == es.REMOTE_THREAD:
            return "T1055"
        if record.kind == es.AUTOSTART:
            return "T1543.003" if "\\services\\" in (record.target or "").lower() else "T1547.001"
        target = (record.target or "").lower()
        if "ntds.dit" in target:
            return "T1003.003"
        if "lsass" in target:
            return "T1003.001"
        return "T1003.004" if "security" in target else "T1003.002"

    def _ask_wrote(self, lead: Lead) -> Answer:
        if not self._recorded(lead.host, es.FILE_CREATED):
            return Answer(None, "File writes are not recorded on this computer")
        hits = [item for item in self._by_program(lead, es.FILE_CREATED) if "__psscriptpolicytest" not in (item.target or "").lower()]
        if not hits:
            return Answer("no", f"{lead.label} wrote no program or script that was recorded")
        return Answer("yes", f"{lead.label} wrote {_names(item.target for item in hits)}", hits[:3])

    def _ask_connected(self, lead: Lead) -> Answer:
        if not self._recorded(lead.host, es.CONNECTION):
            return Answer(None, "Network connections are not recorded on this computer")
        hits = self._by_program(lead, es.CONNECTION)
        outside = [item for item in hits if is_external(item.target)]
        script = _basename(lead.program) in INTERPRETERS
        if not hits or not script:
            return Answer("expected", f"{lead.label} connected to {_names(item.target for item in outside or hits)}" if hits else f"{lead.label} made no connection that was recorded", hits[:1])
        worst = outside or hits
        return Answer("script_to_internet" if outside else "script_to_network", f"{lead.label}, a script host, connected to {_names(item.target for item in worst)}", worst[:3], techniques={"T1071.001": worst} if any(item.detail in {"80", "443", "8080"} for item in worst) else {})

    def _ask_origin(self, lead: Lead) -> Answer:
        record = lead.record
        if record is None or not record.logon_id:
            return Answer(None, f"The logon behind {lead.label} was not recorded")
        if record.logon_id in SYSTEM_SESSIONS:
            return Answer("on_this_computer", "A Windows service account on this computer")
        logons = self.store.search(kinds=[es.LOGON], host=lead.host, logon_id=record.logon_id, after=record.time - 7 * DAY, before=record.time + 1, newest_first=True, limit=1)
        leads = self._account_leads(record.user, record.logon_id, lead.host, record.time, lead.depth + 1)
        if not logons:
            return Answer(None, f"The logon that started {record.user}'s session was not recorded", leads=leads)
        logon = logons[0]
        way = LOGON_TYPES.get(logon.detail or "", "unknown type")
        remote = logon.detail in {"3", "8", "10"}
        found = f"{logon.user} signed in ({way}){f' from {logon.source_ip}' if logon.source_ip else ''}"
        return Answer("from_network" if remote else "on_this_computer", found, [logon], leads, {"T1021.001": [logon]} if logon.detail == "10" else {})

    def _ask_seen_before(self, lead: Lead) -> Answer:
        if not lead.program:
            return Answer(None, "The program's path was not recorded")
        oldest = self.store.search(kinds=[es.PROCESS_START], host=lead.host, limit=1)
        if not oldest or oldest[0].time > self.first - HISTORY_DAYS * DAY:
            return Answer(None, f"This computer has less than {HISTORY_DAYS} days of recorded program launches")
        earlier = self.store.search(kinds=[es.PROCESS_START], host=lead.host, program=lead.program, before=self.first - DAY / 2, newest_first=True, limit=1)
        return Answer("known", f"{lead.label} ran here on an earlier day") if earlier else Answer("new", f"{lead.label} has not run here before")

    # Reasoning ----------------------------------------------------------------

    def _chance(self, question: Question, outcome: str, explanation: str) -> float:
        return _answer_chance(question.name, outcome, explanation, EXPLANATIONS[self.family][explanation][1])

    def _leaning(self, question: Question, outcome: str) -> float:
        """How many times likelier this answer is in an attack than in normal activity."""
        known = self._leanings.get((question.name, outcome))
        if known is not None:
            return known
        sides = {True: [0.0, 0.0], False: [0.0, 0.0]}
        for key, share in self.start.items():
            side = sides[EXPLANATIONS[self.family][key][1]]
            side[0] += share * self._chance(question, outcome, key)
            side[1] += share
        leaning = (sides[True][0] / sides[True][1]) / (sides[False][0] / sides[False][1])
        self._leanings[question.name, outcome] = leaning
        return leaning

    def _clues(self, extra: Optional[tuple[str, str]] = None) -> list[tuple[Question, str]]:
        """The separate pieces of evidence: the most incriminating answer about each clue."""
        clues: dict[str, tuple[Question, str]] = {}
        for name, outcome in [(name, outcome) for name, outcomes in self.answers.items() for outcome in outcomes] + ([extra] if extra else []):
            question = BY_NAME[name]
            known = clues.get(question.clue or name)
            if known is None or self._leaning(question, outcome) > self._leaning(*known):
                clues[question.clue or name] = (question, outcome)
        return list(clues.values())

    def odds(self, extra: Optional[tuple[str, str]] = None) -> dict[str, float]:
        """The odds of each explanation given every answer so far, plus one more if given."""
        odds = dict(self.start)
        for question, outcome in self._clues(extra):
            odds = {key: value * self._chance(question, outcome, key) for key, value in odds.items()}
        total = sum(odds.values())
        return {key: value / total for key, value in odds.items()}

    def attack(self, odds: Mapping[str, float]) -> float:
        return sum(value for key, value in odds.items() if EXPLANATIONS[self.family][key][1])

    def _next(self) -> Optional[tuple[Question, Lead, bool]]:
        """The most useful open question, its lead, and whether it is asked to see how far things went."""
        now = self.odds()
        uncertainty, likely = _entropy(now), self.attack(now) >= LIKELY_ATTACK
        best, best_value = None, MIN_GAIN
        gains: dict[str, float] = {}
        for lead in self.leads:
            for question in QUESTIONS:
                if question.lead != lead.kind or (question.name, lead.key) in self.asked:
                    continue
                if question.name not in gains:
                    expected = 0.0
                    for outcome in question.odds:
                        chance = sum(share * self._chance(question, outcome, key) for key, share in now.items())
                        expected += chance * _entropy(self.odds((question.name, outcome)))
                    gains[question.name] = uncertainty - expected
                scoping = likely and question.scope and gains[question.name] < SCOPE_VALUE
                value = (SCOPE_VALUE if scoping else gains[question.name]) * DEPTH_DISCOUNT ** lead.depth
                if value > best_value:
                    best, best_value = (question, lead, scoping), value
        return best

    def run(self) -> Optional[dict[str, Any]]:
        if self.family is None:
            return None
        for record in self.own[:1]:
            self.timeline[record.event_id] = record
        while len(self.steps) < BUDGET and (choice := self._next()):
            question, lead, scoping = choice
            self.asked.add((question.name, lead.key))
            before = self.odds()
            top = sorted(before, key=before.get, reverse=True)[:2]
            labels = EXPLANATIONS[self.family]
            why = "To see how far it went" if scoping else f"To tell apart: {labels[top[0]][0].lower()}, or {labels[top[1]][0].lower()}"
            try:
                answer = getattr(self, f"_ask_{question.name}")(lead)
            except Exception as error:  # noqa: BLE001 - a failed search is a missing answer, not a failed triage
                answer = Answer(None, f"The search failed ({type(error).__name__})")
            for more in answer.leads:
                self._add_lead(more)
            if answer.outcome is None:
                self.unanswered.append({"question": question.text, "about": lead.label, "reason": answer.found})
                continue
            self.answers.setdefault(question.name, []).append(answer.outcome)
            after = self.odds()
            self.timeline.update({record.event_id: record for record in answer.records})
            for technique, records in answer.techniques.items():
                self.techniques.setdefault(technique, {}).update(dict.fromkeys(record.event_id for record in records))
            self.steps.append({
                "question": question.text, "about": lead.label, "why": why, "name": question.name, "answer": answer.outcome, "found": answer.found,
                "attack_before": round(self.attack(before), 4), "attack_after": round(self.attack(after), 4),
            })
        return self._conclude()

    def _conclude(self) -> dict[str, Any]:
        labels, odds = EXPLANATIONS[self.family], self.odds()
        ranked = sorted(odds, key=odds.get, reverse=True)
        best = ranked[0]
        ruled_out = [{"explanation": labels[key][0], "because": because} for key in ranked[1:]
                     if odds[key] < 0.05 and (because := self._against(key, best))]
        attack = self.attack(odds)
        guessed = best == "password_guessing" and "many" in self.answers.get("failures", []) and "yes" in self.answers.get("success_after", [])
        timeline = sorted(self.timeline.values(), key=lambda record: record.time)
        return {
            "status": "not_enough_evidence" if not self.steps else "clear" if max(attack, 1 - attack) >= CLEAR_LEAD * min(attack, 1 - attack) else "tie",
            "explanation": best,
            "label": "Someone guessed the password and got in" if guessed else labels[best][0],
            "category": "credential_access" if self.family == LOGON else "execution",
            "attack": round(attack, 4),
            "supporting_answers": sum(self._leaning(*clue) >= POINTS_TO for clue in self._clues()),
            "shows_normal": self._shows_normal(),
            "password_guessed": guessed,
            "explanations": [{"label": labels[key][0], "attack": labels[key][1], "before": round(self.start[key], 4), "after": round(odds[key], 4)} for key in ranked],
            "steps": self.steps,
            "ruled_out": ruled_out,
            "unanswered": self.unanswered,
            "timeline": [{"time": datetime.fromtimestamp(record.time, timezone.utc).isoformat(), "host": record.host, "text": describe(record)} for record in timeline],
            "reached": self.reached,
            # What the investigation followed, so that new events can be matched to it.
            "leads": [{"kind": lead.kind, "host": lead.host, "value": lead.value} for lead in self.leads],
            "techniques": {technique: sorted(ids) for technique, ids in self.techniques.items()},
        }

    def _shows_normal(self) -> bool:
        """Whether the incident's own program was recorded doing one fixed, ordinary job."""
        program = next((lead for lead in self.leads if lead.kind == PROGRAM and lead.depth == 0), None)
        if program is None:
            # No program: an account doing what it has done before.
            return "usual" in self.answers.get("usual_source", [])
        record = program.record
        return bool(
            record and record.command and TRUSTED_PATH.search(record.program or "") and not USER_WRITABLE_PATH.search(record.program or "")
            and not OFFICE_PARENT.search(record.program or "")
            and _basename(record.program) not in INTERPRETERS | SHELLS | ADMIN_TOOLS | set(REMOTE_HOSTS)
            and command_rating(record)[0] == "ordinary"
        )

    def _against(self, key: str, best: str) -> Optional[str]:
        """The finding that most favours the best explanation over this one."""
        def ratio(step: dict[str, Any]) -> float:
            question = BY_NAME[step["name"]]
            return self._chance(question, step["answer"], best) / self._chance(question, step["answer"], key)
        strongest = max(self.steps, key=ratio, default=None)
        return strongest["found"] if strongest and ratio(strongest) > 1.2 else None


BY_NAME = {question.name: question for question in QUESTIONS}


@lru_cache(maxsize=None)
def _answer_chance(name: str, outcome: str, explanation: str, attack: bool) -> float:
    """The probability of this answer if the explanation is true."""
    odds, side = BY_NAME[name].odds, "attack" if attack else "normal"
    weights = {answer: table.get(explanation, table.get(side, 0.0)) for answer, table in odds.items()}
    return weights[outcome] / sum(weights.values())


def _entropy(odds: Mapping[str, float]) -> float:
    return -sum(value * math.log2(value) for value in odds.values() if value > 0)


def verdict_after(outcome: Outcome, rule: str, result: Mapping[str, Any]) -> str:
    """The verdict once the investigation is taken into account. A rule's verdict is never lowered."""
    if outcome.verdict == MALICIOUS or not result["steps"]:
        return outcome.verdict
    attack, support = result["attack"], result["supporting_answers"]
    # The triage rule for failed logons says the same, but sees only logons Sentinel flagged.
    if result["password_guessed"] and attack >= LIKELY_ATTACK:
        return MALICIOUS
    if attack >= RAISE_TO_MALICIOUS and support >= MIN_SUPPORT[MALICIOUS]:
        return MALICIOUS
    if attack >= RAISE_TO_SUSPICIOUS and support >= MIN_SUPPORT[SUSPICIOUS]:
        return SUSPICIOUS
    if rule == "generic" and attack <= SETTLE_AS_BENIGN and support == 0 and result["shows_normal"]:
        return BENIGN
    return outcome.verdict


def concerned(result: Mapping[str, Any], new: Iterable[es.EventRecord]) -> bool:
    """Whether new events involve an account, session, program or address this investigation followed."""
    leads = {(lead["kind"], lead["value"]) if lead["kind"] in {ACCOUNT, ADDRESS} else (lead["kind"], lead["host"], lead["value"]) for lead in result.get("leads", [])}
    return any(
        not leads.isdisjoint((
            (ACCOUNT, item.user), (ADDRESS, item.source_ip), (SESSION, item.host, item.logon_id),
            (PROGRAM, item.host, str(item.process_id)), (PROGRAM, item.host, str(item.parent_id)),
        )) for item in new
    )


def investigate(
    incident: Any, outcome: Outcome, rule: str, store: es.EventStore, adjust: Optional[Callable[[float], float]] = None,
) -> Optional[dict[str, Any]]:
    """Investigate one triaged incident; None if it names no account or program to start from.

    ``adjust`` moves the rule's starting odds of an attack, as the verdict network does (analyst_model.py).
    """
    result = AnalystInvestigation(incident, outcome, rule, store, adjust).run()
    if result is not None:
        result["rule_verdict"] = outcome.verdict
        result["verdict"] = verdict_after(outcome, rule, result)
    return result
