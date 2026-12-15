"""Sentinel anomaly-detection agent using Random Forest classifier.

Reads Event Viewer events produced by gatherer.py, scores each record for
cybersecurity anomalies, and writes structured anomaly events for downstream
SOC agents.

An event is emitted for either of two reasons:
  - rules: MITRE ATT&CK / CAR event mappings, CISA KEV cues, high-risk event IDs,
    severity and message heuristics
  - the Random Forest: trained once by train_random_forest.py, then loaded from
    models/. It is never trained on the events it scores.

The model scores process launches (Security event 4688) only. It was tried on other
event types and could not tell attack from normal within them, so those events have no
model score, rather than a misleading low one, and only the rules apply.
"""

from __future__ import annotations

import argparse
import json
import re
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd

from threat_intel import SEED_SUSPICIOUS_EVENT_IDS, ThreatIntelCatalog, get_catalog


AGENT_DIR = Path(__file__).resolve().parent
DEFAULT_EVENTS_DIR = AGENT_DIR.parent / "Event_Gatherer" / "events"
DEFAULT_OUTPUT_DIR = AGENT_DIR / "anomalies"
DEFAULT_MODEL_PATH = AGENT_DIR / "models" / "random_forest_anomaly.joblib"
# Chosen on held-out data by train_random_forest.py; see models/random_forest_metrics.json.
DEFAULT_THRESHOLD = 0.8

SUSPICIOUS_MESSAGE_PATTERNS = (
	re.compile(r"failed\s+logon", re.I),
	re.compile(r"audit\s+(log\s+)?cleared", re.I),
	re.compile(r"privilege", re.I),
	re.compile(r"ransomware|mimikatz|cobalt\s*strike|powershell\s+-enc", re.I),
	re.compile(r"access\s+is\s+denied", re.I),
)

PROCESS_CREATION_EVENT_ID = 4688

# What was launched, by what, and as whom. Nothing that identifies where the event was
# recorded (message length, provider, time of day, process IDs): the attack and production
# training data come from different networks, and the model would learn to tell those apart.
FEATURE_COLUMNS = [
	"humanAccount",
	"shell",
	"proxyTool",
	"adminTool",
	"parentShell",
	"parentProxyTool",
	"parentService",
	"unusualPath",
	"userWritablePath",
	"parentUserWritablePath",
	"credentialStore",
	"suspiciousCommand",
]

SUBJECT_RE = re.compile(r"Account Name:[ \t]*([^\r\n]*)", re.I)
IMAGE_RE = re.compile(r"New Process Name:[ \t]*([^\r\n]*)", re.I)
PARENT_RE = re.compile(r"Creator Process Name:[ \t]*([^\r\n]*)", re.I)
COMMAND_RE = re.compile(r"Process Command Line:[ \t]*([^\r\n]*)", re.I)
SHELLS = {"powershell", "pwsh", "cmd", "wscript", "cscript"}
# Windows programs often used to run or fetch attacker code.
PROXY_TOOLS = {
	"mshta", "rundll32", "regsvr32", "certutil", "bitsadmin", "msbuild", "installutil", "cmstp", "mavinject",
	"hh", "control", "register-cimprovider", "wmic", "psexec", "psexec64", "psexesvc",
}
ADMIN_TOOLS = {
	"whoami", "net", "net1", "sc", "reg", "netsh", "schtasks", "tasklist", "taskkill", "nltest", "ipconfig",
	"systeminfo", "quser", "wevtutil", "vssadmin", "ntdsutil", "esentutl", "auditpol", "icacls",
}
SERVICE_PARENTS = {"svchost", "services", "wininit", "searchindexer", "taskeng"}
STANDARD_PATH_RE = re.compile(r"\\(windows|program files)", re.I)
USER_WRITABLE_RE = re.compile(r"\\(users|temp|tmp|programdata|public)\\", re.I)
CREDENTIAL_STORE_RE = re.compile(r"lsass|\bntds\b|\\security\\policy|config[\\/]sam\b|\\sam\b", re.I)
SUSPICIOUS_COMMAND_RE = re.compile(
	r"\s-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/=]{20}|downloadstring|\biex\b|-w(?:indowstyle)?\s+(?:hidden|1)\b|https?://|javascript:|vbscript:", re.I
)
SERVICE_ACCOUNTS = {"", "-", "SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON"}


def _json_safe(value: Any) -> Any:
	"""Convert pandas/numpy nulls so anomaly JSON stays standards-compliant."""
	if value is None:
		return None
	try:
		if pd.isna(value):
			return None
	except (TypeError, ValueError):
		pass
	if isinstance(value, (np.integer,)):
		return int(value)
	if isinstance(value, (np.floating,)):
		return float(value)
	return value


def load_event_document(path: Path) -> dict[str, Any]:
	with path.open(encoding="utf-8") as handle:
		document = json.load(handle)
	if not isinstance(document, dict) or "events" not in document:
		raise ValueError(f"{path} is not a gatherer event document.")
	return document


def latest_event_file(events_dir: Path) -> Path:
	candidates = sorted(events_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True)
	preferred = [path for path in candidates if path.name.startswith("events_")]
	pool = preferred or candidates
	if not pool:
		raise FileNotFoundError(f"No JSON event files found in {events_dir}")
	return pool[0]


def _safe_int(value: Any, default: int = 0) -> int:
	try:
		if value is None:
			return default
		return int(value)
	except (TypeError, ValueError):
		return default


def _parse_timestamp(value: Any) -> datetime | None:
	if not value or not isinstance(value, str):
		return None
	try:
		return datetime.fromisoformat(value.replace("Z", "+00:00"))
	except ValueError:
		return None


def suspicious_event_ids(catalog: ThreatIntelCatalog | None) -> set[int]:
	ids = set(SEED_SUSPICIOUS_EVENT_IDS)
	if catalog is not None:
		ids.update(catalog.suspicious_id_set())
	return ids


def weak_label(
	event: dict[str, Any],
	*,
	catalog: ThreatIntelCatalog | None,
	suspicious_ids: set[int],
) -> int:
	"""Return 1 for heuristic / intel-backed anomaly, else 0."""
	event_id = _safe_int(event.get("eventId"))
	level = _safe_int(event.get("level"), default=4)
	message = str(event.get("message") or "")
	log_name = str(event.get("logName") or "")

	if event_id in suspicious_ids:
		return 1
	if catalog is not None and catalog.techniques_for(event_id, log_name):
		return 1
	if catalog is not None and catalog.matches_cisa(message):
		return 1
	if level in {1, 2}:
		return 1
	if any(pattern.search(message) for pattern in SUSPICIOUS_MESSAGE_PATTERNS):
		return 1
	return 0


def _first(pattern: re.Pattern[str], message: str) -> str:
	match = pattern.search(message)
	return match.group(1).strip() if match else ""


def program_name(path: str) -> str:
	return re.sub(r"\.exe$", "", path.rsplit("\\", 1)[-1].strip().lower())


def event_features(event: dict[str, Any]) -> list[int]:
	"""A process launch as FEATURE_COLUMNS; the same function serves training and scoring."""
	message = str(event.get("message") or "")
	subject, image = _first(SUBJECT_RE, message), _first(IMAGE_RE, message)
	parent, command = _first(PARENT_RE, message), _first(COMMAND_RE, message)
	name, parent_name = program_name(image), program_name(parent)
	return [int(value) for value in (
		subject.upper() not in SERVICE_ACCOUNTS and not subject.endswith("$"),
		name in SHELLS,
		name in PROXY_TOOLS,
		name in ADMIN_TOOLS,
		parent_name in SHELLS,
		parent_name in PROXY_TOOLS,
		parent_name in SERVICE_PARENTS,
		bool(image) and not STANDARD_PATH_RE.search(image),
		bool(USER_WRITABLE_RE.search(image)),
		bool(USER_WRITABLE_RE.search(parent)),
		bool(CREDENTIAL_STORE_RE.search(command)),
		bool(SUSPICIOUS_COMMAND_RE.search(command)),
	)]


def is_process_launch(event: dict[str, Any]) -> bool:
	return str(event.get("logName") or "") == "Security" and _safe_int(event.get("eventId")) == PROCESS_CREATION_EVENT_ID


def events_to_frame(
	events: list[dict[str, Any]],
	*,
	catalog: ThreatIntelCatalog | None,
) -> pd.DataFrame:
	suspicious_ids = suspicious_event_ids(catalog)
	rows: list[dict[str, Any]] = []

	for index, event in enumerate(events):
		timestamp = _parse_timestamp(event.get("timeCreatedUtc"))
		message = str(event.get("message") or "")
		keywords = event.get("keywords") or []
		event_data = event.get("eventData") or []
		event_id = _safe_int(event.get("eventId"))
		log_name = str(event.get("logName") or "")
		techniques = catalog.techniques_for(event_id, log_name) if catalog else []
		cisa_hits = catalog.matches_cisa(message) if catalog else []

		rows.append(
			{
				"_index": index,
				"recordId": event.get("recordId"),
				"timeCreatedUtc": event.get("timeCreatedUtc"),
				"eventId": event_id,
				"level": _safe_int(event.get("level"), default=4),
				"levelName": event.get("levelName"),
				"provider": event.get("provider") or "",
				"logName": log_name,
				"task": event.get("task") or "",
				"opcode": event.get("opcode") or "",
				"processId": _safe_int(event.get("processId")),
				"threadId": _safe_int(event.get("threadId")),
				"hourUtc": timestamp.hour if timestamp else -1,
				"weekdayUtc": timestamp.weekday() if timestamp else -1,
				"hasUserId": 1 if event.get("userId") else 0,
				"messageLength": len(message),
				"eventDataCount": len(event_data) if isinstance(event_data, list) else 0,
				"keywordCount": len(keywords) if isinstance(keywords, list) else 0,
				"suspiciousEventId": 1 if event_id in suspicious_ids else 0,
				"suspiciousMessage": 1
				if any(pattern.search(message) for pattern in SUSPICIOUS_MESSAGE_PATTERNS)
				else 0,
				"mitreMapped": 1 if techniques else 0,
				"cisaHit": 1 if cisa_hits else 0,
				"mitreTechniques": techniques,
				"cisaMatches": cisa_hits,
				"message": message,
				"userId": event.get("userId"),
				"machineName": event.get("machineName"),
				"weakLabel": weak_label(event, catalog=catalog, suspicious_ids=suspicious_ids),
				"rawEvent": event,
			}
		)
	return pd.DataFrame(rows)


def score_events(payload: dict[str, Any] | None, events: list[dict[str, Any]]) -> list[float | None]:
	"""Model probability per event; None where the model is missing or the event is not a process launch."""
	scores: list[float | None] = [None] * len(events)
	if payload is None:
		return scores
	covered = [index for index, event in enumerate(events) if is_process_launch(event)]
	if covered:
		matrix = np.array([event_features(events[index]) for index in covered], dtype=float)
		for index, score in zip(covered, payload["model"].predict_proba(matrix)[:, 1]):
			scores[index] = float(score)
	return scores


def build_anomaly_events(
	frame: pd.DataFrame,
	scores: list[float | None],
	*,
	threshold: float,
	source_path: Path,
	computer_name: str | None,
	intel_meta: dict[str, Any] | None,
) -> list[dict[str, Any]]:
	anomalies: list[dict[str, Any]] = []
	detected_at = datetime.now(timezone.utc).isoformat()

	for row, score in zip(frame.to_dict(orient="records"), scores):
		# Intel/heuristic hits surface whatever the model says.
		intel_backed = bool(
			row.get("mitreMapped")
			or row.get("cisaHit")
			or row.get("suspiciousEventId")
			or row.get("level") in {1, 2}
			or row.get("suspiciousMessage")
		)
		model_flagged = score is not None and score >= threshold
		if not model_flagged and not (intel_backed and row.get("weakLabel") == 1):
			continue
		effective_score = max(score or 0.0, threshold)

		reason_bits: list[str] = []
		if row.get("mitreMapped"):
			techniques = row.get("mitreTechniques") or []
			preview = ", ".join(techniques[:4]) if techniques else "mapped"
			reason_bits.append(f"MITRE ATT&CK/CAR mapping ({preview})")
		if row.get("cisaHit"):
			reason_bits.append("CISA KEV indicator in message")
		if row["suspiciousEventId"]:
			reason_bits.append(f"high-risk eventId {row['eventId']}")
		if row["level"] in {1, 2}:
			reason_bits.append(f"severity level {row.get('levelName') or row['level']}")
		if row["suspiciousMessage"]:
			reason_bits.append("suspicious message pattern")
		if model_flagged:
			reason_bits.append("random-forest decision boundary")

		anomalies.append(
			{
				"anomalyId": f"rf-{row.get('recordId')}-{row['_index']}",
				"detectedAtUtc": detected_at,
				"sourceFile": str(source_path),
				"computerName": computer_name or _json_safe(row.get("machineName")),
				"score": round(float(effective_score), 4),
				"modelScore": None if score is None else round(score, 4),
				"threshold": threshold,
				"model": "RandomForestClassifier",
				"threatIntel": intel_meta,
				"mitreTechniques": list(row.get("mitreTechniques") or []),
				"cisaMatches": list(row.get("cisaMatches") or []),
				"reasons": reason_bits,
				"event": {
					"recordId": _json_safe(row.get("recordId")),
					"timeCreatedUtc": _json_safe(row.get("timeCreatedUtc")),
					"eventId": _json_safe(row.get("eventId")),
					"provider": _json_safe(row.get("provider")),
					"level": _json_safe(row.get("level")),
					"levelName": _json_safe(row.get("levelName")),
					"logName": _json_safe(row.get("logName")),
					"task": _json_safe(row.get("task")),
					"userId": _json_safe(row.get("userId")),
					"processId": _json_safe(row.get("processId")),
					"message": _json_safe(row.get("message")),
				},
				"status": "open",
				"nextHop": "triage_agent",
			}
		)

	anomalies.sort(key=lambda item: item["score"], reverse=True)
	return anomalies


_model_cache: dict[Path, tuple[float, dict[str, Any]]] = {}
_model_lock = threading.Lock()


def load_model(path: Path = DEFAULT_MODEL_PATH) -> dict[str, Any] | None:
	"""The trained model bundle, or None if there is no usable file. Reloaded only when the file changes."""
	path = Path(path)
	with _model_lock:
		try:
			modified = path.stat().st_mtime
		except OSError:
			return None
		cached = _model_cache.get(path)
		if cached is None or cached[0] != modified:
			payload = joblib.load(path)
			if payload.get("featureColumns") != FEATURE_COLUMNS:
				raise ValueError(f"{path} was trained for other features; run Sentinel_Agent/train_random_forest.py")
			_model_cache[path] = cached = (modified, payload)
		return cached[1]


def write_anomaly_document(
	output_dir: Path,
	*,
	source_path: Path,
	anomalies: list[dict[str, Any]],
	event_count: int,
	threshold: float,
	intel_meta: dict[str, Any] | None,
) -> Path:
	output_dir.mkdir(parents=True, exist_ok=True)
	stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
	output_path = output_dir / f"anomalies_{stamp}.json"
	document = {
		"schemaVersion": 1,
		"agent": "sentinel_anomaly_agent",
		"model": "RandomForestClassifier",
		"detectedAtUtc": datetime.now(timezone.utc).isoformat(),
		"sourceFile": str(source_path),
		"sourceEventCount": event_count,
		"anomalyCount": len(anomalies),
		"threshold": threshold,
		"threatIntel": intel_meta,
		"anomalies": anomalies,
	}
	output_path.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
	return output_path


def intel_metadata(catalog: ThreatIntelCatalog) -> dict[str, Any]:
	return {
		"fetchedAtUtc": catalog.fetchedAtUtc,
		"sources": catalog.sources,
		"stats": catalog.stats,
	}


def detect_anomalies(
	events: list[dict[str, Any]],
	*,
	source_path: Path,
	computer_name: str | None,
	catalog: ThreatIntelCatalog | None,
	threshold: float = DEFAULT_THRESHOLD,
	model_path: Path = DEFAULT_MODEL_PATH,
) -> list[dict[str, Any]]:
	"""Score gatherer events with the trained model and the rules; used by the CLI and the backend.

	Never trains. Without a model file, only the rules apply.
	"""
	return build_anomaly_events(
		events_to_frame(events, catalog=catalog),
		score_events(load_model(model_path), events),
		threshold=threshold,
		source_path=source_path,
		computer_name=computer_name,
		intel_meta=intel_metadata(catalog) if catalog is not None else None,
	)


def parse_args() -> argparse.Namespace:
	parser = argparse.ArgumentParser(
		description="Detect cybersecurity anomalies with the trained Random Forest and MITRE/CISA intel rules.",
	)
	parser.add_argument(
		"--input",
		type=Path,
		help="path to a gatherer JSON file (default: latest events_*.json under Event_Gatherer/events)",
	)
	parser.add_argument(
		"--events-dir",
		type=Path,
		default=DEFAULT_EVENTS_DIR,
		help=f"directory of gatherer JSON exports (default: {DEFAULT_EVENTS_DIR})",
	)
	parser.add_argument(
		"--output-dir",
		type=Path,
		default=DEFAULT_OUTPUT_DIR,
		help=f"directory for anomaly event JSON (default: {DEFAULT_OUTPUT_DIR})",
	)
	parser.add_argument(
		"--threshold",
		type=float,
		default=DEFAULT_THRESHOLD,
		help=f"minimum model probability to emit an event no rule matched (default: {DEFAULT_THRESHOLD})",
	)
	parser.add_argument(
		"--model-path",
		type=Path,
		default=DEFAULT_MODEL_PATH,
		help=f"trained model to load (default: {DEFAULT_MODEL_PATH})",
	)
	parser.add_argument(
		"--refresh-intel",
		action="store_true",
		help="re-download MITRE ATT&CK, MITRE CAR, and CISA KEV before scoring",
	)
	parser.add_argument(
		"--skip-car",
		action="store_true",
		help="skip MITRE CAR YAML download when refreshing intel (faster)",
	)
	parser.add_argument(
		"--no-intel",
		action="store_true",
		help="disable online/cached threat intel and use seed heuristics only",
	)
	parser.add_argument(
		"--refresh-intel-only",
		action="store_true",
		help="download/cache threat intel and exit without scoring events",
	)
	return parser.parse_args()


def main() -> int:
	args = parse_args()

	catalog: ThreatIntelCatalog | None = None
	intel_meta: dict[str, Any] | None = None
	if not args.no_intel:
		catalog = get_catalog(refresh=args.refresh_intel or args.refresh_intel_only, include_car=not args.skip_car)
		intel_meta = intel_metadata(catalog)
		if args.refresh_intel_only:
			return 0

	source_path = args.input or latest_event_file(args.events_dir)
	document = load_event_document(source_path)
	events = document.get("events") or []
	if not events:
		print(f"No events found in {source_path}", flush=True)
		return 1

	if not args.model_path.exists():
		print(f"No model at {args.model_path}; using rules only. Train one with train_random_forest.py", flush=True)

	anomalies = detect_anomalies(
		events,
		source_path=source_path,
		computer_name=document.get("computerName"),
		catalog=catalog,
		threshold=args.threshold,
		model_path=args.model_path,
	)
	output_path = write_anomaly_document(
		args.output_dir,
		source_path=source_path,
		anomalies=anomalies,
		event_count=len(events),
		threshold=args.threshold,
		intel_meta=intel_meta,
	)

	print(
		f"Scored {len(events)} events from {source_path.name}; "
		f"emitted {len(anomalies)} anomal(ies) -> {output_path}",
		flush=True,
	)
	return 0


if __name__ == "__main__":
	raise SystemExit(main())
