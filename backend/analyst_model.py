"""The Analyst's verdict network: how likely an incident is to be a real threat.

A neural network (scikit-learn ``MLPClassifier``) trained on Microsoft's GUIDE dataset,
where security teams graded real incidents as a true positive, a benign positive (real
activity, but harmless) or a false positive. It is trained offline by
Analyst_Agent/train_verdict.py. Its threat probability sets the starting odds of the
Analyst's investigation (analyst_investigation.py), which then gathers evidence.

GUIDE holds Microsoft Defender alerts, not Windows events, so the network sees only what
both describe: ATT&CK techniques and tactics, the kinds of things involved, and how many
alerts belong together. ``verdict_features`` is used for training and for live incidents.

It learns from human decisions: approving containment marks a real threat, and "False
alarm" a false positive. Each update also replays a sample of GUIDE incidents kept in the
model file, so that a few decisions cannot wipe out what it learned before.

Limits, enforced here and in the investigation:

* Its probability only sets the starting odds, between MIN_START and MAX_START. It cannot
  raise or settle a verdict without evidence, and a rule's verdict is never lowered.
* Without a model file, or for an incident without a confirmed technique, the hand-set
  starting odds are used.
"""

from __future__ import annotations

import json
import logging
import math
import os
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Optional

from playbooks import targets_for

AGENT_DIR = Path(__file__).resolve().parent.parent / "Analyst_Agent"
DEFAULT_MODEL_PATH = Path(os.getenv("SOC_ANALYST_MODEL", AGENT_DIR / "models" / "verdict_mlp.joblib"))
FEEDBACK_PATH = AGENT_DIR / "feedback" / "decisions.jsonl"
THREAT, HARMLESS, FALSE_ALARM = "threat", "harmless", "false_alarm"
CLASSES = (FALSE_ALARM, HARMLESS, THREAT)  # sorted, as scikit-learn keeps them
MIN_START, MAX_START = 0.15, 0.75
TARGETS = ("host", "user", "source_ip", "file", "process", "registry")
# ATT&CK renamed and split some tactics after GUIDE was published.
TACTIC_NAMES = {"stealth": "defense-evasion", "defense-impairment": "defense-evasion", "credential-stealing": "credential-access"}
log = logging.getLogger(__name__)


def verdict_features(techniques: Iterable[str], tactics: Iterable[str], involved: Iterable[str], alerts: int, tactic_map: Mapping[str, Iterable[str]]) -> dict[str, float]:
    """Sparse features for one incident, from details that GUIDE and Windows incidents share."""
    bases = {str(technique).split(".")[0] for technique in techniques}
    found = {str(tactic).lower().replace("_", "-") for tactic in tactics}
    for technique in techniques:
        found.update(tactic_map.get(technique) or tactic_map.get(str(technique).split(".")[0]) or ())
    features = {f"technique={base}": 1.0 for base in bases}
    features.update({f"tactic={TACTIC_NAMES.get(tactic, tactic)}": 1.0 for tactic in found})
    features.update({f"has_{name}": 1.0 for name in involved if name in TARGETS})
    features["techniques"] = min(len(bases), 10) / 10
    features["alerts"] = min(math.log2(max(1, alerts)), 6) / 6
    return features


def incident_features(incident: Any, analysis: Mapping[str, Any], tactic_map: Mapping[str, Iterable[str]]) -> Optional[dict[str, float]]:
    """Features of a triaged incident, or None if no rule confirmed a technique.

    Sentinel's possible techniques are not used: it often lists dozens, where GUIDE names a few.
    """
    techniques = list(analysis.get("mitre_techniques") or [])
    if not techniques:
        return None
    primary = incident.events[0]
    involved = [name for name, value in targets_for(incident).items() if value]
    text = f"{primary.event_type} {primary.message}".lower()
    if "process" in text:
        involved.append("process")
    if "registry" in text:
        involved.append("registry")
    return verdict_features(techniques, (), involved, 1 + len(analysis.get("correlations") or []), tactic_map)


class VerdictModel:
    """A loaded model bundle: vectorizer, network, tactic map and the GUIDE sample to replay."""

    def __init__(self, bundle: dict[str, Any], path: Optional[Path] = None):
        if tuple(bundle["model"].classes_) != CLASSES:
            raise ValueError(f"model classes {bundle['model'].classes_} do not match {CLASSES}")
        self.bundle, self.path = bundle, path
        self._lock = threading.Lock()

    @classmethod
    def load(cls, path: Path = DEFAULT_MODEL_PATH) -> Optional["VerdictModel"]:
        if not Path(path).exists():
            log.warning("No Analyst verdict model at %s; using hand-set starting odds. Train it with Analyst_Agent/train_verdict.py", path)
            return None
        try:
            import joblib
            return cls(joblib.load(path), Path(path))
        except Exception:  # a broken or incompatible model must not stop triage
            log.exception("Could not load the Analyst verdict model at %s; using hand-set starting odds", path)
            return None

    @property
    def info(self) -> dict[str, Any]:
        return {key: self.bundle.get(key) for key in ("name", "trained_at", "training_data")} | {"online_updates": self.bundle.get("online_updates", 0)}

    def features(self, incident: Any, analysis: Mapping[str, Any]) -> Optional[dict[str, float]]:
        return incident_features(incident, analysis, self.bundle["tactic_map"])

    def score(self, features: Mapping[str, float]) -> dict[str, float]:
        with self._lock:
            return dict(zip(CLASSES, map(float, self.bundle["model"].predict_proba(self.bundle["vectorizer"].transform([dict(features)]))[0])))

    def starting_attack(self, threat: float, hand_set: float) -> float:
        """The starting odds of an attack: the rule's, moved by how the network rates this incident.

        GUIDE's share of real threats is not ours, so what counts is how much likelier than
        GUIDE's average the network thinks a threat is (Bayes' rule with the rule's odds as prior).
        """
        base = self.bundle["base_rate"]
        threat = min(max(threat, 0.001), 0.999)
        odds = hand_set / (1 - hand_set) * (threat / (1 - threat)) / (base / (1 - base))
        return min(max(odds / (1 + odds), MIN_START), MAX_START)

    def learn(self, features: Mapping[str, float], label: str, *, save: bool = True) -> None:
        """One update from a human decision, mixed with the replayed GUIDE sample."""
        from scipy.sparse import vstack
        import numpy as np

        with self._lock:
            replay, weight = self.bundle["replay"], self.bundle["decision_weight"]
            row = self.bundle["vectorizer"].transform([dict(features)])
            rows = vstack([replay["rows"]] + [row] * weight, format="csr")
            self.bundle["model"].partial_fit(rows, np.concatenate([replay["labels"], [label] * weight]))
            self.bundle["online_updates"] = self.bundle.get("online_updates", 0) + 1
            if save and self.path is not None:
                import joblib
                temp = self.path.with_suffix(".tmp")
                joblib.dump(self.bundle, temp)
                os.replace(temp, self.path)


def record_feedback(features: Mapping[str, float], label: str, decision: Mapping[str, Any], path: Optional[Path] = None) -> None:
    """Append a human decision so the next full retrain includes it."""
    path = path or FEEDBACK_PATH
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps({"recorded_at": datetime.now(timezone.utc).isoformat(), "features": dict(features), "label": label, "decision": dict(decision)}) + "\n")
