"""Train Sentinel's Random Forest once, offline, and save it for anomaly_agent.py.

The model judges process launches (Security event 4688). Data:
  - Mordor: lab recordings of known ATT&CK techniques.
  - WitFoo Precinct6: live production traffic. Rows it marked suspicious or malicious are left out.

Mordor labels whole recordings, not events, and much of a recording is background. A
launch's text is compared, with IDs and numbers removed, across attack families
(recordings of the same techniques):
  - attack:  its text appears in no other family, and it is not a Windows helper process
  - normal:  its text appears in 3 or more families, so it is lab background
  - ignored: everything else, because the recording does not say which it is

WitFoo has no command lines, so the two command-line features can only be judged
against lab background.

Evaluation holds out whole attack families and whole production hosts. The labels are
inferred, so the metrics measure agreement with them, not with confirmed attacks.

Usage (from the repository root, after Orchestrator_Agent/download_mordor.py and download_witfoo.py;
needs Orchestrator_Agent/requirements.txt):
    python Sentinel_Agent/train_random_forest.py
"""

from __future__ import annotations

import json
import re
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import GroupKFold

AGENT_DIR = Path(__file__).resolve().parent
sys.path[:0] = [str(AGENT_DIR), str(AGENT_DIR.parent / "Orchestrator_Agent")]

from anomaly_agent import (  # noqa: E402
    DEFAULT_MODEL_PATH, DEFAULT_THRESHOLD, FEATURE_COLUMNS, IMAGE_RE, PARENT_RE, SERVICE_PARENTS, SHELLS,
    event_features, is_process_launch, program_name,
)

METRICS_PATH = AGENT_DIR / "models" / "random_forest_metrics.json"
BACKGROUND_FAMILIES = 3
FOLDS = 5
REPEATS = 3
VARIABLE_TEXT = re.compile(r"0x[0-9a-f]+|\{[0-9a-f-]+\}|s-1-[\d-]+|\d+")


def parents(techniques: Any) -> set[str]:
    return {str(technique).split(".")[0] for technique in techniques}


def signature(event: dict[str, Any]) -> str:
    return " ".join(VARIABLE_TEXT.sub("#", str(event.get("message") or "").lower()).split())


def is_windows_helper(event: dict[str, Any]) -> bool:
    """conhost accompanies every console program, and services start programs by themselves."""
    names = []
    for pattern in (IMAGE_RE, PARENT_RE):
        match = pattern.search(str(event.get("message") or ""))
        names.append(program_name(match.group(1)) if match else "")
    return names[0] == "conhost" or (names[1] in SERVICE_PARENTS and names[0] not in SHELLS)


def mordor_rows() -> Counter:
    from build_dataset import MORDOR_DIR, read_recording

    families: dict[str, set[str]] = defaultdict(set)
    events = []
    for item in json.loads((MORDOR_DIR / "index.json").read_text(encoding="utf-8")):
        family = ",".join(sorted(parents(item["techniques"])))
        for archive in item["archives"] if family else []:
            for event in read_recording(MORDOR_DIR / "host" / archive, {"Security"}, 0):
                if is_process_launch(event):
                    key = signature(event)
                    families[key].add(family)
                    events.append((family, key, is_windows_helper(event), tuple(event_features(event))))
    rows: Counter = Counter()
    for family, key, helper, features in events:
        if len(families[key]) >= BACKGROUND_FAMILIES:
            rows[f"mordor:{family}", 0, features] += 1
        elif len(families[key]) == 1 and not helper:
            rows[f"mordor:{family}", 1, features] += 1
    return rows


def witfoo_rows() -> Counter:
    from build_witfoo_dataset import WINDOWS_STREAMS, WITFOO_DIR, to_gatherer_event

    columns = ["artifact_id", "org_id", "stream_name", "label_binary", "message_sanitized"]
    signals = pd.read_parquet(WITFOO_DIR / "signals" / "signals.parquet", columns=columns)
    signals = signals[signals.stream_name.isin(WINDOWS_STREAMS) & (signals.label_binary == "benign")]
    rows: Counter = Counter()
    for row in signals.itertuples(index=False):
        event = to_gatherer_event(row)
        if event and is_process_launch(event):
            rows[f"witfoo:{row.org_id}:{event['machineName']}", 0, tuple(event_features(event))] += 1
    return rows


class Data:
    """Distinct (group, label, features) rows with how many events each stands for."""

    def __init__(self, rows: Counter):
        self.groups = np.array([key[0] for key in rows])
        self.y = np.array([key[1] for key in rows])
        self.x = np.array([key[2] for key in rows], dtype=float)
        self.counts = np.array(list(rows.values()), dtype=float)
        self.lab = np.char.startswith(self.groups, "mordor")

    def weights(self) -> np.ndarray:
        """Attack and normal weigh the same, and so do the lab and production halves of normal."""
        weights = np.sqrt(self.counts)  # repeats count, but a noisy source must not dominate
        for mask, share in ((self.y == 1, 1.0), ((self.y == 0) & self.lab, 0.5), ((self.y == 0) & ~self.lab, 0.5)):
            if mask.any():
                weights[mask] *= share / weights[mask].sum()
        return weights * len(weights)

    def subset(self, mask: np.ndarray) -> "Data":
        part = object.__new__(Data)
        for name in ("groups", "y", "x", "counts", "lab"):
            setattr(part, name, getattr(self, name)[mask])
        return part


def fit(data: Data) -> RandomForestClassifier:
    model = RandomForestClassifier(n_estimators=300, max_depth=12, min_samples_leaf=3, random_state=42, n_jobs=-1)
    return model.fit(data.x, data.y, sample_weight=data.weights())


def held_out_scores(data: Data) -> np.ndarray:
    scores = np.zeros(len(data.y))
    for repeat in range(REPEATS):
        for train, test in GroupKFold(FOLDS, shuffle=True, random_state=repeat).split(data.x, data.y, data.groups):
            mask = np.zeros(len(data.y), dtype=bool)
            mask[train] = True
            scores[test] += fit(data.subset(mask)).predict_proba(data.x[test])[:, 1] / REPEATS
    return scores


def rates(data: Data, scores: np.ndarray, threshold: float) -> dict[str, float]:
    def share(mask: np.ndarray) -> float:
        return round(float(np.average(scores[mask] >= threshold, weights=data.counts[mask])), 4)

    return {
        "attacks_flagged": share(data.y == 1),
        "lab_background_flagged": share((data.y == 0) & data.lab),
        "production_flagged": share((data.y == 0) & ~data.lab),
    }


def auc(data: Data, scores: np.ndarray, normal: np.ndarray) -> float:
    rows = (data.y == 1) | normal
    return round(float(roc_auc_score(data.y[rows], scores[rows], sample_weight=data.counts[rows])), 3)


def main() -> None:
    data = Data(mordor_rows() + witfoo_rows())
    scores = held_out_scores(data)
    attack = data.y == 1
    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "sklearn_version": sklearn.__version__,
        "labels": "inferred from recordings, not confirmed per event; see train_random_forest.py",
        "evaluation": f"{REPEATS}x {FOLDS}-fold, holding out whole attack families and production hosts",
        "process_launches": {
            "attack": int(data.counts[attack].sum()),
            "attack_families": len(set(data.groups[attack])),
            "lab_background": int(data.counts[~attack & data.lab].sum()),
            "production": int(data.counts[~data.lab].sum()),
            "production_hosts": len(set(data.groups[~data.lab])),
        },
        "auc_vs_production": auc(data, scores, ~data.lab),
        "auc_vs_lab_background": auc(data, scores, data.lab & ~attack),
        "default_threshold": DEFAULT_THRESHOLD,
        "by_threshold": {str(t): rates(data, scores, t) for t in (0.5, 0.6, 0.7, 0.8, 0.9)},
    }
    model = fit(data)
    model.n_jobs = 1  # scoring batches are small; threads only add overhead
    metrics["feature_importance"] = dict(sorted(zip(FEATURE_COLUMNS, model.feature_importances_.round(3).tolist()), key=lambda item: -item[1]))
    joblib.dump({
        "model": model, "featureColumns": FEATURE_COLUMNS,
        "trainedAt": metrics["trained_at"], "sklearnVersion": sklearn.__version__,
    }, DEFAULT_MODEL_PATH, compress=3)
    METRICS_PATH.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
