"""Train and test the Analyst's verdict network on Microsoft's GUIDE incidents.

Protocol:
  * Fit on GUIDE_Train organisations outside a 20% hash-held-out set. The held-out
    organisations choose the number of passes and the settings for learning from decisions.
  * Every organisation counts equally, whatever its size. Otherwise the network learns the
    habits of the few largest ones, which do not carry over to others.
  * Score once on all of GUIDE_Test, against two baselines: always answering with the overall
    shares, and logistic regression on the same features. Most GUIDE_Test organisations also
    appear in GUIDE_Train, so organisations the network was not fitted on are scored
    separately: that is the fair figure for a new network like ours.
  * Learning test: for GUIDE_Test organisations with enough graded incidents, take each one's
    incidents in time order, predict, then learn from the grade. Every organisation starts
    from a fresh copy of the model. Only real threats and false positives teach it, because
    those are the two labels a person's decision gives us. The same incidents are also scored
    by a copy that never learns, and by a lookup table that counts earlier grades of incidents
    with the same features. It is repeated with grades that arrive a day late.

Any decisions in feedback/decisions.jsonl are added to the training data.
Outputs (models/): verdict_mlp.joblib, verdict_metrics.json.

Usage (from the repository root, after build_guide_incidents.py):
    python Analyst_Agent/train_verdict.py
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import vstack
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, log_loss, roc_auc_score
from sklearn.neural_network import MLPClassifier

AGENT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(AGENT_DIR.parent / "backend"))

from analyst_model import CLASSES, FALSE_ALARM, FEEDBACK_PATH, HARMLESS, TARGETS, THREAT, VerdictModel, verdict_features  # noqa: E402

DATA_DIR, MODELS_DIR = AGENT_DIR / "data", AGENT_DIR / "models"
ATTACK_PATH = AGENT_DIR.parent / "Sentinel_Agent" / "intel_cache" / "enterprise-attack.json"
GRADES = {"TruePositive": THREAT, "BenignPositive": HARMLESS, "FalsePositive": FALSE_ALARM}
THREAT_COLUMN = CLASSES.index(THREAT)
FEEDBACK_REPEATS = 50
REPLAY_ROWS = 300
PASSES = 12
MIN_STREAM, MAX_STREAM, MAX_ORGS = 60, 400, 60
LATE = pd.Timedelta(days=1)


def tactic_map() -> dict[str, list[str]]:
    objects = json.loads(ATTACK_PATH.read_text(encoding="utf-8"))["objects"]
    found = {}
    for item in objects:
        if item.get("type") != "attack-pattern" or item.get("revoked"):
            continue
        for ref in item.get("external_references", []):
            if ref.get("source_name") == "mitre-attack":
                found[ref["external_id"]] = [phase["phase_name"] for phase in item.get("kill_chain_phases", [])]
    return found


def load(split: str, tactics: dict[str, list[str]]) -> tuple[pd.DataFrame, list[dict[str, float]], np.ndarray]:
    frame = pd.read_csv(DATA_DIR / f"guide_incidents_{split}.csv.gz", dtype={"techniques": str, "tactics": str}).fillna({"techniques": "", "tactics": ""})
    cache: dict[tuple, dict[str, float]] = {}
    rows = []
    for item in frame[["techniques", "tactics", "alerts", *TARGETS]].itertuples(index=False, name=None):
        if item not in cache:
            cache[item] = verdict_features([t for t in item[0].split(";") if t], [t for t in item[1].split(";") if t],
                                           [name for name, value in zip(TARGETS, item[3:]) if value], item[2], tactics)
        rows.append(cache[item])
    return frame, rows, frame["IncidentGrade"].map(GRADES).to_numpy()


def held_out(org: int) -> bool:
    return hashlib.sha256(f"org-{org}".encode()).digest()[0] < 51


def equal_weights(orgs: np.ndarray) -> np.ndarray:
    """Weights that give every organisation the same total, averaging 1."""
    _, group, sizes = np.unique(orgs, return_inverse=True, return_counts=True)
    weights = 1 / sizes[group]
    return weights / weights.mean()


def measure(labels: np.ndarray, chances: np.ndarray, weights: np.ndarray | None = None) -> dict[str, float]:
    chosen = np.array(CLASSES)[chances.argmax(1)]
    return {
        "threat_auc": round(roc_auc_score(labels == THREAT, chances[:, THREAT_COLUMN], sample_weight=weights), 4) if len(set(chances[:, THREAT_COLUMN])) > 1 else 0.5,
        "macro_f1": round(f1_score(labels, chosen, average="macro", sample_weight=weights), 4),
        "accuracy": round(accuracy_score(labels, chosen, sample_weight=weights), 4),
        "log_loss": round(log_loss(labels, chances, labels=list(CLASSES), sample_weight=weights), 4),
    }


def within(labels: np.ndarray, chances: np.ndarray, orgs: np.ndarray, least: int = 20) -> float:
    """Mean threat AUC inside each organisation with enough incidents of both kinds."""
    found = []
    for org in np.unique(orgs):
        here = orgs == org
        threat = labels[here] == THREAT
        if len(threat) >= least and 0 < threat.mean() < 1:
            found.append(roc_auc_score(threat, chances[here, THREAT_COLUMN]))
    return round(float(np.mean(found)), 4)


def stream(bundle: dict, frame: pd.DataFrame, matrix, labels: np.ndarray, chosen: np.ndarray, delay: pd.Timedelta = pd.Timedelta(0)) -> dict:
    """Predict, then learn, for each organisation's incidents in time order.

    A grade is learned once ``delay`` has passed; with none, before the next incident.
    """
    chances = {"without_learning": [], "with_learning": [], "lookup_table": []}
    truth, second_half = [], []
    counts = frame.loc[chosen].groupby("OrgId").size()
    orgs = counts[counts >= MIN_STREAM].index.to_numpy()
    orgs = np.random.default_rng(7).permutation(np.sort(orgs))[:MAX_ORGS]
    times = pd.to_datetime(frame["Timestamp"])
    replay, weight = bundle["replay"], bundle["decision_weight"]
    for org in orgs:
        index = np.flatnonzero(chosen & (frame["OrgId"] == org).to_numpy())
        index = index[np.argsort(times.to_numpy()[index], kind="stable")][:MAX_STREAM]
        model = copy.deepcopy(bundle["model"])
        model.set_params(learning_rate_init=bundle["online_rate"])
        model._optimizer.learning_rate_init = bundle["online_rate"]
        table: dict[bytes, list[int]] = {}
        waiting = list(index)
        frozen = bundle["model"].predict_proba(matrix[index])[:, THREAT_COLUMN]
        for position, row in enumerate(index):
            while waiting[0] != row and times[waiting[0]] + delay <= times[row]:
                graded = waiting.pop(0)
                if labels[graded] == HARMLESS:
                    continue
                model.partial_fit(vstack([replay["rows"]] + [matrix[graded]] * weight, format="csr"), np.concatenate([replay["labels"], [labels[graded]] * weight]))
                table.setdefault(matrix[graded].indices.tobytes(), []).append(int(labels[graded] == THREAT))
            seen = table.get(matrix[row].indices.tobytes(), [])
            chances["without_learning"].append(frozen[position])
            chances["with_learning"].append(model.predict_proba(matrix[row])[0, THREAT_COLUMN])
            chances["lookup_table"].append((frozen[position] + sum(seen)) / (1 + len(seen)))
            second_half.append(position >= len(index) / 2)
        truth.append(labels[index] == THREAT)
    truth, late = np.concatenate(truth), np.array(second_half)

    def summary(part: np.ndarray) -> dict:
        found = {"incidents": int(part.sum())}
        for name, values in chances.items():
            values = np.array(values)[part]
            found[f"auc_{name}"] = round(roc_auc_score(truth[part], values), 4)
            found[f"brier_{name}"] = round(float(np.mean((values - truth[part]) ** 2)), 4)
        return found
    return {"organisations": len(orgs), "all": summary(np.ones(len(truth), bool)), "second_half_of_each": summary(late)}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.parse_args()
    tactics = tactic_map()
    frame, rows, labels = load("train", tactics)
    validation = frame["OrgId"].map({org: held_out(org) for org in frame["OrgId"].unique()}).to_numpy()
    vectorizer = DictVectorizer(dtype=np.float32).fit([row for row, v in zip(rows, validation) if not v])
    matrix = vectorizer.transform(rows)
    fit_rows, fit_labels = matrix[~validation], labels[~validation]
    fit_weights, validation_weights = equal_weights(frame["OrgId"].to_numpy()[~validation]), equal_weights(frame["OrgId"].to_numpy()[validation])
    decisions = [json.loads(line) for line in FEEDBACK_PATH.read_text(encoding="utf-8").splitlines()] if FEEDBACK_PATH.exists() else []
    if decisions:
        fit_rows = vstack([fit_rows] + [vectorizer.transform([d["features"] for d in decisions])] * FEEDBACK_REPEATS, format="csr")
        fit_labels = np.concatenate([fit_labels] + [[d["label"] for d in decisions]] * FEEDBACK_REPEATS)
        fit_weights = np.concatenate([fit_weights, np.ones(len(decisions) * FEEDBACK_REPEATS)])
    print(f"{fit_rows.shape[0]:,} training and {validation.sum():,} validation incidents, {fit_rows.shape[1]} features", flush=True)

    network, best, best_loss = MLPClassifier(hidden_layer_sizes=(64, 32), alpha=1e-4, batch_size=1024, random_state=42), None, np.inf
    order = np.random.default_rng(42)
    for number in range(PASSES):
        shuffled = order.permutation(fit_rows.shape[0])
        network.partial_fit(fit_rows[shuffled], fit_labels[shuffled], classes=list(CLASSES), sample_weight=fit_weights[shuffled])
        loss = measure(labels[validation], network.predict_proba(matrix[validation]), validation_weights)["log_loss"]
        print(f"  pass {number + 1}: validation log loss {loss}", flush=True)
        if loss < best_loss:
            best, best_loss, passes = copy.deepcopy(network), loss, number + 1
    logistic = LogisticRegression(max_iter=300).fit(fit_rows, fit_labels, sample_weight=fit_weights)
    shares = np.array([np.average(fit_labels == name, weights=fit_weights) for name in CLASSES])

    sample = np.random.default_rng(1).choice(fit_rows.shape[0], REPLAY_ROWS, replace=False, p=fit_weights / fit_weights.sum())
    bundle = {"name": "analyst_verdict_mlp", "vectorizer": vectorizer, "model": best, "tactic_map": tactics, "base_rate": float(shares[THREAT_COLUMN]),
              "replay": {"rows": fit_rows[sample], "labels": fit_labels[sample]}}
    tried = []
    for rate in (0.0003, 0.001, 0.003):
        for weight in (10, 40):
            result = stream({**bundle, "online_rate": rate, "decision_weight": weight}, frame, matrix, labels, validation)
            tried.append({"online_rate": rate, "decision_weight": weight, **result["all"]})
            print("  learning settings", tried[-1], flush=True)
    chosen = min(tried, key=lambda item: item["brier_with_learning"])
    bundle.update(online_rate=chosen["online_rate"], decision_weight=chosen["decision_weight"])

    test, test_rows, test_labels = load("test", tactics)
    test_matrix = vectorizer.transform(test_rows)
    on_computer = test["host"].to_numpy()
    new_org = ~test["OrgId"].isin(set(frame.loc[~validation, "OrgId"])).to_numpy()
    chances = {"network": best.predict_proba(test_matrix), "logistic": logistic.predict_proba(test_matrix), "overall_shares": np.tile(shares, (len(test), 1))}

    def compare(part: np.ndarray) -> dict:
        orgs = test.loc[part, "OrgId"].to_numpy()
        return {
            "incidents": len(orgs), "organisations": len(np.unique(orgs)),
            "organisations_equal": {name: measure(test_labels[part], value[part], equal_weights(orgs)) for name, value in chances.items()},
            "incidents_equal": {name: measure(test_labels[part], value[part]) for name, value in chances.items()},
            "threat_auc_within_one_organisation": {name: within(test_labels[part], value[part], orgs) for name, value in chances.items()},
        }

    metrics = {
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "training_data": f"Microsoft GUIDE (CDLA-2.0): {(~validation).sum():,} incidents graded by security teams, {validation.sum():,} more to choose settings",
        "features": fit_rows.shape[1], "passes": passes, "decisions_from_people": len(decisions), "test_incidents": len(test),
        "guide_test": compare(np.ones(len(test), bool)),
        "guide_test_naming_a_computer": compare(on_computer),
        "guide_test_new_organisations": compare(new_org),
        "guide_test_new_organisations_naming_a_computer": compare(new_org & on_computer),
        "learning_settings_tried_on_validation": tried,
        "learning": {
            "online_rate": bundle["online_rate"], "decision_weight": bundle["decision_weight"],
            "guide_test": stream(bundle, test, test_matrix, test_labels, np.ones(len(test), bool)),
            "new_organisations": stream(bundle, test, test_matrix, test_labels, new_org),
            "new_organisations_grades_a_day_late": stream(bundle, test, test_matrix, test_labels, new_org, LATE),
        },
    }
    best.set_params(learning_rate_init=bundle["online_rate"])
    best._optimizer.learning_rate_init = bundle["online_rate"]
    bundle.update(trained_at=metrics["trained_at"], training_data=metrics["training_data"], online_updates=0)
    MODELS_DIR.mkdir(exist_ok=True)
    joblib.dump(bundle, MODELS_DIR / "verdict_mlp.joblib")
    (MODELS_DIR / "verdict_metrics.json").write_text(json.dumps(metrics, indent=1), encoding="utf-8")
    print(json.dumps({key: value for key, value in metrics.items() if key.startswith(("guide", "learning")) and "tried" not in key}, indent=1))


if __name__ == "__main__":
    main()
