"""Controlled promotion gates for the learned Prognostic engine."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path


STAGES = ("shadow", "analyst", "bi", "orchestrator")


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def evaluate_promotion(stage, model_path="", approval_path="", minimum_metrics=None,
                       minimum_recall=None, minimum_ci_lower=None, maximum_ci_width=None,
                       maximum_p95_latency_ms=None, allow_metric_override=False):
    """Return a safe promotion decision without changing any files."""
    if stage not in STAGES:
        return {"stage": stage, "allowed": False, "reason": "invalid_promotion_stage", "effective_engine": "legacy"}
    if stage in {"shadow", "analyst"}:
        return {"stage": stage, "allowed": True, "reason": "shadow_or_advisory_stage", "effective_engine": "compare"}
    if not model_path:
        return {"stage": stage, "allowed": False, "reason": "model_path_missing", "effective_engine": "legacy"}
    try:
        artifact_hash = _sha256(model_path)
        approval = json.loads(Path(approval_path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {"stage": stage, "allowed": False, "reason": "approval_manifest_unavailable", "effective_engine": "legacy"}
    if not isinstance(approval, dict):
        return {"stage": stage, "allowed": False, "reason": "approval_manifest_invalid", "effective_engine": "legacy"}
    if approval.get("stage") not in STAGES or STAGES.index(approval["stage"]) < STAGES.index(stage):
        return {"stage": stage, "allowed": False, "reason": "approval_stage_insufficient", "effective_engine": "legacy"}
    if approval.get("artifact_sha256") != artifact_hash:
        return {"stage": stage, "allowed": False, "reason": "artifact_hash_mismatch", "effective_engine": "legacy"}
    if not isinstance(approval.get("approved_by"), str) or not approval["approved_by"].strip():
        return {"stage": stage, "allowed": False, "reason": "approver_missing", "effective_engine": "legacy"}
    metrics = approval.get("metrics", {}).get("test") if isinstance(approval.get("metrics"), dict) else None
    if not isinstance(metrics, dict) or any(
        not isinstance(metrics.get(name), (int, float)) or not 0 <= metrics[name] <= 1
        for name in ("roc_auc", "f1", "brier_score")
    ):
        return {"stage": stage, "allowed": False, "reason": "evaluation_metrics_missing", "effective_engine": "legacy"}
    minimum_metrics = minimum_metrics or {}
    failures = {}
    if "roc_auc" in minimum_metrics and metrics["roc_auc"] < minimum_metrics["roc_auc"]:
        failures["roc_auc"] = {"actual": metrics["roc_auc"], "minimum": minimum_metrics["roc_auc"]}
    if "f1" in minimum_metrics and metrics["f1"] < minimum_metrics["f1"]:
        failures["f1"] = {"actual": metrics["f1"], "minimum": minimum_metrics["f1"]}
    if "brier_score" in minimum_metrics and metrics["brier_score"] > minimum_metrics["brier_score"]:
        failures["brier_score"] = {"actual": metrics["brier_score"], "maximum": minimum_metrics["brier_score"]}
    if "average_precision" in minimum_metrics and metrics.get("average_precision", -1) < minimum_metrics["average_precision"]:
        failures["average_precision"] = {"actual": metrics.get("average_precision"), "minimum": minimum_metrics["average_precision"]}
    if minimum_recall is not None and metrics.get("recall", -1) < minimum_recall:
        failures["recall"] = {"actual": metrics.get("recall"), "minimum": minimum_recall}
    ci = approval.get("confidence_intervals", {}).get("test", {}).get("roc_auc") if isinstance(approval.get("confidence_intervals"), dict) else None
    if minimum_ci_lower is not None:
        if not isinstance(ci, dict) or not isinstance(ci.get("lower"), (int, float)):
            failures["roc_auc_ci_lower"] = {"actual": None, "minimum": minimum_ci_lower}
        elif ci["lower"] < minimum_ci_lower:
            failures["roc_auc_ci_lower"] = {"actual": ci["lower"], "minimum": minimum_ci_lower}
    if maximum_ci_width is not None and isinstance(ci, dict):
        if not isinstance(ci.get("lower"), (int, float)) or not isinstance(ci.get("upper"), (int, float)):
            failures["roc_auc_ci_width"] = {"actual": None, "maximum": maximum_ci_width}
        elif ci["upper"] - ci["lower"] > maximum_ci_width:
            failures["roc_auc_ci_width"] = {"actual": ci["upper"] - ci["lower"], "maximum": maximum_ci_width}
    latency = approval.get("latency", {})
    if maximum_p95_latency_ms is not None:
        if not isinstance(latency, dict) or not isinstance(latency.get("p95_ms"), (int, float)):
            failures["p95_latency_ms"] = {"actual": None, "maximum": maximum_p95_latency_ms}
        elif latency["p95_ms"] > maximum_p95_latency_ms:
            failures["p95_latency_ms"] = {"actual": latency["p95_ms"], "maximum": maximum_p95_latency_ms}
    if failures:
        override = approval.get("metric_override")
        if (allow_metric_override is True and isinstance(override, dict)
                and override.get("authorized") is True
                and isinstance(override.get("reason"), str) and override["reason"].strip()
                and isinstance(override.get("authorization"), str) and override["authorization"].strip()):
            return {"stage": stage, "allowed": True, "reason": "user_authorized_metric_override",
                    "effective_engine": "new", "artifact_sha256": artifact_hash,
                    "approved_by": approval["approved_by"].strip(), "metric_failures": failures,
                    "metric_override": override}
        return {"stage": stage, "allowed": False, "reason": "evaluation_metrics_below_gate",
                "effective_engine": "legacy", "metric_failures": failures}
    return {"stage": stage, "allowed": True, "reason": "approved", "effective_engine": "new",
            "artifact_sha256": artifact_hash, "approved_by": approval["approved_by"].strip(),
            "minimum_metrics": minimum_metrics}

