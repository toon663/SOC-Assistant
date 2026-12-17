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


def evaluate_promotion(stage, model_path="", approval_path=""):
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
    return {"stage": stage, "allowed": True, "reason": "approved", "effective_engine": "new",
            "artifact_sha256": artifact_hash, "approved_by": approval["approved_by"].strip()}

