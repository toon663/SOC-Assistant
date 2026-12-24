"""Human-confirmed final activation record for the Prognostic engine."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import sys

try:
    from .prognostic_promotion import evaluate_promotion
except ImportError:  # direct script execution compatibility
    from prognostic_promotion import evaluate_promotion


def activate(model_path, approval_path, output_path, *, confirm_human_review=False, allow_metric_override=False):
    if not confirm_human_review:
        raise ValueError("activation requires --confirm-human-review")
    decision = evaluate_promotion(
        "orchestrator", model_path, approval_path,
        minimum_metrics={"roc_auc": 0.80, "f1": 0.70, "brier_score": 0.20, "average_precision": 0.70},
        minimum_recall=0.75, minimum_ci_lower=0.70, maximum_ci_width=0.20,
        maximum_p95_latency_ms=500,
        allow_metric_override=allow_metric_override,
    )
    if not decision.get("allowed"):
        raise ValueError("activation blocked: " + decision.get("reason", "promotion_failed"))
    record = {"schema_version": 1, "activated": True, "activated_at": datetime.now(timezone.utc).isoformat(),
              "stage": "orchestrator", "model_path": str(Path(model_path)),
              "approval_path": str(Path(approval_path)), "promotion": decision,
              "note": "Restart the backend with SOC_PROGNOSTIC_ENGINE=new and the approved paths."}
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return record


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--approval", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--confirm-human-review", action="store_true")
    parser.add_argument("--allow-metric-override", action="store_true")
    args = parser.parse_args(argv)
    try:
        record = activate(args.model, args.approval, args.output,
                          confirm_human_review=args.confirm_human_review,
                          allow_metric_override=args.allow_metric_override)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"prognostic activation: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"activated": record["activated"], "output": str(args.output)}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
