"""Create a human-confirmed Prognostic approval manifest."""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import sys


def _sha256(path):
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def create(model_path, benchmark_path, runtime_path, output_path, *, approved_by, stage, review_confirmed=False):
    if not review_confirmed:
        raise ValueError("manifest creation requires --review-confirmed after human review")
    benchmark = json.loads(Path(benchmark_path).read_text(encoding="utf-8"))
    runtime = json.loads(Path(runtime_path).read_text(encoding="utf-8"))
    candidates = {item.get("name"): item for item in benchmark.get("candidates", [])}
    candidate = candidates.get("full_logistic")
    if not isinstance(candidate, dict):
        raise ValueError("benchmark has no full_logistic candidate")
    metrics = candidate.get("metrics")
    confidence = candidate.get("bootstrap_95")
    if not isinstance(metrics, dict) or not isinstance(confidence, dict):
        raise ValueError("benchmark is missing test metrics or confidence intervals")
    latency = runtime.get("latency_ms")
    if not isinstance(latency, dict) or not isinstance(latency.get("p95"), (int, float)):
        raise ValueError("runtime benchmark is missing p95 latency")
    manifest = {
        "schema_version": 1,
        "stage": stage,
        "approved_by": approved_by.strip(),
        "approved_at": datetime.now(timezone.utc).isoformat(),
        "artifact_sha256": _sha256(model_path),
        "benchmark_sha256": _sha256(benchmark_path),
        "runtime_benchmark_sha256": _sha256(runtime_path),
        "metrics": {"test": metrics},
        "confidence_intervals": {"test": confidence},
        "latency": {"p95_ms": latency["p95"], "p99_ms": latency.get("p99"),
                    "throughput_per_second": runtime.get("throughput_per_second")},
        "review": {"human_review_confirmed": True, "candidate": "full_logistic"},
    }
    if not manifest["approved_by"]:
        raise ValueError("approved_by cannot be empty")
    output_path = Path(output_path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--benchmark", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--approved-by", required=True)
    parser.add_argument("--stage", choices=("shadow", "analyst", "bi", "orchestrator"), default="orchestrator")
    parser.add_argument("--review-confirmed", action="store_true")
    args = parser.parse_args(argv)
    try:
        manifest = create(args.model, args.benchmark, args.runtime, args.output,
                          approved_by=args.approved_by, stage=args.stage,
                          review_confirmed=args.review_confirmed)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"approval manifest: {exc}", file=sys.stderr)
        return 1
    print(json.dumps({"output": str(args.output), "artifact_sha256": manifest["artifact_sha256"]}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
