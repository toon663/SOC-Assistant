"""Benchmark Prognostic model inference latency and throughput."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
from statistics import median
from time import perf_counter_ns

from .progression_model import load_progression_model


def _percentile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        return 0.0
    index = min(len(ordered) - 1, int(round((len(ordered) - 1) * fraction)))
    return round(ordered[index], 3)


def benchmark(model_path, *, iterations=1000, concurrency=1):
    model = load_progression_model(str(model_path))
    features = {"triage_score": 50.0, "detector_score": 0.5, "event_count": 5,
                "correlation_count": 2, "fresh_evidence_ratio": 1.0}

    def run_one(_):
        started = perf_counter_ns()
        model.predict_features(features)
        return (perf_counter_ns() - started) / 1_000_000

    started = perf_counter_ns()
    if concurrency > 1:
        with ThreadPoolExecutor(max_workers=concurrency) as executor:
            latencies = list(executor.map(run_one, range(iterations)))
    else:
        latencies = [run_one(index) for index in range(iterations)]
    elapsed_ms = (perf_counter_ns() - started) / 1_000_000
    return {
        "schema_version": 1,
        "response_type": "progression_runtime_benchmark",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "model": {"path": str(Path(model_path)), "version": model.metadata.get("model_version"),
                  "artifact_sha256": model.artifact_sha256},
        "iterations": iterations,
        "concurrency": concurrency,
        "latency_ms": {"p50": _percentile(latencies, 0.50),
                       "p95": _percentile(latencies, 0.95),
                       "p99": _percentile(latencies, 0.99),
                       "mean": round(sum(latencies) / len(latencies), 3),
                       "max": round(max(latencies), 3)},
        "throughput_per_second": round(iterations / (elapsed_ms / 1000), 3),
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--iterations", type=int, default=1000)
    parser.add_argument("--concurrency", type=int, default=1)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.iterations < 1 or args.concurrency < 1:
            raise ValueError("iterations and concurrency must be positive")
        report = benchmark(args.model, iterations=args.iterations, concurrency=args.concurrency)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    except (OSError, ValueError, ImportError, RuntimeError) as exc:
        print(f"progression runtime benchmark: {exc}")
        return 1
    print(json.dumps(report["latency_ms"], sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
