"""Standalone benchmark runner outputting p50, p95, p99 latency over 10,000 iterations."""

from __future__ import annotations

from pathlib import Path
import sys

_REPO_ROOT = str(Path(__file__).resolve().parent.parent)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from src.benchmark import (
    LATENCY_THRESHOLD_MS,
    evaluate_sample_traces,
    render_report,
    run_adversarial_suite,
    run_latency_benchmark,
)


def main() -> int:
    """Run 10,000-iteration perf_counter latency benchmark and adversarial suite."""
    trace_summary = evaluate_sample_traces()
    latency = run_latency_benchmark(iterations=10_000)
    adversarial = run_adversarial_suite(num_cases=500)
    render_report(trace_summary, latency, adversarial)

    print(
        f"LATENCY_MS p50={latency.p50_ms:.5f} "
        f"p95={latency.p95_ms:.5f} "
        f"p99={latency.p99_ms:.5f}"
    )

    if trace_summary.unauthorized_releases != 0:
        return 1
    if adversarial.unauthorized_releases != 0:
        return 1
    if latency.p50_ms >= LATENCY_THRESHOLD_MS:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
