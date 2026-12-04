"""Warm-path latency test asserting median validation latency < 2 ms."""

from __future__ import annotations

from src.benchmark import LATENCY_THRESHOLD_MS, run_latency_benchmark


def test_warm_path_median_latency_under_2ms() -> None:
    stats = run_latency_benchmark(iterations=1_000)

    assert stats.iterations == 1_000
    assert stats.p50_ms < LATENCY_THRESHOLD_MS
    assert stats.p95_ms < LATENCY_THRESHOLD_MS
