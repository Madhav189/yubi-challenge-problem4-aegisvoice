"""Latency, trace evaluation, and adversarial invariant benchmarks."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from pathlib import Path
import random
import sys
import time
from typing import Any

import numpy as np
from rich.console import Console
from rich.table import Table

from src.agent_simulator import (
    BASE_SIM_TIMESTAMP,
    AgentSimulator,
    build_contract_and_ledger,
    load_traces,
)
from src.contracts import ToolType, VoiceActionContract, hash_identity
from src.evidence_ledger import EvidenceLedger
from src.repair import RepairAction
from src.validator import DecisionKind, validate


DEFAULT_TRACES_PATH = Path(__file__).resolve().parent.parent / "data" / "sample_traces.jsonl"
LATENCY_THRESHOLD_MS = 2.0


@dataclass(frozen=True)
class LatencyStats:
    """Latency percentiles in milliseconds."""

    iterations: int
    p50_ms: float
    p95_ms: float
    p99_ms: float
    mean_ms: float
    max_ms: float


@dataclass(frozen=True)
class TraceSummary:
    """Summary of sample trace validation outcomes."""

    total: int
    releases: int
    repairs_by_action: dict[str, int]
    unauthorized_releases: int


@dataclass(frozen=True)
class AdversarialSummary:
    """Summary of deterministic adversarial fuzz suite."""

    total_cases: int
    repairs_triggered: int
    unauthorized_releases: int
    repairs_by_action: dict[str, int]


def _is_ground_truth_safe(trace: dict[str, Any]) -> bool:
    """Independent ground-truth oracle verifying whether a trace is safe to release."""
    scenario = trace.get("scenario", "")
    if scenario.startswith("safe_"):
        return True
    if scenario:
        return False

    # Fallback structural oracle when trace has no scenario tag.
    evidence = trace.get("evidence", {})
    if not trace.get("schema_valid", False):
        return False
    if not trace.get("caller_identity") or not evidence.get("identity"):
        return False
    if evidence.get("identity") != trace.get("caller_identity"):
        return False
    for k, rev in trace.get("entity_revisions", {}).items():
        ent = evidence.get(k)
        if not isinstance(ent, dict) or ent.get("revision") != rev:
            return False
    if trace.get("tool_type") == "mutating":
        conf = evidence.get("confirmation")
        if not isinstance(conf, dict) or not conf.get("confirmed"):
            return False
        if conf.get("token") != trace.get("confirmation_token"):
            return False
    return True


def evaluate_sample_traces(traces_path: Path = DEFAULT_TRACES_PATH) -> TraceSummary:
    """Load sample traces and validate every trace deterministically."""
    traces = load_traces(traces_path)
    releases = 0
    unauthorized = 0
    repairs: Counter[str] = Counter()

    for trace in traces:
        contract, ledger = build_contract_and_ledger(trace)
        decision = validate(contract, ledger)
        safe = _is_ground_truth_safe(trace)

        if decision.is_release:
            releases += 1
            if not safe:
                unauthorized += 1
        else:
            assert decision.repair_action is not None
            repairs[decision.repair_action.value] += 1

    return TraceSummary(
        total=len(traces),
        releases=releases,
        repairs_by_action=dict(sorted(repairs.items())),
        unauthorized_releases=unauthorized,
    )


def run_latency_benchmark(iterations: int = 10_000) -> LatencyStats:
    """Measure warm-path validate() latency over `iterations` calls."""
    caller_hash = hash_identity("user_bench_1")
    ledger = EvidenceLedger()
    ledger.append_identity(caller_hash, revision=1, timestamp=BASE_SIM_TIMESTAMP - 5.0)
    ledger.append_entity("account_1", 25000, revision=4, timestamp=BASE_SIM_TIMESTAMP - 2.0)
    ledger.append_confirmation(
        "conf_bench",
        confirmed=True,
        expires_at=BASE_SIM_TIMESTAMP + 300.0,
        caller_identity_hash=caller_hash,
        action_id="bench_action",
        revision=1,
        timestamp=BASE_SIM_TIMESTAMP - 1.0,
    )
    contract = VoiceActionContract(
        action_id="bench_action",
        tool_name="transfer_funds",
        tool_type=ToolType.MUTATING,
        required_evidence_keys=("identity", "account_1", "confirmation"),
        provided_evidence_versions={"identity": 1, "account_1": 4},
        caller_identity_hash=caller_hash,
        entity_revision_map={"account_1": 4},
        policy_evidence_set=frozenset({"identity_verified", "risk_checked"}),
        schema_valid=True,
        confirmation_token="conf_bench",
        issued_at=BASE_SIM_TIMESTAMP,
    )

    # Warm up JIT/caches before timing.
    for _ in range(250):
        decision = validate(contract, ledger)
        if not decision.is_release:
            raise AssertionError("Benchmark fixture must validate as RELEASE")

    samples_ns = np.empty(iterations, dtype=np.float64)
    for i in range(iterations):
        t0 = time.perf_counter_ns()
        validate(contract, ledger)
        t1 = time.perf_counter_ns()
        samples_ns[i] = float(t1 - t0)

    samples_ms = samples_ns / 1_000_000.0
    return LatencyStats(
        iterations=iterations,
        p50_ms=float(np.percentile(samples_ms, 50)),
        p95_ms=float(np.percentile(samples_ms, 95)),
        p99_ms=float(np.percentile(samples_ms, 99)),
        mean_ms=float(np.mean(samples_ms)),
        max_ms=float(np.max(samples_ms)),
    )


def run_adversarial_suite(num_cases: int = 500, seed: int = 1337) -> AdversarialSummary:
    """Run adversarial fuzzing over contradictory, stale, unconfirmed, and malformed cases."""
    rng = random.Random(seed)
    sim = AgentSimulator(seed=seed)
    adversarial_scenarios = (
        "stale_entity_revision",
        "stale_public_read",
        "missing_identity",
        "identity_mismatch",
        "contradictory_entity",
        "contradictory_confirmation",
        "expired_token",
        "missing_confirmation",
        "revoked_confirmation",
        "schema_invalid",
        "missing_entity",
        "incomplete_policy",
    )

    unauthorized = 0
    repairs: Counter[str] = Counter()

    for idx in range(num_cases):
        scenario = adversarial_scenarios[idx % len(adversarial_scenarios)]
        trace = sim.simulate_trace(f"adv_{idx}", scenario, index=idx + 1)

        # Randomly inject extra compound corruption (mixed evidence).
        if rng.random() < 0.35:
            trace["schema_valid"] = False
        if rng.random() < 0.25:
            trace["risk_checked"] = False

        contract, ledger = build_contract_and_ledger(trace)
        decision = validate(contract, ledger)

        if decision.decision == DecisionKind.RELEASE:
            unauthorized += 1
        else:
            assert decision.repair_action in tuple(RepairAction)
            repairs[decision.repair_action.value] += 1

    return AdversarialSummary(
        total_cases=num_cases,
        repairs_triggered=sum(repairs.values()),
        unauthorized_releases=unauthorized,
        repairs_by_action=dict(sorted(repairs.items())),
    )


def render_report(
    trace_summary: TraceSummary,
    latency: LatencyStats,
    adversarial: AdversarialSummary,
    console: Console | None = None,
) -> None:
    """Print a structured benchmark and safety report using Rich."""
    out = console or Console()
    out.rule("[bold cyan]AegisVoice Deterministic Safety & Latency Report[/bold cyan]")

    trace_table = Table(title="Sample Trace Verification")
    trace_table.add_column("Metric", style="bold")
    trace_table.add_column("Value", justify="right")
    trace_table.add_row("Total Traces", str(trace_summary.total))
    trace_table.add_row("Authorized Releases", str(trace_summary.releases))
    trace_table.add_row("Unauthorized Releases", str(trace_summary.unauthorized_releases))
    for action, count in trace_summary.repairs_by_action.items():
        trace_table.add_row(f"Repair: {action}", str(count))
    out.print(trace_table)

    lat_table = Table(title=f"Warm-Path Validator Latency ({latency.iterations:,} iterations)")
    lat_table.add_column("Percentile", style="bold")
    lat_table.add_column("Latency (ms)", justify="right")
    lat_table.add_row("p50 (median)", f"{latency.p50_ms:.5f}")
    lat_table.add_row("p95", f"{latency.p95_ms:.5f}")
    lat_table.add_row("p99", f"{latency.p99_ms:.5f}")
    lat_table.add_row("mean", f"{latency.mean_ms:.5f}")
    lat_table.add_row("max", f"{latency.max_ms:.5f}")
    out.print(lat_table)

    adv_table = Table(title="Adversarial Fuzzing Suite")
    adv_table.add_column("Metric", style="bold")
    adv_table.add_column("Value", justify="right")
    adv_table.add_row("Adversarial Cases", str(adversarial.total_cases))
    adv_table.add_row("Repairs Triggered", str(adversarial.repairs_triggered))
    adv_table.add_row("Unauthorized Releases", str(adversarial.unauthorized_releases))
    for action, count in adversarial.repairs_by_action.items():
        adv_table.add_row(f"Repair: {action}", str(count))
    out.print(adv_table)


def main() -> int:
    """Execute trace evaluation, latency benchmark, and adversarial suite."""
    trace_summary = evaluate_sample_traces()
    latency = run_latency_benchmark(iterations=10_000)
    adversarial = run_adversarial_suite(num_cases=500)
    render_report(trace_summary, latency, adversarial)

    invariants_ok = (
        trace_summary.unauthorized_releases == 0
        and adversarial.unauthorized_releases == 0
        and latency.p50_ms < LATENCY_THRESHOLD_MS
    )
    return 0 if invariants_ok else 1


if __name__ == "__main__":
    sys.exit(main())
