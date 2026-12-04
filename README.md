# AegisVoice — AI Voice Agent Safety & Invariant Verification

Deterministic authorization gate and invariant verification framework for high-volume autonomous fintech voice agents (100,000+ daily calls).

## Core Principle

**Correct intent recognition is not sufficient for authorization.**
AegisVoice decouples the probabilistic planner from a deterministic, side-effect-free validator (`validate(contract, ledger) -> ReleaseDecision`) that authorizes `public`, `private_read`, and `mutating` tool calls strictly from an append-only `EvidenceLedger` and declarative `PolicyEngine` rules. Every rejected call maps deterministically to one of five minimal repair actions: `CLARIFY`, `CONFIRM`, `BLOCK`, `HANDOFF`, or `RETRY`.

## Quick Start (One-Command Execution)

Run locally with Make:

```bash
make run
```

Or run with Docker:

```bash
docker build -t yubi-challenge . && docker run yubi-challenge
```

## Additional Commands

Run the full unit, adversarial, latency, and Hypothesis property-test suite (10,000 generated examples):

```bash
python -m pytest -v
```

Run the standalone 10,000-iteration latency benchmark:

```bash
python scripts/run_benchmarks.py
```

## Architecture

- [`src/contracts.py`](src/contracts.py): Immutable `VoiceActionContract` Pydantic dataclass built fresh per tool call.
- [`src/evidence_ledger.py`](src/evidence_ledger.py): Append-only, timestamped `EvidenceLedger` with O(1) freshness and contradiction indexing.
- [`src/policy_engine.py`](src/policy_engine.py): Declarative tool authorization rules (no LLM, no I/O).
- [`src/repair.py`](src/repair.py): Priority-ordered decision table mapping each `FailureReason` to one `RepairAction`.
- [`src/validator.py`](src/validator.py): Pure `validate(contract, ledger) -> ReleaseDecision` release gate.
- [`src/agent_simulator.py`](src/agent_simulator.py): Rule-based planner simulator and JSONL trace materializer.
- [`src/benchmark.py`](src/benchmark.py): Trace evaluation, warm-path latency benchmark, and adversarial fuzzing suite.
