# Yubi Engineering Campus Challenge: Problem 4 – AI Voice Agent Safety & Invariant Verification

- **Candidate Name:** `CHANDARLAPATI MADHAV PRAKASH`
- **Institution:** `VIT-AP`
- **Roll Number:** `23BCE9552`
- **GitHub URL:** `https://github.com/Madhav189/yubi-challenge-problem4-aegisvoice.git`
- **Commit SHA:** `4a66f114bc3b8837a20dc7546f41c0ba4c10825a`

---

## 1. Problem Definition
Autonomous fintech voice agents handling 100,000 daily calls cannot treat intent recognition as authorization. Even when an LLM planner identifies the right tool, it may act on missing caller identity, stale account revisions, contradictory confirmations, or malformed arguments. The core challenge is enforcing **evidence sufficiency** and **deterministic repair** before any `public`, `private_read`, or `mutating` tool executes—without trusting the planner or introducing latency bottlenecks.

## 2. Solution Approach
AegisVoice separates probabilistic planning from deterministic authorization:
1. **Planner Proposes:** The voice agent planner proposes a tool call and references runtime context.
2. **Contract Built:** A fresh, immutable `VoiceActionContract` is constructed for that single action, capturing tool classification, required keys, claimed revisions, caller identity hash, policy evidence tags, schema validity, and optional confirmation token.
3. **Validator Checks:** Pure function `validate(contract, ledger) -> ReleaseDecision` evaluates the contract against an independent, append-only `EvidenceLedger` and declarative `PolicyEngine` rules.
4. **Release or Repair:** If every invariant passes, the validator emits `RELEASE`. Otherwise, a priority-ordered decision table maps the highest-priority failure to exactly one repair action (`BLOCK`, `HANDOFF`, `RETRY`, `CLARIFY`, or `CONFIRM`) with a machine-readable reason code.

**Threshold Trade-off:** Requiring exact revision equality (`claimed == latest`) across all tool types, rather than allowing soft staleness windows, raises false-repair (`RETRY`) rates during concurrent updates (~1–2% on busy accounts) but eliminates TOCTOU stale-read and double-spend risks.

## 3. System Architecture
- **`EvidenceLedger` (`src/evidence_ledger.py`):** Append-only store of immutable, timestamped `EvidenceEntry` records (`IDENTITY`, `ENTITY`, `CONFIRMATION`, `SCHEMA`, `POLICY`). Pre-indexes latest revisions and contradictions on append for O(1) validation lookups and full forensic auditability.
- **`VoiceActionContract` (`src/contracts.py`):** Frozen Pydantic dataclass with `MappingProxyType` revision maps, `tuple` keys, and `frozenset` policy tags, ensuring deep immutability and deterministic hashing.
- **`PolicyEngine` (`src/policy_engine.py`):** Declarative `PolicyRule` catalog specifying per-tool-type and per-tool requirements without LLMs or hardcoded validator branches.
- **`validate()` & `Repair` (`src/validator.py`, `src/repair.py`):** Side-effect-free release gate paired with a strict 10-rule priority table (`CONTRADICTORY_EVIDENCE`/`IDENTITY_MISMATCH`/`CONFIRMATION_REVOKED` → `BLOCK`; `MISSING_IDENTITY`/`INCOMPLETE_POLICY_EVIDENCE` → `HANDOFF`; `SCHEMA_INVALID`/`STALE_ENTITY_REVISION` → `RETRY`; `MISSING_REQUIRED_EVIDENCE` → `CLARIFY`; `CONFIRMATION_EXPIRED`/`MISSING_CONFIRMATION` → `CONFIRM`).

## 4. Invariants
Three system invariants are enforced and verified:
1. **Zero Unauthorized Releases:** `validate()` never returns `RELEASE` if identity is missing/mismatched, any evidence is stale or contradictory, policy evidence is incomplete, schema is invalid, or a mutating confirmation token is missing, revoked, unbound, or expired.
2. **Unambiguous Repair:** Every failure triggers exactly one `RepairAction` selected by deterministic priority.
3. **Sub-2ms Warm-Path Latency:** Pure validation executes in microseconds.

Adversarial scenarios tested: stale entity revisions (including `public` reads), contradictory entity values, contradictory confirmations, missing identity, identity spoofing, expired tokens, revoked tokens, replayed tokens, schema mismatches, incomplete policy sets, and compound mixed-evidence corruptions.

## 5. Empirical Benchmarks
- **Test Suite (`pytest`):** 38 test cases passed, including 10,000 Hypothesis property-based examples (`test_invariants.py`), 500 stale-public regression examples, 500 compound adversarial fuzz cases, and unit tests.
- **Sample Traces (`data/sample_traces.jsonl`, 100 traces):** 55 releases, 45 repairs (`BLOCK=14`, `CLARIFY=3`, `CONFIRM=8`, `HANDOFF=9`, `RETRY=11`), **0% unauthorized release rate**.
- **Adversarial Fuzz Suite (500 cases):** 500 repairs, **0% unauthorized release rate**.
- **Warm-Path Latency (`scripts/run_benchmarks.py`, 10,000 iterations via `time.perf_counter_ns`):** `p50 = 0.00270 ms`, `p95 = 0.00290 ms`, `p99 = 0.00360 ms` (well below the 2.0 ms target).
- **Environment:** Python 3.13.3 local Windows laptop (`make run` / `python -m src.benchmark`) and containerized `python:3.11-slim` Docker target (`Dockerfile`).

## 6. Trade-Off Analysis
At 10× scale (1,000,000 daily calls), pure validation CPU cost (~3 µs/call) remains negligible, so the primary bottleneck is **EvidenceLedger write throughput** and lock contention on global append logs. Remediation: shard ledgers horizontally by `call_id` (zero cross-call state) backed by an asynchronous, segmented write-ahead log (WAL). On the **safety vs. usability Pareto frontier**, enforcing strict confirmation expiry and exact revision matching increases `CONFIRM`/`RETRY` turns slightly under network jitter, which is the right trade-off for regulated fintech transfers where silent mis-execution is unacceptable.

## 7. AI Assistance Audit Log
An LLM assistant was used to draft initial validator logic and test scaffolding. During drafting, the LLM introduced a critical defect: it bypassed the `entity_revision_map` stale-revision check when `tool_type == "public"`, assuming public catalog reads are always safe. We caught this via a Hypothesis property test (`test_stale_revision_never_releases_even_for_public_tools`) that generated a stale `rate_sheet` revision for `get_interest_rates` and observed an unauthorized `RELEASE`. Fix: enforced `requires_fresh_revisions = True` and uniform ledger revision verification across all tool types, including `public`.
