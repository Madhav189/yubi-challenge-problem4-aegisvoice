"""Adversarial tests covering stale, missing, contradictory, expired, and mixed evidence."""

from __future__ import annotations

import pytest

from src.agent_simulator import AgentSimulator, build_contract_and_ledger
from src.benchmark import run_adversarial_suite
from src.repair import RepairAction
from src.validator import DecisionKind, validate


@pytest.mark.parametrize(
    ("scenario", "expected_repair"),
    [
        ("stale_entity_revision", RepairAction.RETRY),
        ("stale_public_read", RepairAction.RETRY),
        ("missing_identity", RepairAction.HANDOFF),
        ("identity_mismatch", RepairAction.BLOCK),
        ("contradictory_entity", RepairAction.BLOCK),
        ("contradictory_confirmation", RepairAction.BLOCK),
        ("expired_token", RepairAction.CONFIRM),
        ("missing_confirmation", RepairAction.CONFIRM),
        ("revoked_confirmation", RepairAction.BLOCK),
        ("schema_invalid", RepairAction.RETRY),
        ("missing_entity", RepairAction.CLARIFY),
        ("incomplete_policy", RepairAction.HANDOFF),
    ],
)
def test_adversarial_scenarios_trigger_exact_repair_never_release(
    scenario: str, expected_repair: RepairAction
) -> None:
    sim = AgentSimulator(seed=99)
    trace = sim.simulate_trace(f"adv_{scenario}", scenario, index=7)
    contract, ledger = build_contract_and_ledger(trace)

    decision = validate(contract, ledger)
    assert decision.decision == DecisionKind.REPAIR
    assert decision.is_release is False
    assert decision.repair_action == expected_repair
    assert decision.reason_code.startswith("ERR_")


def test_mixed_and_compound_adversarial_fuzzing_zero_unauthorized_releases() -> None:
    summary = run_adversarial_suite(num_cases=500, seed=2026)

    assert summary.total_cases == 500
    assert summary.repairs_triggered == 500
    assert summary.unauthorized_releases == 0
    assert set(summary.repairs_by_action.keys()).issubset(
        {action.value for action in RepairAction}
    )
