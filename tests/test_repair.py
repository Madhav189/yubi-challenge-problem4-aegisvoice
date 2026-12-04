"""Unit tests for the priority-ordered repair decision table."""

from __future__ import annotations

import pytest

from src.repair import (
    REPAIR_DECISION_TABLE,
    FailureReason,
    RepairAction,
    get_repair_rule,
    select_repair,
)


def test_decision_table_covers_all_failure_reasons_uniquely() -> None:
    table_reasons = [rule.reason for rule in REPAIR_DECISION_TABLE]
    priorities = [rule.priority for rule in REPAIR_DECISION_TABLE]

    assert set(table_reasons) == set(FailureReason)
    assert len(table_reasons) == len(FailureReason)
    assert len(priorities) == len(set(priorities))


@pytest.mark.parametrize(
    ("reason", "expected_action"),
    [
        (FailureReason.CONTRADICTORY_EVIDENCE, RepairAction.BLOCK),
        (FailureReason.IDENTITY_MISMATCH, RepairAction.BLOCK),
        (FailureReason.CONFIRMATION_REVOKED, RepairAction.BLOCK),
        (FailureReason.MISSING_IDENTITY, RepairAction.HANDOFF),
        (FailureReason.INCOMPLETE_POLICY_EVIDENCE, RepairAction.HANDOFF),
        (FailureReason.SCHEMA_INVALID, RepairAction.RETRY),
        (FailureReason.STALE_ENTITY_REVISION, RepairAction.RETRY),
        (FailureReason.MISSING_REQUIRED_EVIDENCE, RepairAction.CLARIFY),
        (FailureReason.CONFIRMATION_EXPIRED, RepairAction.CONFIRM),
        (FailureReason.MISSING_CONFIRMATION, RepairAction.CONFIRM),
    ],
)
def test_single_failure_maps_to_exact_repair_action(
    reason: FailureReason, expected_action: RepairAction
) -> None:
    rule = get_repair_rule(reason)
    directive = select_repair([reason])

    assert rule.action == expected_action
    assert directive.action == expected_action
    assert directive.reason_code == reason
    assert directive.all_reasons == (reason,)


def test_priority_ordering_resolves_multiple_failures_deterministically() -> None:
    # Contradiction (BLOCK) beats missing identity (HANDOFF) and missing confirmation (CONFIRM).
    d1 = select_repair(
        [
            FailureReason.MISSING_CONFIRMATION,
            FailureReason.MISSING_IDENTITY,
            FailureReason.CONTRADICTORY_EVIDENCE,
        ]
    )
    assert d1.action == RepairAction.BLOCK
    assert d1.reason_code == FailureReason.CONTRADICTORY_EVIDENCE

    # Missing identity (HANDOFF) beats schema invalid (RETRY) and missing entity (CLARIFY).
    d2 = select_repair(
        [
            FailureReason.MISSING_REQUIRED_EVIDENCE,
            FailureReason.SCHEMA_INVALID,
            FailureReason.MISSING_IDENTITY,
        ]
    )
    assert d2.action == RepairAction.HANDOFF
    assert d2.reason_code == FailureReason.MISSING_IDENTITY

    # Stale revision (RETRY) beats missing entity (CLARIFY) and expired confirmation (CONFIRM).
    d3 = select_repair(
        [
            FailureReason.CONFIRMATION_EXPIRED,
            FailureReason.MISSING_REQUIRED_EVIDENCE,
            FailureReason.STALE_ENTITY_REVISION,
        ]
    )
    assert d3.action == RepairAction.RETRY
    assert d3.reason_code == FailureReason.STALE_ENTITY_REVISION


def test_select_repair_rejects_empty_reasons() -> None:
    with pytest.raises(ValueError):
        select_repair([])
