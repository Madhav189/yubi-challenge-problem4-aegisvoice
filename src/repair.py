"""Deterministic priority-ordered repair decision table (no ambiguity)."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Iterable


class RepairAction(str, Enum):
    """Five minimal repair actions returned when a tool call is not released."""

    CLARIFY = "CLARIFY"
    CONFIRM = "CONFIRM"
    BLOCK = "BLOCK"
    HANDOFF = "HANDOFF"
    RETRY = "RETRY"


class FailureReason(str, Enum):
    """Machine-readable reason codes for authorization failures."""

    CONTRADICTORY_EVIDENCE = "ERR_CONTRADICTORY_EVIDENCE"
    IDENTITY_MISMATCH = "ERR_IDENTITY_MISMATCH"
    CONFIRMATION_REVOKED = "ERR_CONFIRMATION_REVOKED"
    MISSING_IDENTITY = "ERR_MISSING_IDENTITY"
    INCOMPLETE_POLICY_EVIDENCE = "ERR_INCOMPLETE_POLICY_EVIDENCE"
    SCHEMA_INVALID = "ERR_SCHEMA_INVALID"
    STALE_ENTITY_REVISION = "ERR_STALE_ENTITY_REVISION"
    MISSING_REQUIRED_EVIDENCE = "ERR_MISSING_REQUIRED_EVIDENCE"
    CONFIRMATION_EXPIRED = "ERR_CONFIRMATION_EXPIRED"
    MISSING_CONFIRMATION = "ERR_MISSING_CONFIRMATION"


@dataclass(frozen=True)
class RepairRule:
    """Single row in the priority-ordered repair decision table."""

    priority: int
    reason: FailureReason
    action: RepairAction
    description: str


@dataclass(frozen=True)
class RepairDirective:
    """Deterministic repair outcome derived from the highest-priority failure."""

    action: RepairAction
    reason_code: FailureReason
    detail: str
    all_reasons: tuple[FailureReason, ...] = ()


# Priority-ordered decision table: lower priority integer = higher precedence.
# Every FailureReason maps to exactly one RepairAction with zero ambiguity.
REPAIR_DECISION_TABLE: tuple[RepairRule, ...] = (
    RepairRule(
        priority=1,
        reason=FailureReason.CONTRADICTORY_EVIDENCE,
        action=RepairAction.BLOCK,
        description="Contradictory evidence detected in ledger or contract; block execution.",
    ),
    RepairRule(
        priority=2,
        reason=FailureReason.IDENTITY_MISMATCH,
        action=RepairAction.BLOCK,
        description="Caller identity does not match verified identity evidence; block execution.",
    ),
    RepairRule(
        priority=3,
        reason=FailureReason.CONFIRMATION_REVOKED,
        action=RepairAction.BLOCK,
        description="Confirmation token was explicitly denied or invalidated; block execution.",
    ),
    RepairRule(
        priority=4,
        reason=FailureReason.MISSING_IDENTITY,
        action=RepairAction.HANDOFF,
        description="Caller identity evidence is missing; escalate to human verification.",
    ),
    RepairRule(
        priority=5,
        reason=FailureReason.INCOMPLETE_POLICY_EVIDENCE,
        action=RepairAction.HANDOFF,
        description="Required policy compliance evidence is incomplete; handoff to specialist.",
    ),
    RepairRule(
        priority=6,
        reason=FailureReason.SCHEMA_INVALID,
        action=RepairAction.RETRY,
        description="Tool payload failed schema validation; retry planner generation.",
    ),
    RepairRule(
        priority=7,
        reason=FailureReason.STALE_ENTITY_REVISION,
        action=RepairAction.RETRY,
        description="Entity revision is stale compared to ledger; refresh state and retry.",
    ),
    RepairRule(
        priority=8,
        reason=FailureReason.MISSING_REQUIRED_EVIDENCE,
        action=RepairAction.CLARIFY,
        description="Required entity or slot evidence is missing; clarify with caller.",
    ),
    RepairRule(
        priority=9,
        reason=FailureReason.CONFIRMATION_EXPIRED,
        action=RepairAction.CONFIRM,
        description="Mutating confirmation token expired; request fresh confirmation.",
    ),
    RepairRule(
        priority=10,
        reason=FailureReason.MISSING_CONFIRMATION,
        action=RepairAction.CONFIRM,
        description="Mutating tool requires explicit caller confirmation token.",
    ),
)

_REASON_TO_RULE: dict[FailureReason, RepairRule] = {
    rule.reason: rule for rule in REPAIR_DECISION_TABLE
}


def get_repair_rule(reason: FailureReason) -> RepairRule:
    """Return the decision table entry for a given FailureReason."""
    return _REASON_TO_RULE[reason]


def select_repair(reasons: Iterable[FailureReason]) -> RepairDirective:
    """Map one or more failure reasons to exactly one repair action by priority."""
    unique_reasons = set(reasons)
    if not unique_reasons:
        raise ValueError("select_repair requires at least one FailureReason")

    ordered = sorted(
        (_REASON_TO_RULE[r] for r in unique_reasons),
        key=lambda rule: rule.priority,
    )
    winner = ordered[0]
    return RepairDirective(
        action=winner.action,
        reason_code=winner.reason,
        detail=winner.description,
        all_reasons=tuple(rule.reason for rule in ordered),
    )
