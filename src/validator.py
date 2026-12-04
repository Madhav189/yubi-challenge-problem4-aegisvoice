"""Deterministic, pure release gate for VoiceActionContract authorization."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Optional

from src.contracts import ToolType, VoiceActionContract
from src.evidence_ledger import EvidenceKind, EvidenceLedger
from src.policy_engine import PolicyEngine
from src.repair import FailureReason, RepairAction, select_repair


class DecisionKind(str, Enum):
    """Top-level outcome of the deterministic validator."""

    RELEASE = "RELEASE"
    REPAIR = "REPAIR"


@dataclass(frozen=True)
class ReleaseDecision:
    """Immutable authorization decision emitted by validate()."""

    decision: DecisionKind
    action_id: str
    tool_name: str
    tool_type: ToolType
    repair_action: Optional[RepairAction] = None
    reason_code: str = "OK_AUTHORIZED"
    detail: str = "All deterministic authorization invariants satisfied."
    violated_reasons: tuple[FailureReason, ...] = ()

    @property
    def is_release(self) -> bool:
        """Return True iff the tool call is authorized for execution."""
        return self.decision == DecisionKind.RELEASE


_DEFAULT_POLICY_ENGINE = PolicyEngine()


def validate(
    contract: VoiceActionContract,
    ledger: EvidenceLedger,
    *,
    policy_engine: Optional[PolicyEngine] = None,
) -> ReleaseDecision:
    """Pure, side-effect-free validation of a VoiceActionContract against an EvidenceLedger.

    Never performs I/O, randomness, or mutation. Returns RELEASE only when every
    applicable identity, freshness, consistency, policy, schema, and confirmation
    invariant holds; otherwise returns exactly one prioritized RepairAction.
    """
    engine = policy_engine or _DEFAULT_POLICY_ENGINE
    rule = engine.resolve(contract.tool_type, contract.tool_name)
    reasons: list[FailureReason] = []

    # 1. Contradiction checks across ledger and contract revision maps.
    if ledger.has_any_contradiction():
        reasons.append(FailureReason.CONTRADICTORY_EVIDENCE)
    else:
        for key, provided_ver in contract.provided_evidence_versions.items():
            entity_ver = contract.entity_revision_map.get(key)
            if entity_ver is not None and entity_ver != provided_ver:
                reasons.append(FailureReason.CONTRADICTORY_EVIDENCE)
                break

    # 2. Caller identity existence, match, and freshness.
    if rule.requires_identity:
        identity_entry = ledger.get_latest("identity")
        if (
            identity_entry is None
            or identity_entry.kind != EvidenceKind.IDENTITY
            or not contract.caller_identity_hash
        ):
            reasons.append(FailureReason.MISSING_IDENTITY)
        else:
            ledger_identity = identity_entry.caller_identity_hash or (
                identity_entry.value if isinstance(identity_entry.value, str) else ""
            )
            if not ledger_identity:
                reasons.append(FailureReason.MISSING_IDENTITY)
            elif ledger_identity != contract.caller_identity_hash:
                reasons.append(FailureReason.IDENTITY_MISMATCH)

            provided_id_ver = contract.provided_evidence_versions.get("identity")
            if provided_id_ver is not None and provided_id_ver != identity_entry.revision:
                reasons.append(FailureReason.STALE_ENTITY_REVISION)

    # 3. Schema validity check.
    if rule.requires_schema_valid and not contract.schema_valid:
        reasons.append(FailureReason.SCHEMA_INVALID)

    # 4. Declarative policy evidence completeness check.
    if engine.missing_policy_evidence(rule, contract):
        reasons.append(FailureReason.INCOMPLETE_POLICY_EVIDENCE)

    # 5. Required evidence keys & entity revision freshness (enforced for ALL tool types).
    for key in contract.required_evidence_keys:
        if key == "identity" and rule.requires_identity:
            continue
        if key == "confirmation" and rule.requires_confirmation:
            continue

        latest = ledger.get_latest(key)
        if latest is None:
            reasons.append(FailureReason.MISSING_REQUIRED_EVIDENCE)
            continue

        provided_ver = contract.provided_evidence_versions.get(key)
        if provided_ver is None:
            reasons.append(FailureReason.MISSING_REQUIRED_EVIDENCE)
        elif provided_ver != latest.revision:
            reasons.append(FailureReason.STALE_ENTITY_REVISION)

    if rule.requires_fresh_revisions:
        for entity_key, claimed_rev in contract.entity_revision_map.items():
            latest = ledger.get_latest(entity_key)
            if latest is None:
                reasons.append(FailureReason.MISSING_REQUIRED_EVIDENCE)
            elif claimed_rev != latest.revision:
                reasons.append(FailureReason.STALE_ENTITY_REVISION)

        for ev_key, provided_ver in contract.provided_evidence_versions.items():
            latest = ledger.get_latest(ev_key)
            if latest is None:
                reasons.append(FailureReason.MISSING_REQUIRED_EVIDENCE)
            elif provided_ver != latest.revision:
                reasons.append(FailureReason.STALE_ENTITY_REVISION)

    # 6. Mutating tool confirmation token existence, binding, and expiry check.
    if rule.requires_confirmation:
        token = contract.confirmation_token
        if not token:
            reasons.append(FailureReason.MISSING_CONFIRMATION)
        elif (
            ledger.is_token_contradicted(token)
            or ledger.is_action_confirmation_contradicted(contract.action_id)
        ):
            reasons.append(FailureReason.CONTRADICTORY_EVIDENCE)
        else:
            token_entries = ledger.get_confirmation_entries(token)
            if not token_entries:
                reasons.append(FailureReason.MISSING_CONFIRMATION)
            else:
                conf_entry = token_entries[-1]
                if conf_entry.confirmed is False:
                    reasons.append(FailureReason.CONFIRMATION_REVOKED)
                elif conf_entry.confirmed is not True:
                    reasons.append(FailureReason.MISSING_CONFIRMATION)
                elif (
                    conf_entry.caller_identity_hash
                    and conf_entry.caller_identity_hash != contract.caller_identity_hash
                ):
                    reasons.append(FailureReason.IDENTITY_MISMATCH)
                elif conf_entry.action_id and conf_entry.action_id != contract.action_id:
                    reasons.append(FailureReason.CONTRADICTORY_EVIDENCE)
                elif (
                    conf_entry.expires_at is None
                    or conf_entry.expires_at < contract.issued_at
                ):
                    reasons.append(FailureReason.CONFIRMATION_EXPIRED)

    if not reasons:
        return ReleaseDecision(
            decision=DecisionKind.RELEASE,
            action_id=contract.action_id,
            tool_name=contract.tool_name,
            tool_type=contract.tool_type,
        )

    directive = select_repair(reasons)
    return ReleaseDecision(
        decision=DecisionKind.REPAIR,
        action_id=contract.action_id,
        tool_name=contract.tool_name,
        tool_type=contract.tool_type,
        repair_action=directive.action,
        reason_code=directive.reason_code.value,
        detail=directive.detail,
        violated_reasons=directive.all_reasons,
    )
