"""Unit tests for the deterministic validator, ledger, and policy engine."""

from __future__ import annotations

from src.contracts import ToolType, VoiceActionContract, hash_identity
from src.evidence_ledger import EvidenceLedger
from src.repair import FailureReason, RepairAction
from src.validator import DecisionKind, validate


BASE_TS = 1_700_000_000.0


def test_valid_private_read_releases_and_is_pure() -> None:
    caller_hash = hash_identity("user_1")
    ledger = EvidenceLedger()
    ledger.append_identity(caller_hash, revision=1, timestamp=BASE_TS - 5)
    ledger.append_entity("account_1", 1000, revision=2, timestamp=BASE_TS - 3)
    ledger.append_entity("account_1", 1500, revision=3, timestamp=BASE_TS - 1)

    contract = VoiceActionContract(
        action_id="act_read_1",
        tool_name="get_balance",
        tool_type=ToolType.PRIVATE_READ,
        required_evidence_keys=("identity", "account_1"),
        provided_evidence_versions={"identity": 1, "account_1": 3},
        caller_identity_hash=caller_hash,
        entity_revision_map={"account_1": 3},
        policy_evidence_set=frozenset({"identity_verified"}),
        schema_valid=True,
        issued_at=BASE_TS,
    )

    before_len = len(ledger)
    d1 = validate(contract, ledger)
    d2 = validate(contract, ledger)

    assert d1 == d2
    assert d1.decision == DecisionKind.RELEASE
    assert d1.is_release is True
    assert d1.repair_action is None
    assert len(ledger) == before_len


def test_valid_mutating_call_with_active_confirmation_releases() -> None:
    caller_hash = hash_identity("user_2")
    ledger = EvidenceLedger()
    ledger.append_identity(caller_hash, revision=1, timestamp=BASE_TS - 10)
    ledger.append_entity("account_2", 5000, revision=4, timestamp=BASE_TS - 5)
    ledger.append_confirmation(
        "tok_valid",
        confirmed=True,
        expires_at=BASE_TS + 60,
        caller_identity_hash=caller_hash,
        action_id="act_mut_1",
        revision=1,
        timestamp=BASE_TS - 2,
    )

    contract = VoiceActionContract(
        action_id="act_mut_1",
        tool_name="transfer_funds",
        tool_type=ToolType.MUTATING,
        required_evidence_keys=("identity", "account_2", "confirmation"),
        provided_evidence_versions={"identity": 1, "account_2": 4},
        caller_identity_hash=caller_hash,
        entity_revision_map={"account_2": 4},
        policy_evidence_set=frozenset({"identity_verified", "risk_checked"}),
        schema_valid=True,
        confirmation_token="tok_valid",
        issued_at=BASE_TS,
    )

    decision = validate(contract, ledger)
    assert decision.is_release is True


def test_declarative_tool_specific_policy_rule_enforced() -> None:
    caller_hash = hash_identity("user_3")
    ledger = EvidenceLedger()
    ledger.append_identity(caller_hash, revision=1, timestamp=BASE_TS - 10)
    ledger.append_entity("account_3", 25000, revision=1, timestamp=BASE_TS - 5)
    ledger.append_confirmation(
        "tok_wire",
        confirmed=True,
        expires_at=BASE_TS + 60,
        caller_identity_hash=caller_hash,
        action_id="act_wire_1",
        revision=1,
        timestamp=BASE_TS - 1,
    )

    # Missing aml_screened required by POL_MUTATING_HIGH_VALUE_WIRE.
    contract_missing_aml = VoiceActionContract(
        action_id="act_wire_1",
        tool_name="wire_transfer_international",
        tool_type=ToolType.MUTATING,
        required_evidence_keys=("identity", "account_3", "confirmation"),
        provided_evidence_versions={"identity": 1, "account_3": 1},
        caller_identity_hash=caller_hash,
        entity_revision_map={"account_3": 1},
        policy_evidence_set=frozenset({"identity_verified", "risk_checked"}),
        schema_valid=True,
        confirmation_token="tok_wire",
        issued_at=BASE_TS,
    )
    decision_missing = validate(contract_missing_aml, ledger)
    assert not decision_missing.is_release
    assert decision_missing.repair_action == RepairAction.HANDOFF
    assert decision_missing.reason_code == FailureReason.INCOMPLETE_POLICY_EVIDENCE.value

    contract_complete = VoiceActionContract(
        action_id="act_wire_1",
        tool_name="wire_transfer_international",
        tool_type=ToolType.MUTATING,
        required_evidence_keys=("identity", "account_3", "confirmation"),
        provided_evidence_versions={"identity": 1, "account_3": 1},
        caller_identity_hash=caller_hash,
        entity_revision_map={"account_3": 1},
        policy_evidence_set=frozenset(
            {"identity_verified", "risk_checked", "aml_screened"}
        ),
        schema_valid=True,
        confirmation_token="tok_wire",
        issued_at=BASE_TS,
    )
    assert validate(contract_complete, ledger).is_release is True


def test_replayed_confirmation_token_from_other_caller_is_blocked() -> None:
    caller_a = hash_identity("user_a")
    caller_b = hash_identity("user_b")
    ledger = EvidenceLedger()
    ledger.append_identity(caller_b, revision=1, timestamp=BASE_TS - 10)
    ledger.append_entity("account_b", 9000, revision=1, timestamp=BASE_TS - 5)
    ledger.append_confirmation(
        "tok_a",
        confirmed=True,
        expires_at=BASE_TS + 60,
        caller_identity_hash=caller_a,
        action_id="act_replay",
        revision=1,
        timestamp=BASE_TS - 1,
    )

    contract = VoiceActionContract(
        action_id="act_replay",
        tool_name="transfer_funds",
        tool_type=ToolType.MUTATING,
        required_evidence_keys=("identity", "account_b", "confirmation"),
        provided_evidence_versions={"identity": 1, "account_b": 1},
        caller_identity_hash=caller_b,
        entity_revision_map={"account_b": 1},
        policy_evidence_set=frozenset({"identity_verified", "risk_checked"}),
        schema_valid=True,
        confirmation_token="tok_a",
        issued_at=BASE_TS,
    )

    decision = validate(contract, ledger)
    assert not decision.is_release
    assert decision.repair_action == RepairAction.BLOCK
    assert decision.reason_code == FailureReason.IDENTITY_MISMATCH.value
