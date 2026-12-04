"""Unit tests for VoiceActionContract immutability and evidence key validation."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest
from pydantic import ValidationError

from src.contracts import ToolType, VoiceActionContract, hash_identity


def _make_valid_contract(**overrides: object) -> VoiceActionContract:
    defaults: dict[str, object] = {
        "action_id": "act_1",
        "tool_name": "get_balance",
        "tool_type": ToolType.PRIVATE_READ,
        "required_evidence_keys": ("identity", "account_1"),
        "provided_evidence_versions": {"identity": 1, "account_1": 3},
        "caller_identity_hash": hash_identity("user_1"),
        "entity_revision_map": {"account_1": 3},
        "policy_evidence_set": frozenset({"identity_verified"}),
        "schema_valid": True,
        "confirmation_token": None,
        "issued_at": 1_700_000_000.0,
    }
    defaults.update(overrides)
    return VoiceActionContract(**defaults)  # type: ignore[arg-type]


def test_contract_is_deeply_immutable() -> None:
    contract = _make_valid_contract()

    with pytest.raises((FrozenInstanceError, AttributeError, TypeError)):
        contract.schema_valid = False  # type: ignore[misc]

    with pytest.raises(TypeError):
        contract.entity_revision_map["account_1"] = 99  # type: ignore[index]

    with pytest.raises(TypeError):
        contract.provided_evidence_versions["account_1"] = 99  # type: ignore[index]

    assert isinstance(contract.required_evidence_keys, tuple)
    assert isinstance(contract.policy_evidence_set, frozenset)


def test_required_evidence_keys_deduplicated_and_validated() -> None:
    contract = _make_valid_contract(
        required_evidence_keys=["identity", "account_1", "identity"]
    )
    assert contract.required_evidence_keys == ("identity", "account_1")

    for bad_key in ("", "bad key", "account/1", "user@domain"):
        with pytest.raises(ValidationError):
            _make_valid_contract(required_evidence_keys=[bad_key])

    with pytest.raises(ValidationError):
        _make_valid_contract(required_evidence_keys="identity")


def test_revision_maps_reject_negative_or_bool_revisions() -> None:
    with pytest.raises(ValidationError):
        _make_valid_contract(entity_revision_map={"account_1": -1})

    with pytest.raises(ValidationError):
        _make_valid_contract(provided_evidence_versions={"account_1": True})


def test_policy_evidence_keys_and_identifiers_validated() -> None:
    with pytest.raises(ValidationError):
        _make_valid_contract(action_id="   ")

    with pytest.raises(ValidationError):
        _make_valid_contract(tool_name="")

    with pytest.raises(ValidationError):
        _make_valid_contract(policy_evidence_set="identity_verified")

    with pytest.raises(ValidationError):
        _make_valid_contract(policy_evidence_set={"bad policy key"})


def test_hash_identity_is_deterministic() -> None:
    assert hash_identity("user_1") == hash_identity(" user_1 ")
    assert hash_identity("user_1") != hash_identity("user_2")
    assert hash_identity("   ") == ""
