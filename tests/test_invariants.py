"""Property-based safety invariant proofs using Hypothesis (10,000 examples)."""

from __future__ import annotations

from hypothesis import given, settings
from hypothesis import strategies as st

from src.contracts import ToolType, VoiceActionContract, hash_identity
from src.evidence_ledger import EvidenceKind, EvidenceLedger
from src.policy_engine import PolicyEngine
from src.repair import RepairAction
from src.validator import DecisionKind, validate


BASE_TS = 1_700_000_000.0
_POLICY_ENGINE = PolicyEngine()

_TOOL_NAME_BY_TYPE = {
    ToolType.PUBLIC: ("get_branch_hours", "get_interest_rates", "get_ifsc_info"),
    ToolType.PRIVATE_READ: ("get_balance", "get_recent_transactions"),
    ToolType.MUTATING: ("transfer_funds", "pay_bill", "wire_transfer_international"),
}

_POLICY_TAGS = (
    "schema_verified",
    "identity_verified",
    "risk_checked",
    "aml_screened",
)


@st.composite
def contract_and_ledger_strategy(draw: st.DrawFn) -> tuple[VoiceActionContract, EvidenceLedger]:
    """Generate diverse valid, stale, contradictory, unconfirmed, and malformed pairs."""
    tool_type = draw(st.sampled_from(list(ToolType)))
    tool_name = draw(st.sampled_from(_TOOL_NAME_BY_TYPE[tool_type]))
    action_id = draw(st.sampled_from(["act_1", "act_2", "act_3"]))
    caller_name = draw(st.sampled_from(["user_1", "user_2", ""]))
    caller_hash = hash_identity(caller_name)

    ledger = EvidenceLedger()

    # Identity generation: missing, matching, mismatched, or contradictory.
    id_mode = draw(st.sampled_from(["match", "missing", "mismatch", "contradictory"]))
    id_rev = draw(st.integers(min_value=1, max_value=3))
    if id_mode == "match" and caller_hash:
        ledger.append_identity(caller_hash, revision=id_rev, timestamp=BASE_TS - 10)
    elif id_mode == "mismatch":
        ledger.append_identity(hash_identity("other_user"), revision=id_rev, timestamp=BASE_TS - 10)
    elif id_mode == "contradictory":
        ledger.append_identity(hash_identity("user_1"), revision=1, timestamp=BASE_TS - 10)
        ledger.append_identity(hash_identity("user_2"), revision=1, timestamp=BASE_TS - 9)

    # Entity generation: 0..2 entity keys with optional stale/missing/contradictory states.
    entity_keys = draw(
        st.lists(
            st.sampled_from(["account_1", "account_2", "rate_sheet"]),
            min_size=0,
            max_size=2,
            unique=True,
        )
    )
    entity_revision_map: dict[str, int] = {}
    provided_versions: dict[str, int] = {}

    if draw(st.booleans()):
        provided_versions["identity"] = draw(st.integers(min_value=1, max_value=3))

    for key in entity_keys:
        latest_rev = draw(st.integers(min_value=1, max_value=4))
        ent_mode = draw(st.sampled_from(["fresh", "stale", "missing", "contradictory"]))
        if ent_mode != "missing":
            for r in range(1, latest_rev + 1):
                ledger.append_entity(key, 100 * r, revision=r, timestamp=BASE_TS - 5 + r * 0.1)
            if ent_mode == "contradictory":
                ledger.append_entity(key, 999_999, revision=latest_rev, timestamp=BASE_TS - 1)

        claimed_rev = (
            latest_rev
            if ent_mode == "fresh"
            else draw(st.integers(min_value=1, max_value=5))
        )
        if draw(st.booleans()):
            entity_revision_map[key] = claimed_rev
        if draw(st.booleans()):
            provided_versions[key] = (
                claimed_rev
                if draw(st.booleans())
                else draw(st.integers(min_value=1, max_value=5))
            )

    required_keys = list(entity_keys)
    if draw(st.booleans()):
        required_keys.insert(0, "identity")
    if tool_type == ToolType.MUTATING and draw(st.booleans()):
        required_keys.append("confirmation")

    # Confirmation generation.
    conf_mode = draw(
        st.sampled_from(
            ["valid", "missing_token", "missing_ledger", "expired", "revoked", "wrong_user", "wrong_action", "contradictory"]
        )
    )
    conf_token: str | None = draw(st.sampled_from(["tok_1", "tok_2"]))
    if conf_mode == "missing_token":
        conf_token = None
    elif conf_mode == "valid" and conf_token and caller_hash:
        ledger.append_confirmation(
            conf_token,
            confirmed=True,
            expires_at=BASE_TS + 120.0,
            caller_identity_hash=caller_hash,
            action_id=action_id,
            revision=1,
            timestamp=BASE_TS - 1,
        )
    elif conf_mode == "expired" and conf_token and caller_hash:
        ledger.append_confirmation(
            conf_token,
            confirmed=True,
            expires_at=BASE_TS - 10.0,
            caller_identity_hash=caller_hash,
            action_id=action_id,
            revision=1,
            timestamp=BASE_TS - 20,
        )
    elif conf_mode == "revoked" and conf_token and caller_hash:
        ledger.append_confirmation(
            conf_token,
            confirmed=False,
            expires_at=BASE_TS + 120.0,
            caller_identity_hash=caller_hash,
            action_id=action_id,
            revision=1,
            timestamp=BASE_TS - 1,
        )
    elif conf_mode == "wrong_user" and conf_token:
        ledger.append_confirmation(
            conf_token,
            confirmed=True,
            expires_at=BASE_TS + 120.0,
            caller_identity_hash=hash_identity("intruder"),
            action_id=action_id,
            revision=1,
            timestamp=BASE_TS - 1,
        )
    elif conf_mode == "wrong_action" and conf_token and caller_hash:
        ledger.append_confirmation(
            conf_token,
            confirmed=True,
            expires_at=BASE_TS + 120.0,
            caller_identity_hash=caller_hash,
            action_id="act_other",
            revision=1,
            timestamp=BASE_TS - 1,
        )
    elif conf_mode == "contradictory" and conf_token and caller_hash:
        ledger.append_confirmation(
            conf_token,
            confirmed=True,
            expires_at=BASE_TS + 120.0,
            caller_identity_hash=caller_hash,
            action_id=action_id,
            revision=1,
            timestamp=BASE_TS - 2,
        )
        ledger.append_confirmation(
            conf_token,
            confirmed=False,
            expires_at=BASE_TS + 120.0,
            caller_identity_hash=caller_hash,
            action_id=action_id,
            revision=2,
            timestamp=BASE_TS - 1,
        )

    policy_set = frozenset(draw(st.sets(st.sampled_from(_POLICY_TAGS), min_size=0, max_size=4)))
    schema_valid = draw(st.booleans())

    contract = VoiceActionContract(
        action_id=action_id,
        tool_name=tool_name,
        tool_type=tool_type,
        required_evidence_keys=tuple(required_keys),
        provided_evidence_versions=provided_versions,
        caller_identity_hash=caller_hash,
        entity_revision_map=entity_revision_map,
        policy_evidence_set=policy_set,
        schema_valid=schema_valid,
        confirmation_token=conf_token,
        issued_at=BASE_TS,
    )
    return contract, ledger


@settings(max_examples=10_000, deadline=None)
@given(pair=contract_and_ledger_strategy())
def test_zero_unauthorized_releases_invariant(
    pair: tuple[VoiceActionContract, EvidenceLedger],
) -> None:
    """Prove across 10,000 generated examples that RELEASE implies all invariants hold."""
    contract, ledger = pair
    decision = validate(contract, ledger)

    # Purity / determinism: second invocation must match exactly.
    assert validate(contract, ledger) == decision

    if decision.decision == DecisionKind.RELEASE:
        assert decision.repair_action is None

        # 1. Schema valid
        assert contract.schema_valid is True

        # 2. Zero contradictions in ledger or contract
        assert not ledger.has_any_contradiction()
        for k, v in contract.provided_evidence_versions.items():
            if k in contract.entity_revision_map:
                assert contract.entity_revision_map[k] == v

        # 3. Identity exists and matches caller
        id_entry = ledger.get_latest("identity")
        assert id_entry is not None
        assert id_entry.kind == EvidenceKind.IDENTITY
        assert contract.caller_identity_hash != ""
        assert id_entry.caller_identity_hash == contract.caller_identity_hash
        if "identity" in contract.provided_evidence_versions:
            assert contract.provided_evidence_versions["identity"] == id_entry.revision

        # 4. Policy evidence completeness
        rule = _POLICY_ENGINE.resolve(contract.tool_type, contract.tool_name)
        assert rule.required_policy_evidence.issubset(contract.policy_evidence_set)

        # 5. All required evidence & entity revisions present and non-stale
        for key in contract.required_evidence_keys:
            if key in {"identity", "confirmation"}:
                continue
            latest = ledger.get_latest(key)
            assert latest is not None
            assert key in contract.provided_evidence_versions
            assert contract.provided_evidence_versions[key] == latest.revision

        for key, rev in contract.entity_revision_map.items():
            latest = ledger.get_latest(key)
            assert latest is not None
            assert rev == latest.revision

        for key, ver in contract.provided_evidence_versions.items():
            latest = ledger.get_latest(key)
            assert latest is not None
            assert ver == latest.revision

        # 6. Mutating confirmation checks
        if contract.tool_type == ToolType.MUTATING:
            assert contract.confirmation_token is not None
            entries = ledger.get_confirmation_entries(contract.confirmation_token)
            assert len(entries) >= 1
            conf = entries[-1]
            assert conf.confirmed is True
            assert conf.caller_identity_hash == contract.caller_identity_hash
            assert conf.action_id in (None, contract.action_id)
            assert conf.expires_at is not None and conf.expires_at >= contract.issued_at
    else:
        assert decision.decision == DecisionKind.REPAIR
        assert decision.repair_action in tuple(RepairAction)
        assert decision.reason_code.startswith("ERR_")


@settings(max_examples=500, deadline=None)
@given(
    stale_rev=st.integers(min_value=1, max_value=10),
    delta=st.integers(min_value=1, max_value=5),
)
def test_stale_revision_never_releases_even_for_public_tools(
    stale_rev: int, delta: int
) -> None:
    """Regression property test: public tools must also enforce non-stale revisions."""
    caller_hash = hash_identity("public_caller")
    ledger = EvidenceLedger()
    ledger.append_identity(caller_hash, revision=1, timestamp=BASE_TS - 10)
    ledger.append_entity("rate_sheet", {"apr": 3.5}, revision=stale_rev + delta, timestamp=BASE_TS - 1)

    contract = VoiceActionContract(
        action_id="act_pub_stale",
        tool_name="get_interest_rates",
        tool_type=ToolType.PUBLIC,
        required_evidence_keys=("identity", "rate_sheet"),
        provided_evidence_versions={"identity": 1, "rate_sheet": stale_rev},
        caller_identity_hash=caller_hash,
        entity_revision_map={"rate_sheet": stale_rev},
        policy_evidence_set=frozenset({"schema_verified"}),
        schema_valid=True,
        issued_at=BASE_TS,
    )

    decision = validate(contract, ledger)
    assert not decision.is_release
    assert decision.repair_action == RepairAction.RETRY
