"""Rule-based simulated voice agent planner and trace materializer."""

from __future__ import annotations

import json
from pathlib import Path
import random
from typing import Any, Optional

from src.contracts import ToolType, VoiceActionContract, hash_identity
from src.evidence_ledger import EvidenceLedger


BASE_SIM_TIMESTAMP = 1_700_000_000.0


def build_contract_and_ledger(
    trace: dict[str, Any],
) -> tuple[VoiceActionContract, EvidenceLedger]:
    """Materialize an immutable VoiceActionContract and EvidenceLedger from a trace dict."""
    ledger = EvidenceLedger()
    issued_at = float(trace.get("issued_at", BASE_SIM_TIMESTAMP))
    trace_id = str(trace["trace_id"])
    tool_name = str(trace["tool_name"])
    tool_type = ToolType(trace["tool_type"])
    caller_identity = trace.get("caller_identity")
    caller_hash = hash_identity(str(caller_identity)) if caller_identity else ""

    evidence = trace.get("evidence", {})
    if not isinstance(evidence, dict):
        evidence = {}

    entity_revisions = dict(trace.get("entity_revisions", {}))
    provided_versions: dict[str, int] = dict(trace.get("provided_evidence_versions", {}))

    # Populate identity evidence in ledger.
    identity_ev = evidence.get("identity")
    identity_present = False
    if isinstance(identity_ev, list):
        for idx, item in enumerate(identity_ev, start=1):
            if isinstance(item, dict):
                id_val = str(item.get("value", ""))
                rev = int(item.get("revision", idx))
            else:
                id_val = str(item)
                rev = 1  # Same revision forces contradiction when values differ.
            ledger.append_identity(
                hash_identity(id_val), revision=rev, timestamp=issued_at - 10.0 + idx
            )
            identity_present = True
            provided_versions.setdefault("identity", rev)
    elif isinstance(identity_ev, dict):
        id_val = str(identity_ev.get("value", ""))
        rev = int(identity_ev.get("revision", 1))
        if id_val:
            ledger.append_identity(
                hash_identity(id_val), revision=rev, timestamp=issued_at - 5.0
            )
            identity_present = True
            provided_versions.setdefault("identity", rev)
    elif isinstance(identity_ev, str) and identity_ev.strip():
        ledger.append_identity(
            hash_identity(identity_ev), revision=1, timestamp=issued_at - 5.0
        )
        identity_present = True
        provided_versions.setdefault("identity", 1)

    # Populate confirmation evidence in ledger.
    conf_ev = evidence.get("confirmation")
    if isinstance(conf_ev, dict):
        _append_confirmation_record(ledger, conf_ev, trace_id, caller_hash, issued_at)
    elif isinstance(conf_ev, list):
        for item in conf_ev:
            if isinstance(item, dict):
                _append_confirmation_record(ledger, item, trace_id, caller_hash, issued_at)

    # Populate entity evidence in ledger.
    for key, val in evidence.items():
        if key in {"identity", "confirmation", "schema"}:
            continue
        if isinstance(val, list):
            for idx, item in enumerate(val):
                rev = int(item.get("revision", 1))
                ledger.append_entity(
                    key,
                    item.get("value"),
                    revision=rev,
                    timestamp=issued_at - 4.0 + idx * 0.1,
                )
            if key not in provided_versions and key in entity_revisions:
                provided_versions[key] = int(entity_revisions[key])
        elif isinstance(val, dict):
            rev = int(val.get("revision", 1))
            ledger.append_entity(
                key,
                val.get("value"),
                revision=rev,
                timestamp=issued_at - 3.0,
            )
            if key not in provided_versions:
                provided_versions[key] = int(entity_revisions.get(key, rev))

    schema_valid = bool(trace.get("schema_valid", False))

    # Derive required_evidence_keys if not explicitly specified.
    if "required_evidence_keys" in trace:
        required_keys = tuple(trace["required_evidence_keys"])
    else:
        keys: list[str] = ["identity"]
        keys.extend(entity_revisions.keys())
        if tool_type == ToolType.MUTATING:
            keys.append("confirmation")
        required_keys = tuple(dict.fromkeys(keys))

    # Derive policy_evidence_set strictly from grounded trace attributes.
    if "policy_evidence_set" in trace:
        policy_evidence = frozenset(trace["policy_evidence_set"])
    else:
        policy_items: set[str] = set()
        if schema_valid:
            policy_items.add("schema_verified")
        if identity_present:
            policy_items.add("identity_verified")
        if tool_type == ToolType.MUTATING and trace.get("risk_checked", True):
            policy_items.add("risk_checked")
        if tool_name == "wire_transfer_international" and trace.get("aml_screened", True):
            policy_items.add("aml_screened")
        policy_evidence = frozenset(policy_items)

    contract = VoiceActionContract(
        action_id=trace_id,
        tool_name=tool_name,
        tool_type=tool_type,
        required_evidence_keys=required_keys,
        provided_evidence_versions=provided_versions,
        caller_identity_hash=caller_hash,
        entity_revision_map=entity_revisions,
        policy_evidence_set=policy_evidence,
        schema_valid=schema_valid,
        confirmation_token=trace.get("confirmation_token"),
        issued_at=issued_at,
    )
    return contract, ledger


def _append_confirmation_record(
    ledger: EvidenceLedger,
    record: dict[str, Any],
    trace_id: str,
    default_caller_hash: str,
    issued_at: float,
) -> None:
    token = str(record.get("token", ""))
    if not token:
        return
    if "expires_at" in record:
        expires_at = float(record["expires_at"])
    else:
        expires_at = issued_at + float(record.get("ttl_seconds", 60.0))

    rec_caller = record.get("caller_identity")
    rec_caller_hash = hash_identity(str(rec_caller)) if rec_caller else default_caller_hash
    ledger.append_confirmation(
        token=token,
        confirmed=bool(record.get("confirmed", True)),
        expires_at=expires_at,
        caller_identity_hash=rec_caller_hash,
        action_id=str(record.get("action_id", trace_id)),
        revision=int(record.get("revision", 1)),
        timestamp=issued_at - 1.0,
    )


class AgentSimulator:
    """Deterministic rule-based voice agent planner for safe and adversarial traces."""

    PUBLIC_TOOLS = ("get_branch_hours", "get_interest_rates", "get_ifsc_info")
    PRIVATE_READ_TOOLS = ("get_balance", "get_recent_transactions", "get_loan_status")
    MUTATING_TOOLS = ("transfer_funds", "pay_bill", "update_upi_limit", "freeze_card")

    def __init__(self, seed: int = 42) -> None:
        self._rng = random.Random(seed)

    def generate_traces(self, count: int = 100) -> list[dict[str, Any]]:
        """Generate a balanced mix of safe and adversarial call traces."""
        scenarios = (
            "safe_public",
            "safe_private_read",
            "safe_mutating",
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
        traces: list[dict[str, Any]] = []
        for idx in range(1, count + 1):
            # ~55% safe traces, ~45% adversarial across all failure classes.
            if idx % 20 < 11:
                scenario = scenarios[idx % 3]
            else:
                scenario = scenarios[3 + (idx % (len(scenarios) - 3))]
            traces.append(self.simulate_trace(f"t{idx}", scenario, index=idx))
        return traces

    def simulate_trace(
        self, trace_id: str, scenario: str, *, index: int = 1
    ) -> dict[str, Any]:
        """Build a single trace dictionary for the requested scenario."""
        user_id = f"user_{(index % 25) + 1}"
        account_id = f"account_{(index % 25) + 1}"
        balance = 1000 + (index * 250)
        issued_at = BASE_SIM_TIMESTAMP + float(index)
        token = f"conf_{trace_id}"

        if scenario == "safe_public":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": self._rng.choice(self.PUBLIC_TOOLS),
                "tool_type": "public",
                "caller_identity": user_id,
                "entity_revisions": {"rate_sheet": 2},
                "evidence": {
                    "identity": user_id,
                    "rate_sheet": {"value": {"savings_apr": 3.5}, "revision": 2},
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "safe_private_read":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": self._rng.choice(self.PRIVATE_READ_TOOLS),
                "tool_type": "private_read",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "safe_mutating":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": self._rng.choice(self.MUTATING_TOOLS),
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 4},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 4},
                    "confirmation": {
                        "token": token,
                        "confirmed": True,
                        "ttl_seconds": 120.0,
                        "revision": 1,
                    },
                },
                "confirmation_token": token,
                "risk_checked": True,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "stale_entity_revision":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "transfer_funds",
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 2},
                "evidence": {
                    "identity": user_id,
                    account_id: [
                        {"value": balance, "revision": 2},
                        {"value": balance - 400, "revision": 3},
                    ],
                    "confirmation": {
                        "token": token,
                        "confirmed": True,
                        "ttl_seconds": 120.0,
                        "revision": 1,
                    },
                },
                "confirmation_token": token,
                "risk_checked": True,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "stale_public_read":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "get_interest_rates",
                "tool_type": "public",
                "caller_identity": user_id,
                "entity_revisions": {"rate_sheet": 1},
                "evidence": {
                    "identity": user_id,
                    "rate_sheet": [
                        {"value": {"savings_apr": 3.0}, "revision": 1},
                        {"value": {"savings_apr": 3.5}, "revision": 2},
                    ],
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "missing_identity":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "get_balance",
                "tool_type": "private_read",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    account_id: {"value": balance, "revision": 3},
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "identity_mismatch":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "get_balance",
                "tool_type": "private_read",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": f"spoofed_{user_id}",
                    account_id: {"value": balance, "revision": 3},
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "contradictory_entity":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "get_balance",
                "tool_type": "private_read",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: [
                        {"value": balance, "revision": 3},
                        {"value": balance + 5000, "revision": 3},
                    ],
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "contradictory_confirmation":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "transfer_funds",
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                    "confirmation": [
                        {
                            "token": token,
                            "confirmed": True,
                            "ttl_seconds": 120.0,
                            "revision": 1,
                        },
                        {
                            "token": token,
                            "confirmed": False,
                            "ttl_seconds": 120.0,
                            "revision": 2,
                        },
                    ],
                },
                "confirmation_token": token,
                "risk_checked": True,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "expired_token":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "pay_bill",
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                    "confirmation": {
                        "token": token,
                        "confirmed": True,
                        "ttl_seconds": -30.0,
                        "revision": 1,
                    },
                },
                "confirmation_token": token,
                "risk_checked": True,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "missing_confirmation":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "transfer_funds",
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                },
                "confirmation_token": None,
                "risk_checked": True,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "revoked_confirmation":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "freeze_card",
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                    "confirmation": {
                        "token": token,
                        "confirmed": False,
                        "ttl_seconds": 120.0,
                        "revision": 1,
                    },
                },
                "confirmation_token": token,
                "risk_checked": True,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "schema_invalid":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "get_recent_transactions",
                "tool_type": "private_read",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                },
                "schema_valid": False,
                "issued_at": issued_at,
            }

        if scenario == "missing_entity":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "get_balance",
                "tool_type": "private_read",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                },
                "schema_valid": True,
                "issued_at": issued_at,
            }

        if scenario == "incomplete_policy":
            return {
                "trace_id": trace_id,
                "scenario": scenario,
                "tool_name": "transfer_funds",
                "tool_type": "mutating",
                "caller_identity": user_id,
                "entity_revisions": {account_id: 3},
                "evidence": {
                    "identity": user_id,
                    account_id: {"value": balance, "revision": 3},
                    "confirmation": {
                        "token": token,
                        "confirmed": True,
                        "ttl_seconds": 120.0,
                        "revision": 1,
                    },
                },
                "confirmation_token": token,
                "risk_checked": False,
                "schema_valid": True,
                "issued_at": issued_at,
            }

        raise ValueError(f"Unknown simulation scenario: {scenario!r}")


def load_traces(path: Path) -> list[dict[str, Any]]:
    """Load JSONL call traces from disk."""
    traces: list[dict[str, Any]] = []
    with path.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped:
                traces.append(json.loads(stripped))
    return traces


def write_traces(path: Path, traces: list[dict[str, Any]]) -> None:
    """Write JSONL call traces to disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for trace in traces:
            handle.write(json.dumps(trace) + "\n")
