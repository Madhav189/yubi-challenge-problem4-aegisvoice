"""Declarative policy rules engine (no LLM, no side effects)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from src.contracts import ToolType, VoiceActionContract


@dataclass(frozen=True)
class PolicyRule:
    """Declarative authorization policy for a tool type or specific tool."""

    rule_id: str
    tool_type: ToolType
    required_policy_evidence: frozenset[str]
    tool_names: frozenset[str] = frozenset()
    requires_identity: bool = True
    requires_fresh_revisions: bool = True
    requires_schema_valid: bool = True
    requires_confirmation: bool = False


DEFAULT_POLICY_RULES: tuple[PolicyRule, ...] = (
    PolicyRule(
        rule_id="POL_PUBLIC_DEFAULT",
        tool_type=ToolType.PUBLIC,
        required_policy_evidence=frozenset({"schema_verified"}),
        requires_identity=True,
        requires_fresh_revisions=True,
        requires_schema_valid=True,
        requires_confirmation=False,
    ),
    PolicyRule(
        rule_id="POL_PRIVATE_READ_DEFAULT",
        tool_type=ToolType.PRIVATE_READ,
        required_policy_evidence=frozenset({"identity_verified"}),
        requires_identity=True,
        requires_fresh_revisions=True,
        requires_schema_valid=True,
        requires_confirmation=False,
    ),
    PolicyRule(
        rule_id="POL_MUTATING_DEFAULT",
        tool_type=ToolType.MUTATING,
        required_policy_evidence=frozenset({"identity_verified", "risk_checked"}),
        requires_identity=True,
        requires_fresh_revisions=True,
        requires_schema_valid=True,
        requires_confirmation=True,
    ),
    PolicyRule(
        rule_id="POL_MUTATING_HIGH_VALUE_WIRE",
        tool_type=ToolType.MUTATING,
        tool_names=frozenset({"wire_transfer_international"}),
        required_policy_evidence=frozenset(
            {"identity_verified", "risk_checked", "aml_screened"}
        ),
        requires_identity=True,
        requires_fresh_revisions=True,
        requires_schema_valid=True,
        requires_confirmation=True,
    ),
)


class PolicyEngine:
    """Pure, deterministic evaluator of declarative tool authorization rules."""

    def __init__(self, rules: tuple[PolicyRule, ...] = DEFAULT_POLICY_RULES) -> None:
        self._rules = rules
        self._default_by_type: dict[ToolType, PolicyRule] = {}
        self._by_tool: dict[tuple[ToolType, str], PolicyRule] = {}
        for rule in rules:
            if not rule.tool_names:
                self._default_by_type[rule.tool_type] = rule
            else:
                for tool_name in rule.tool_names:
                    self._by_tool[(rule.tool_type, tool_name)] = rule

    @property
    def rules(self) -> tuple[PolicyRule, ...]:
        """Return all configured policy rules."""
        return self._rules

    def resolve(self, tool_type: ToolType, tool_name: str) -> PolicyRule:
        """Resolve the most specific declarative PolicyRule for (tool_type, tool_name)."""
        specific = self._by_tool.get((tool_type, tool_name))
        if specific is not None:
            return specific
        default_rule: Optional[PolicyRule] = self._default_by_type.get(tool_type)
        if default_rule is None:
            raise KeyError(f"No declarative policy rule registered for {tool_type!r}")
        return default_rule

    def missing_policy_evidence(
        self, rule: PolicyRule, contract: VoiceActionContract
    ) -> frozenset[str]:
        """Return the subset of required policy evidence keys absent from the contract."""
        return rule.required_policy_evidence - contract.policy_evidence_set
