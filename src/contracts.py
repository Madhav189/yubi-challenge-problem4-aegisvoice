"""Immutable contract definitions for AegisVoice tool authorization."""

from __future__ import annotations

from enum import Enum
import hashlib
import re
import time
from types import MappingProxyType
from typing import Mapping, Optional

from pydantic import ConfigDict, Field, field_validator
from pydantic.dataclasses import dataclass as pydantic_dataclass


_KEY_PATTERN = re.compile(r"^[a-zA-Z0-9_.:-]+$")


class ToolType(str, Enum):
    """Classification of voice agent tool privilege levels."""

    PUBLIC = "public"
    PRIVATE_READ = "private_read"
    MUTATING = "mutating"


def hash_identity(caller_identity: str) -> str:
    """Return a deterministic SHA-256 hex digest for a caller identity."""
    if not caller_identity or not caller_identity.strip():
        return ""
    return hashlib.sha256(caller_identity.strip().encode("utf-8")).hexdigest()


def _validate_evidence_key(key: str) -> str:
    if not isinstance(key, str) or not key or not _KEY_PATTERN.match(key):
        raise ValueError(
            f"Invalid evidence key {key!r}: must match {_KEY_PATTERN.pattern}"
        )
    return key


@pydantic_dataclass(frozen=True, config=ConfigDict(arbitrary_types_allowed=True))
class VoiceActionContract:
    """Immutable per-call authorization contract built from planner output."""

    action_id: str
    tool_name: str
    tool_type: ToolType
    required_evidence_keys: tuple[str, ...]
    provided_evidence_versions: Mapping[str, int]
    caller_identity_hash: str
    entity_revision_map: Mapping[str, int]
    policy_evidence_set: frozenset[str]
    schema_valid: bool
    confirmation_token: Optional[str] = None
    issued_at: float = Field(default_factory=time.time)

    @field_validator("action_id", "tool_name")
    @classmethod
    def _validate_non_empty_str(cls, value: str) -> str:
        if not isinstance(value, str) or not value.strip():
            raise ValueError("action_id and tool_name must be non-empty strings")
        return value.strip()

    @field_validator("required_evidence_keys", mode="before")
    @classmethod
    def _validate_required_keys(cls, value: object) -> tuple[str, ...]:
        if isinstance(value, str):
            raise ValueError("required_evidence_keys must be a sequence, not str")
        items = tuple(_validate_evidence_key(k) for k in value)  # type: ignore[union-attr]
        # Preserve deterministic ordering while removing duplicates.
        return tuple(dict.fromkeys(items))

    @field_validator("provided_evidence_versions", "entity_revision_map", mode="before")
    @classmethod
    def _validate_revision_map(cls, value: object) -> dict[str, int]:
        if not isinstance(value, Mapping):
            raise ValueError("Revision map must be a mapping")
        cleaned: dict[str, int] = {}
        for k, v in value.items():
            key = _validate_evidence_key(k)
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise ValueError(f"Revision for {key!r} must be a non-negative int, got {v!r}")
            cleaned[key] = v
        return cleaned

    @field_validator("provided_evidence_versions", "entity_revision_map", mode="after")
    @classmethod
    def _freeze_revision_map(cls, value: Mapping[str, int]) -> Mapping[str, int]:
        return MappingProxyType(dict(value))

    @field_validator("policy_evidence_set", mode="before")
    @classmethod
    def _freeze_policy_set(cls, value: object) -> frozenset[str]:
        if isinstance(value, str):
            raise ValueError("policy_evidence_set must be a collection of keys, not str")
        return frozenset(_validate_evidence_key(k) for k in value)  # type: ignore[union-attr]

    @field_validator("caller_identity_hash")
    @classmethod
    def _validate_caller_hash(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("caller_identity_hash must be a string")
        return value.strip()

    @field_validator("confirmation_token")
    @classmethod
    def _validate_confirmation_token(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        stripped = value.strip()
        return stripped if stripped else None
