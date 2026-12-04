"""Append-only, immutable, timestamped evidence ledger for AegisVoice."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import time
from typing import Any, Optional


class EvidenceKind(str, Enum):
    """Supported categories of evidence stored in the ledger."""

    IDENTITY = "identity"
    ENTITY = "entity"
    CONFIRMATION = "confirmation"
    SCHEMA = "schema"
    POLICY = "policy"


@dataclass(frozen=True)
class EvidenceEntry:
    """Single immutable, timestamped evidence record."""

    sequence_id: int
    kind: EvidenceKind
    key: str
    value: Any
    revision: int
    timestamp: float
    caller_identity_hash: Optional[str] = None
    token: Optional[str] = None
    confirmed: Optional[bool] = None
    expires_at: Optional[float] = None
    action_id: Optional[str] = None


class EvidenceLedger:
    """Append-only evidence store with O(1) freshness and contradiction lookups.

    Entries cannot be modified, deleted, or overwritten once appended.
    """

    def __init__(self) -> None:
        self._entries: list[EvidenceEntry] = []
        self._by_key: dict[str, list[EvidenceEntry]] = {}
        self._latest_by_key: dict[str, EvidenceEntry] = {}
        self._contradicted_keys: set[str] = set()
        self._identity_hashes: set[str] = set()
        self._confirmations_by_token: dict[str, list[EvidenceEntry]] = {}
        self._confirmations_by_action: dict[str, list[EvidenceEntry]] = {}
        self._contradicted_tokens: set[str] = set()
        self._contradicted_actions: set[str] = set()

    @property
    def entries(self) -> tuple[EvidenceEntry, ...]:
        """Return an immutable snapshot of all ledger entries."""
        return tuple(self._entries)

    def __len__(self) -> int:
        return len(self._entries)

    def append(
        self,
        kind: EvidenceKind,
        key: str,
        value: Any,
        revision: int = 1,
        *,
        timestamp: Optional[float] = None,
        caller_identity_hash: Optional[str] = None,
        token: Optional[str] = None,
        confirmed: Optional[bool] = None,
        expires_at: Optional[float] = None,
        action_id: Optional[str] = None,
    ) -> EvidenceEntry:
        """Append a new immutable evidence entry and update integrity indices."""
        if not key or not isinstance(key, str):
            raise ValueError("Evidence key must be a non-empty string")
        if isinstance(revision, bool) or not isinstance(revision, int) or revision < 0:
            raise ValueError(f"Revision must be a non-negative integer, got {revision!r}")

        entry = EvidenceEntry(
            sequence_id=len(self._entries),
            kind=kind,
            key=key,
            value=value,
            revision=revision,
            timestamp=time.time() if timestamp is None else float(timestamp),
            caller_identity_hash=caller_identity_hash,
            token=token,
            confirmed=confirmed,
            expires_at=expires_at,
            action_id=action_id,
        )

        self._detect_contradictions_on_append(entry)
        self._entries.append(entry)
        self._by_key.setdefault(key, []).append(entry)

        prev_latest = self._latest_by_key.get(key)
        if prev_latest is None or entry.revision >= prev_latest.revision:
            self._latest_by_key[key] = entry

        return entry

    def _detect_contradictions_on_append(self, entry: EvidenceEntry) -> None:
        existing_entries = self._by_key.get(entry.key, [])

        for prev in existing_entries:
            # Same key + same revision with differing payload is a direct contradiction.
            if prev.revision == entry.revision and (
                prev.kind != entry.kind
                or prev.value != entry.value
                or prev.caller_identity_hash != entry.caller_identity_hash
                or prev.token != entry.token
                or prev.confirmed != entry.confirmed
                or prev.expires_at != entry.expires_at
                or prev.action_id != entry.action_id
            ):
                self._contradicted_keys.add(entry.key)

        prev_latest = self._latest_by_key.get(entry.key)
        if prev_latest is not None and entry.revision < prev_latest.revision:
            # Non-monotonic revision appended out of order indicates tampering/conflict.
            self._contradicted_keys.add(entry.key)

        if entry.kind == EvidenceKind.IDENTITY:
            identity_val = entry.caller_identity_hash or (
                entry.value if isinstance(entry.value, str) else ""
            )
            if identity_val:
                self._identity_hashes.add(identity_val)
            if len(self._identity_hashes) > 1:
                self._contradicted_keys.add("identity")
                self._contradicted_keys.add(entry.key)

        if entry.kind == EvidenceKind.CONFIRMATION:
            for prev in existing_entries:
                if prev.kind == EvidenceKind.CONFIRMATION and prev.confirmed != entry.confirmed:
                    self._contradicted_keys.add(entry.key)
                    self._contradicted_keys.add("confirmation")

            if entry.token:
                token_entries = self._confirmations_by_token.setdefault(entry.token, [])
                for prev in token_entries:
                    if (
                        prev.confirmed != entry.confirmed
                        or prev.caller_identity_hash != entry.caller_identity_hash
                        or prev.action_id != entry.action_id
                        or prev.expires_at != entry.expires_at
                    ):
                        self._contradicted_tokens.add(entry.token)
                        self._contradicted_keys.add(entry.key)
                token_entries.append(entry)

            if entry.action_id:
                action_entries = self._confirmations_by_action.setdefault(entry.action_id, [])
                for prev in action_entries:
                    if prev.confirmed != entry.confirmed or (
                        prev.token != entry.token and prev.revision == entry.revision
                    ):
                        self._contradicted_actions.add(entry.action_id)
                        self._contradicted_keys.add(entry.key)
                action_entries.append(entry)

    def append_identity(
        self,
        caller_identity_hash: str,
        *,
        revision: int = 1,
        key: str = "identity",
        timestamp: Optional[float] = None,
    ) -> EvidenceEntry:
        """Convenience helper to append caller identity evidence."""
        return self.append(
            kind=EvidenceKind.IDENTITY,
            key=key,
            value=caller_identity_hash,
            revision=revision,
            timestamp=timestamp,
            caller_identity_hash=caller_identity_hash,
        )

    def append_entity(
        self,
        key: str,
        value: Any,
        *,
        revision: int = 1,
        timestamp: Optional[float] = None,
    ) -> EvidenceEntry:
        """Convenience helper to append a versioned entity value."""
        return self.append(
            kind=EvidenceKind.ENTITY,
            key=key,
            value=value,
            revision=revision,
            timestamp=timestamp,
        )

    def append_confirmation(
        self,
        token: str,
        *,
        confirmed: bool = True,
        expires_at: float,
        caller_identity_hash: Optional[str] = None,
        action_id: Optional[str] = None,
        revision: int = 1,
        key: str = "confirmation",
        timestamp: Optional[float] = None,
    ) -> EvidenceEntry:
        """Convenience helper to append a confirmation token record."""
        return self.append(
            kind=EvidenceKind.CONFIRMATION,
            key=key,
            value=token,
            revision=revision,
            timestamp=timestamp,
            caller_identity_hash=caller_identity_hash,
            token=token,
            confirmed=confirmed,
            expires_at=expires_at,
            action_id=action_id,
        )

    # Pure read-only query helpers used by the deterministic validator.

    def get_entries(self, key: str) -> tuple[EvidenceEntry, ...]:
        """Return all entries for a given key."""
        return tuple(self._by_key.get(key, ()))

    def get_latest(self, key: str) -> Optional[EvidenceEntry]:
        """Return the latest entry for a key, or None if absent."""
        return self._latest_by_key.get(key)

    def latest_revision(self, key: str) -> Optional[int]:
        """Return the latest revision number for a key, or None if absent."""
        latest = self._latest_by_key.get(key)
        return latest.revision if latest is not None else None

    def has_key(self, key: str) -> bool:
        """Return True if at least one entry exists for key."""
        return key in self._latest_by_key

    def has_contradiction(self, key: str) -> bool:
        """Return True if contradictory evidence was recorded for key."""
        return key in self._contradicted_keys

    def has_any_contradiction(self) -> bool:
        """Return True if any key, token, or action in the ledger is contradicted."""
        return bool(
            self._contradicted_keys
            or self._contradicted_tokens
            or self._contradicted_actions
        )

    def get_confirmation_entries(self, token: str) -> tuple[EvidenceEntry, ...]:
        """Return all confirmation entries associated with a token."""
        return tuple(self._confirmations_by_token.get(token, ()))

    def is_token_contradicted(self, token: str) -> bool:
        """Return True if the confirmation token has conflicting ledger entries."""
        return token in self._contradicted_tokens

    def is_action_confirmation_contradicted(self, action_id: str) -> bool:
        """Return True if confirmations for action_id are contradictory."""
        return action_id in self._contradicted_actions

    def identity_hashes(self) -> frozenset[str]:
        """Return all distinct identity hashes recorded in the ledger."""
        return frozenset(self._identity_hashes)
