"""Local protected-effect reference for Cathedral.

This module implements one deliberately small consequential operation:
counter.increment. It is a reference profile for the resource-owned commit
boundary, not a deployment profile.

The owner enforces strict ProposalV1 shape and JCS identity, an
issuer-authenticated exact expiring single-use GrantV1, operation-id
idempotency with divergent-retry rejection, policy/revocation epoch checks at
the owner, and one SQLite transaction for protected state, grant consumption,
journal, outbox, and stored idempotent result.

GrantV1 uses Ed25519. The issuer holds the private key; the resource owner is
configured only with trusted issuer public keys. This separates grant-minting
capability from the protected-state owner while preserving an exact signed
proposal binding.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import JCS_RFC8785, canonicalize, profiled_sha256

PROPOSAL_SCHEMA = "cathedral.proposal.v1"
GRANT_SCHEMA = "cathedral.grant.v1"
PROPOSAL_DOMAIN = "CATHEDRAL-PROPOSAL-V1"
GRANT_DOMAIN = "CATHEDRAL-GRANT-V1"
SIGNATURE_ALG = "ed25519"

_PROPOSAL_FIELDS = {
    "schema_id",
    "semantic_profile",
    "environment_hash",
    "operation_id",
    "resource_id",
    "verb",
    "typed_args",
    "preconditions",
    "origin_metadata",
}

_GRANT_SIGNED_FIELDS = {
    "schema_id",
    "signature_alg",
    "grant_id",
    "issuer_id",
    "issuer_key_id",
    "principal_id",
    "owner_id",
    "proposal_digest",
    "resource_id",
    "verb",
    "operation_id",
    "policy_epoch",
    "revocation_epoch",
    "not_before",
    "expires_at",
    "max_uses",
    "nonce",
}
_GRANT_FIELDS = _GRANT_SIGNED_FIELDS | {"signature"}


class ProtectedCommitRejected(RuntimeError):
    """A protected effect was refused before commit."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _require_aware(value: datetime, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise ValueError(f"{name} must be timezone-aware")
    return value.astimezone(timezone.utc)


def _ts(value: datetime) -> str:
    return _require_aware(value, "timestamp").isoformat()


def _parse_ts(value: Any, name: str) -> datetime:
    if not isinstance(value, str) or not value:
        raise ProtectedCommitRejected(f"{name}_invalid")
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError as exc:
        raise ProtectedCommitRejected(f"{name}_invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ProtectedCommitRejected(f"{name}_invalid")
    return parsed.astimezone(timezone.utc)


def _public_key_from_bytes(raw: bytes) -> Ed25519PublicKey:
    if not isinstance(raw, (bytes, bytearray)) or len(raw) != 32:
        raise ValueError("Ed25519 public key must be exactly 32 raw bytes")
    return Ed25519PublicKey.from_public_bytes(bytes(raw))


def validate_proposal(proposal: Mapping[str, Any]) -> None:
    if not isinstance(proposal, Mapping) or set(proposal) != _PROPOSAL_FIELDS:
        raise ProtectedCommitRejected("proposal_shape_invalid")
    if proposal["schema_id"] != PROPOSAL_SCHEMA:
        raise ProtectedCommitRejected("proposal_schema_unknown")
    if proposal["semantic_profile"] != JCS_RFC8785:
        raise ProtectedCommitRejected("proposal_profile_unknown")
    environment_hash = proposal["environment_hash"]
    if (
        not isinstance(environment_hash, str)
        or len(environment_hash) != 64
        or any(c not in "0123456789abcdef" for c in environment_hash)
    ):
        raise ProtectedCommitRejected("environment_hash_invalid")
    for field in ("operation_id", "resource_id"):
        if not isinstance(proposal[field], str) or not proposal[field]:
            raise ProtectedCommitRejected(f"{field}_invalid")
    if proposal["verb"] != "counter.increment":
        raise ProtectedCommitRejected("verb_not_supported")
    args = proposal["typed_args"]
    if not isinstance(args, Mapping) or set(args) != {"amount"}:
        raise ProtectedCommitRejected("typed_args_invalid")
    amount = args["amount"]
    if isinstance(amount, bool) or not isinstance(amount, int):
        raise ProtectedCommitRejected("amount_not_integer")
    if amount <= 0 or amount > 1_000_000:
        raise ProtectedCommitRejected("amount_out_of_range")
    if not isinstance(proposal["preconditions"], Mapping):
        raise ProtectedCommitRejected("preconditions_invalid")
    if proposal["preconditions"]:
        raise ProtectedCommitRejected("preconditions_not_supported")
    if not isinstance(proposal["origin_metadata"], Mapping):
        raise ProtectedCommitRejected("origin_metadata_invalid")


def proposal_digest(proposal: Mapping[str, Any]) -> str:
    """Return the JCS-bound identity of a strict ProposalV1."""
    validate_proposal(proposal)
    return profiled_sha256(
        {
            "domain": PROPOSAL_DOMAIN,
            "semantic_profile": JCS_RFC8785,
            "proposal": dict(proposal),
        },
        JCS_RFC8785,
    )


def _grant_message(grant: Mapping[str, Any]) -> bytes:
    body = {k: grant[k] for k in sorted(_GRANT_SIGNED_FIELDS)}
    return canonicalize(
        {"domain": GRANT_DOMAIN, "grant": body},
        JCS_RFC8785,
    ).encode("utf-8")


def issue_grant(
    private_key: Ed25519PrivateKey,
    *,
    grant_id: str,
    issuer_id: str,
    issuer_key_id: str,
    principal_id: str,
    owner_id: str,
    proposal: Mapping[str, Any],
    policy_epoch: int,
    revocation_epoch: int,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    """Create an Ed25519 GrantV1 bound to one exact proposal."""
    if not isinstance(private_key, Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519PrivateKey")
    start = _require_aware(not_before, "not_before")
    end = _require_aware(expires_at, "expires_at")
    if end <= start:
        raise ValueError("expires_at must be after not_before")
    if not all(
        isinstance(v, str) and v
        for v in (grant_id, issuer_id, issuer_key_id, principal_id, owner_id, nonce)
    ):
        raise ValueError("grant identifiers must be non-empty strings")
    if len(nonce) < 8:
        raise ValueError("nonce must be at least 8 characters")
    if isinstance(policy_epoch, bool) or not isinstance(policy_epoch, int) or policy_epoch < 0:
        raise ValueError("policy_epoch must be a non-negative integer")
    if isinstance(revocation_epoch, bool) or not isinstance(revocation_epoch, int) or revocation_epoch < 0:
        raise ValueError("revocation_epoch must be a non-negative integer")

    grant = {
        "schema_id": GRANT_SCHEMA,
        "signature_alg": SIGNATURE_ALG,
        "grant_id": grant_id,
        "issuer_id": issuer_id,
        "issuer_key_id": issuer_key_id,
        "principal_id": principal_id,
        "owner_id": owner_id,
        "proposal_digest": proposal_digest(proposal),
        "resource_id": proposal["resource_id"],
        "verb": proposal["verb"],
        "operation_id": proposal["operation_id"],
        "policy_epoch": policy_epoch,
        "revocation_epoch": revocation_epoch,
        "not_before": _ts(start),
        "expires_at": _ts(end),
        "max_uses": 1,
        "nonce": nonce,
    }
    grant["signature"] = private_key.sign(_grant_message(grant)).hex()
    return grant


class ProtectedCounterOwner:
    """Resource owner for one SQLite-backed counter namespace."""

    def __init__(
        self,
        path: str | Path,
        *,
        owner_id: str,
        issuer_keys: Mapping[str, Mapping[str, bytes]],
        timeout_s: float = 10.0,
    ):
        if not isinstance(owner_id, str) or not owner_id:
            raise ValueError("owner_id must be non-empty")
        if not issuer_keys:
            raise ValueError("at least one issuer public key is required")

        checked: dict[str, dict[str, Ed25519PublicKey]] = {}
        for issuer_id, key_map in issuer_keys.items():
            if not isinstance(issuer_id, str) or not issuer_id:
                raise ValueError("issuer_id must be non-empty")
            if not isinstance(key_map, Mapping) or not key_map:
                raise ValueError("issuer key map must be non-empty")
            checked[issuer_id] = {}
            for key_id, raw_public_key in key_map.items():
                if not isinstance(key_id, str) or not key_id:
                    raise ValueError("issuer_key_id must be non-empty")
                checked[issuer_id][key_id] = _public_key_from_bytes(raw_public_key)

        self.path = Path(path)
        self.owner_id = owner_id
        self.issuer_keys = checked
        self.timeout_s = timeout_s
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._initialize()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.path, timeout=self.timeout_s, isolation_level=None)
        conn.row_factory = sqlite3.Row
        return conn

    def _initialize(self) -> None:
        conn = self._connect()
        try:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS counter_state ("
                " resource_id TEXT PRIMARY KEY NOT NULL,"
                " value INTEGER NOT NULL"
                ") WITHOUT ROWID"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS grants_consumed ("
                " grant_id TEXT PRIMARY KEY NOT NULL,"
                " operation_id TEXT NOT NULL,"
                " proposal_digest TEXT NOT NULL,"
                " consumed_at TEXT NOT NULL"
                ") WITHOUT ROWID"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS journal ("
                " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                " operation_id TEXT NOT NULL,"
                " kind TEXT NOT NULL,"
                " record_json TEXT NOT NULL"
                ")"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS outbox ("
                " outbox_id TEXT PRIMARY KEY NOT NULL,"
                " operation_id TEXT NOT NULL UNIQUE,"
                " status TEXT NOT NULL,"
                " payload_json TEXT NOT NULL"
                ") WITHOUT ROWID"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS operations ("
                " operation_id TEXT PRIMARY KEY NOT NULL,"
                " proposal_digest TEXT NOT NULL,"
                " grant_id TEXT NOT NULL,"
                " result_json TEXT NOT NULL"
                ") WITHOUT ROWID"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS authority_state ("
                " owner_id TEXT PRIMARY KEY NOT NULL,"
                " policy_epoch INTEGER NOT NULL,"
                " revocation_epoch INTEGER NOT NULL,"
                " environment_hash TEXT NOT NULL,"
                " updated_at TEXT NOT NULL"
                ") WITHOUT ROWID"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS authority_events ("
                " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                " owner_id TEXT NOT NULL,"
                " kind TEXT NOT NULL,"
                " policy_epoch INTEGER NOT NULL,"
                " revocation_epoch INTEGER NOT NULL,"
                " environment_hash TEXT NOT NULL,"
                " actor_id TEXT NOT NULL,"
                " reason TEXT NOT NULL,"
                " recorded_at TEXT NOT NULL"
                ")"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS external_effect_state ("
                " outbox_id TEXT PRIMARY KEY NOT NULL,"
                " dispatch_id TEXT UNIQUE NOT NULL,"
                " status TEXT NOT NULL,"
                " dispatched_at TEXT NOT NULL,"
                " last_observation_id TEXT,"
                " last_observed_at TEXT,"
                " last_evidence_digest TEXT"
                ") WITHOUT ROWID"
            )
            conn.execute(
                "CREATE TABLE IF NOT EXISTS external_effect_observations ("
                " seq INTEGER PRIMARY KEY AUTOINCREMENT,"
                " outbox_id TEXT NOT NULL,"
                " observation_id TEXT NOT NULL UNIQUE,"
                " status TEXT NOT NULL,"
                " evidence_digest TEXT NOT NULL,"
                " observed_at TEXT NOT NULL"
                ")"
            )
        finally:
            conn.close()

    @staticmethod
    def _validate_epoch(value: int, name: str) -> int:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ProtectedCommitRejected(f"{name}_invalid")
        return value

    @staticmethod
    def _validate_environment_hash(value: str) -> str:
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(c not in "0123456789abcdef" for c in value)
        ):
            raise ProtectedCommitRejected("environment_hash_invalid")
        return value

    def initialize_authority_state(
        self,
        *,
        policy_epoch: int,
        revocation_epoch: int,
        environment_hash: str,
        actor_id: str,
        reason: str,
        now: datetime,
    ) -> dict[str, Any]:
        """Initialize the resource-owner authority state exactly once.

        This state is authoritative only for the governed protected-effect profile.
        Once present, commit_increment ignores caller-supplied epoch values and reads
        these values inside the same BEGIN IMMEDIATE transaction as the effect.
        """
        policy_epoch = self._validate_epoch(policy_epoch, "policy_epoch")
        revocation_epoch = self._validate_epoch(revocation_epoch, "revocation_epoch")
        environment_hash = self._validate_environment_hash(environment_hash)
        if not isinstance(actor_id, str) or not actor_id:
            raise ProtectedCommitRejected("actor_id_invalid")
        if not isinstance(reason, str) or not reason:
            raise ProtectedCommitRejected("reason_invalid")
        recorded_at = _ts(now)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            prior = conn.execute(
                "SELECT policy_epoch, revocation_epoch, environment_hash, updated_at "
                "FROM authority_state WHERE owner_id=?",
                (self.owner_id,),
            ).fetchone()
            if prior is not None:
                if (
                    int(prior["policy_epoch"]) == policy_epoch
                    and int(prior["revocation_epoch"]) == revocation_epoch
                    and prior["environment_hash"] == environment_hash
                ):
                    conn.rollback()
                    return {
                        "owner_id": self.owner_id,
                        "policy_epoch": policy_epoch,
                        "revocation_epoch": revocation_epoch,
                        "environment_hash": environment_hash,
                        "updated_at": prior["updated_at"],
                    }
                raise ProtectedCommitRejected("authority_state_already_initialized")

            conn.execute(
                "INSERT INTO authority_state("
                "owner_id, policy_epoch, revocation_epoch, environment_hash, updated_at"
                ") VALUES(?, ?, ?, ?, ?)",
                (self.owner_id, policy_epoch, revocation_epoch, environment_hash, recorded_at),
            )
            conn.execute(
                "INSERT INTO authority_events("
                "owner_id, kind, policy_epoch, revocation_epoch, environment_hash, "
                "actor_id, reason, recorded_at"
                ") VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.owner_id,
                    "AUTHORITY_INITIALIZED",
                    policy_epoch,
                    revocation_epoch,
                    environment_hash,
                    actor_id,
                    reason,
                    recorded_at,
                ),
            )
            conn.commit()
            return {
                "owner_id": self.owner_id,
                "policy_epoch": policy_epoch,
                "revocation_epoch": revocation_epoch,
                "environment_hash": environment_hash,
                "updated_at": recorded_at,
            }
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def update_authority_state(
        self,
        *,
        policy_epoch: int | None = None,
        revocation_epoch: int | None = None,
        environment_hash: str | None = None,
        actor_id: str,
        reason: str,
        now: datetime,
        _test_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Advance resource-owned authority state under the commit serialization lock."""
        if not isinstance(actor_id, str) or not actor_id:
            raise ProtectedCommitRejected("actor_id_invalid")
        if not isinstance(reason, str) or not reason:
            raise ProtectedCommitRejected("reason_invalid")
        if policy_epoch is not None:
            policy_epoch = self._validate_epoch(policy_epoch, "policy_epoch")
        if revocation_epoch is not None:
            revocation_epoch = self._validate_epoch(revocation_epoch, "revocation_epoch")
        if environment_hash is not None:
            environment_hash = self._validate_environment_hash(environment_hash)
        recorded_at = _ts(now)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            prior = conn.execute(
                "SELECT policy_epoch, revocation_epoch, environment_hash "
                "FROM authority_state WHERE owner_id=?",
                (self.owner_id,),
            ).fetchone()
            if prior is None:
                raise ProtectedCommitRejected("authority_state_unconfigured")

            old_policy = int(prior["policy_epoch"])
            old_revocation = int(prior["revocation_epoch"])
            old_environment = str(prior["environment_hash"])
            new_policy = old_policy if policy_epoch is None else policy_epoch
            new_revocation = old_revocation if revocation_epoch is None else revocation_epoch
            new_environment = old_environment if environment_hash is None else environment_hash

            if new_policy < old_policy:
                raise ProtectedCommitRejected("policy_epoch_rollback")
            if new_revocation < old_revocation:
                raise ProtectedCommitRejected("revocation_epoch_rollback")
            if (
                new_policy == old_policy
                and new_revocation == old_revocation
                and new_environment == old_environment
            ):
                raise ProtectedCommitRejected("authority_state_unchanged")

            changed = []
            if new_policy != old_policy:
                changed.append("POLICY")
            if new_revocation != old_revocation:
                changed.append("REVOCATION")
            if new_environment != old_environment:
                changed.append("ENVIRONMENT")
            kind = "_".join(changed) + "_UPDATED"

            conn.execute(
                "UPDATE authority_state SET policy_epoch=?, revocation_epoch=?, "
                "environment_hash=?, updated_at=? WHERE owner_id=?",
                (new_policy, new_revocation, new_environment, recorded_at, self.owner_id),
            )
            conn.execute(
                "INSERT INTO authority_events("
                "owner_id, kind, policy_epoch, revocation_epoch, environment_hash, "
                "actor_id, reason, recorded_at"
                ") VALUES(?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    self.owner_id,
                    kind,
                    new_policy,
                    new_revocation,
                    new_environment,
                    actor_id,
                    reason,
                    recorded_at,
                ),
            )
            if _test_hook is not None:
                _test_hook("after_authority_write")
            conn.commit()
            return {
                "owner_id": self.owner_id,
                "policy_epoch": new_policy,
                "revocation_epoch": new_revocation,
                "environment_hash": new_environment,
                "updated_at": recorded_at,
            }
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def get_authority_state(self) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT owner_id, policy_epoch, revocation_epoch, environment_hash, updated_at "
                "FROM authority_state WHERE owner_id=?",
                (self.owner_id,),
            ).fetchone()
            if row is None:
                return None
            return {
                "owner_id": row["owner_id"],
                "policy_epoch": int(row["policy_epoch"]),
                "revocation_epoch": int(row["revocation_epoch"]),
                "environment_hash": row["environment_hash"],
                "updated_at": row["updated_at"],
            }
        finally:
            conn.close()

    def authority_events(self) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                "SELECT seq, owner_id, kind, policy_epoch, revocation_epoch, "
                "environment_hash, actor_id, reason, recorded_at "
                "FROM authority_events WHERE owner_id=? ORDER BY seq",
                (self.owner_id,),
            ).fetchall()
            return [
                {
                    "seq": int(row["seq"]),
                    "owner_id": row["owner_id"],
                    "kind": row["kind"],
                    "policy_epoch": int(row["policy_epoch"]),
                    "revocation_epoch": int(row["revocation_epoch"]),
                    "environment_hash": row["environment_hash"],
                    "actor_id": row["actor_id"],
                    "reason": row["reason"],
                    "recorded_at": row["recorded_at"],
                }
                for row in rows
            ]
        finally:
            conn.close()

    def _validate_grant_shape(self, grant: Mapping[str, Any]) -> None:
        if not isinstance(grant, Mapping) or set(grant) != _GRANT_FIELDS:
            raise ProtectedCommitRejected("grant_shape_invalid")
        if grant["schema_id"] != GRANT_SCHEMA:
            raise ProtectedCommitRejected("grant_schema_unknown")
        if grant["signature_alg"] != SIGNATURE_ALG:
            raise ProtectedCommitRejected("grant_signature_alg_unknown")
        for field in (
            "grant_id",
            "issuer_id",
            "issuer_key_id",
            "principal_id",
            "owner_id",
            "proposal_digest",
            "resource_id",
            "verb",
            "operation_id",
            "nonce",
            "signature",
        ):
            if not isinstance(grant[field], str) or not grant[field]:
                raise ProtectedCommitRejected(f"{field}_invalid")
        if len(grant["nonce"]) < 8:
            raise ProtectedCommitRejected("nonce_invalid")
        if (
            len(grant["signature"]) != 128
            or any(c not in "0123456789abcdef" for c in grant["signature"])
        ):
            raise ProtectedCommitRejected("grant_signature_invalid")
        if grant["max_uses"] != 1:
            raise ProtectedCommitRejected("grant_max_uses_invalid")
        for field in ("policy_epoch", "revocation_epoch"):
            value = grant[field]
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ProtectedCommitRejected(f"{field}_invalid")

    def _validate_grant_for_new_effect(
        self,
        grant: Mapping[str, Any],
        proposal: Mapping[str, Any],
        digest: str,
        *,
        now: datetime,
        current_policy_epoch: int,
        current_revocation_epoch: int,
    ) -> None:
        issuer_key_map = self.issuer_keys.get(grant["issuer_id"])
        if issuer_key_map is None:
            raise ProtectedCommitRejected("issuer_unknown")
        public_key = issuer_key_map.get(grant["issuer_key_id"])
        if public_key is None:
            raise ProtectedCommitRejected("issuer_key_unknown")
        try:
            public_key.verify(bytes.fromhex(grant["signature"]), _grant_message(grant))
        except (InvalidSignature, ValueError):
            raise ProtectedCommitRejected("grant_signature_invalid") from None

        if grant["owner_id"] != self.owner_id:
            raise ProtectedCommitRejected("owner_mismatch")
        if grant["proposal_digest"] != digest:
            raise ProtectedCommitRejected("proposal_digest_mismatch")
        for field in ("resource_id", "verb", "operation_id"):
            if grant[field] != proposal[field]:
                raise ProtectedCommitRejected(f"{field}_mismatch")
        if grant["policy_epoch"] != current_policy_epoch:
            raise ProtectedCommitRejected("policy_epoch_mismatch")
        if grant["revocation_epoch"] != current_revocation_epoch:
            raise ProtectedCommitRejected("revocation_epoch_mismatch")

        current = _require_aware(now, "now")
        start = _parse_ts(grant["not_before"], "not_before")
        end = _parse_ts(grant["expires_at"], "expires_at")
        if current < start:
            raise ProtectedCommitRejected("grant_not_yet_valid")
        if current >= end:
            raise ProtectedCommitRejected("grant_expired")

    def commit_increment(
        self,
        proposal: Mapping[str, Any],
        grant: Mapping[str, Any],
        *,
        now: datetime,
        current_policy_epoch: int | None = None,
        current_revocation_epoch: int | None = None,
        in_transaction: Callable[[sqlite3.Connection, Mapping[str, Any]], None] | None = None,
        _fault_at: str | None = None,
        _crash_at: str | None = None,
        _test_hook: Callable[[str], None] | None = None,
    ) -> dict[str, Any]:
        """Commit one increment, or return the stored result for an exact retry.

        ``in_transaction`` (R1 decision D1, CANDIDATE_UNRATIFIED) is called with the open
        connection and the result after every owner write and before the commit. A
        caller uses it to append the matching ledger entry in the same transaction. If it
        raises, the whole transaction rolls back and nothing of the effect remains.
        """
        validate_proposal(proposal)
        digest = proposal_digest(proposal)
        self._validate_grant_shape(grant)
        _require_aware(now, "now")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")

            prior = conn.execute(
                "SELECT proposal_digest, grant_id, result_json FROM operations WHERE operation_id = ?",
                (proposal["operation_id"],),
            ).fetchone()
            if prior is not None:
                if prior["proposal_digest"] != digest:
                    raise ProtectedCommitRejected("operation_id_conflict")
                if prior["grant_id"] != grant["grant_id"]:
                    raise ProtectedCommitRejected("operation_grant_conflict")
                result = json.loads(prior["result_json"])
                result["status"] = "ALREADY_COMMITTED"
                conn.rollback()
                return result

            authority = conn.execute(
                "SELECT policy_epoch, revocation_epoch, environment_hash "
                "FROM authority_state WHERE owner_id=?",
                (self.owner_id,),
            ).fetchone()
            if authority is not None:
                effective_policy_epoch = int(authority["policy_epoch"])
                effective_revocation_epoch = int(authority["revocation_epoch"])
                effective_environment_hash = str(authority["environment_hash"])
                authority_source = "resource_owner"
                if proposal["environment_hash"] != effective_environment_hash:
                    raise ProtectedCommitRejected("environment_hash_mismatch")
            else:
                if current_policy_epoch is None or current_revocation_epoch is None:
                    raise ProtectedCommitRejected("authority_state_unconfigured")
                effective_policy_epoch = self._validate_epoch(
                    current_policy_epoch, "policy_epoch"
                )
                effective_revocation_epoch = self._validate_epoch(
                    current_revocation_epoch, "revocation_epoch"
                )
                effective_environment_hash = proposal["environment_hash"]
                authority_source = "legacy_caller"

            if _test_hook is not None:
                _test_hook("after_authority_read")

            self._validate_grant_for_new_effect(
                grant,
                proposal,
                digest,
                now=now,
                current_policy_epoch=effective_policy_epoch,
                current_revocation_epoch=effective_revocation_epoch,
            )

            if conn.execute(
                "SELECT 1 FROM grants_consumed WHERE grant_id = ?",
                (grant["grant_id"],),
            ).fetchone() is not None:
                raise ProtectedCommitRejected("grant_already_consumed")

            state = conn.execute(
                "SELECT value FROM counter_state WHERE resource_id = ?",
                (proposal["resource_id"],),
            ).fetchone()
            pre_value = int(state["value"]) if state is not None else 0
            post_value = pre_value + int(proposal["typed_args"]["amount"])

            conn.execute(
                "INSERT INTO grants_consumed(grant_id, operation_id, proposal_digest, consumed_at) "
                "VALUES(?, ?, ?, ?)",
                (grant["grant_id"], proposal["operation_id"], digest, _ts(now)),
            )
            if _crash_at == "after_grant":
                os._exit(73)
            if _fault_at == "after_grant":
                raise RuntimeError("fault injection: after_grant")

            conn.execute(
                "INSERT INTO counter_state(resource_id, value) VALUES(?, ?) "
                "ON CONFLICT(resource_id) DO UPDATE SET value=excluded.value",
                (proposal["resource_id"], post_value),
            )
            if _crash_at == "after_state":
                os._exit(73)
            if _fault_at == "after_state":
                raise RuntimeError("fault injection: after_state")

            journal_record = {
                "schema_id": "cathedral.commit_record.v1",
                "operation_id": proposal["operation_id"],
                "resource_id": proposal["resource_id"],
                "proposal_digest": digest,
                "grant_id": grant["grant_id"],
                "issuer_id": grant["issuer_id"],
                "issuer_key_id": grant["issuer_key_id"],
                "principal_id": grant["principal_id"],
                "policy_epoch": grant["policy_epoch"],
                "revocation_epoch": grant["revocation_epoch"],
                "authority_source": authority_source,
                "authority_environment_hash": effective_environment_hash,
                "pre_value": pre_value,
                "post_value": post_value,
                "committed_at": _ts(now),
            }
            cur = conn.execute(
                "INSERT INTO journal(operation_id, kind, record_json) VALUES(?, ?, ?)",
                (
                    proposal["operation_id"],
                    "protected.counter.commit",
                    canonicalize(journal_record, JCS_RFC8785),
                ),
            )
            journal_seq = int(cur.lastrowid)
            if _crash_at == "after_journal":
                os._exit(73)
            if _fault_at == "after_journal":
                raise RuntimeError("fault injection: after_journal")

            outbox_id = f"outbox:{proposal['operation_id']}"
            outbox_payload = {
                "schema_id": "cathedral.outbox.v1",
                "operation_id": proposal["operation_id"],
                "resource_id": proposal["resource_id"],
                "post_value": post_value,
            }
            conn.execute(
                "INSERT INTO outbox(outbox_id, operation_id, status, payload_json) VALUES(?, ?, ?, ?)",
                (
                    outbox_id,
                    proposal["operation_id"],
                    "PREPARED",
                    canonicalize(outbox_payload, JCS_RFC8785),
                ),
            )
            if _crash_at == "after_outbox":
                os._exit(73)
            if _fault_at == "after_outbox":
                raise RuntimeError("fault injection: after_outbox")

            result = {
                "status": "COMMITTED",
                "operation_id": proposal["operation_id"],
                "resource_id": proposal["resource_id"],
                "proposal_digest": digest,
                "grant_id": grant["grant_id"],
                "issuer_id": grant["issuer_id"],
                "issuer_key_id": grant["issuer_key_id"],
                "authority_source": authority_source,
                "authority_policy_epoch": effective_policy_epoch,
                "authority_revocation_epoch": effective_revocation_epoch,
                "authority_environment_hash": effective_environment_hash,
                "pre_value": pre_value,
                "post_value": post_value,
                "journal_seq": journal_seq,
                "outbox_id": outbox_id,
                "external_effect_status": "PREPARED",
            }
            conn.execute(
                "INSERT INTO operations(operation_id, proposal_digest, grant_id, result_json) VALUES(?, ?, ?, ?)",
                (
                    proposal["operation_id"],
                    digest,
                    grant["grant_id"],
                    canonicalize(result, JCS_RFC8785),
                ),
            )
            if in_transaction is not None:
                in_transaction(conn, dict(result))
                if _crash_at == "after_ledger":
                    os._exit(73)
                if _fault_at == "after_ledger":
                    raise RuntimeError("fault injection: after_ledger")
            conn.commit()
            return result
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def _external_state_row(self, conn: sqlite3.Connection, outbox_id: str):
        return conn.execute(
            "SELECT o.outbox_id, o.operation_id, o.status, o.payload_json, "
            "e.dispatch_id, e.dispatched_at, e.last_observation_id, "
            "e.last_observed_at, e.last_evidence_digest "
            "FROM outbox o LEFT JOIN external_effect_state e ON e.outbox_id=o.outbox_id "
            "WHERE o.outbox_id=?",
            (outbox_id,),
        ).fetchone()

    @staticmethod
    def _validate_external_id(value: str, name: str) -> None:
        if not isinstance(value, str) or not value:
            raise ProtectedCommitRejected(f"{name}_invalid")

    @staticmethod
    def _validate_evidence_digest(value: str) -> None:
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(ch not in "0123456789abcdef" for ch in value)
        ):
            raise ProtectedCommitRejected("evidence_digest_invalid")

    @staticmethod
    def _external_state_dict(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "outbox_id": row["outbox_id"],
            "operation_id": row["operation_id"],
            "status": row["status"],
            "dispatch_id": row["dispatch_id"],
            "dispatched_at": row["dispatched_at"],
            "last_observation_id": row["last_observation_id"],
            "last_observed_at": row["last_observed_at"],
            "last_evidence_digest": row["last_evidence_digest"],
            "payload": json.loads(row["payload_json"]),
        }

    def get_external_effect(self, outbox_id: str) -> dict[str, Any]:
        """Return current external-effect state without inferring success."""
        self._validate_external_id(outbox_id, "outbox_id")
        conn = self._connect()
        try:
            row = self._external_state_row(conn, outbox_id)
            if row is None:
                raise ProtectedCommitRejected("outbox_unknown")
            return self._external_state_dict(row)
        finally:
            conn.close()

    def dispatch_external_effect(
        self,
        outbox_id: str,
        *,
        dispatch_id: str,
        now: datetime,
    ) -> dict[str, Any]:
        """Move PREPARED -> DISPATCHED and return the idempotent dispatch payload.

        This records dispatch intent only. It does not claim the external system
        received or applied the effect.
        """
        self._validate_external_id(outbox_id, "outbox_id")
        self._validate_external_id(dispatch_id, "dispatch_id")
        timestamp = _ts(now)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._external_state_row(conn, outbox_id)
            if row is None:
                raise ProtectedCommitRejected("outbox_unknown")

            if row["status"] == "PREPARED":
                conn.execute(
                    "INSERT INTO external_effect_state("
                    "outbox_id, dispatch_id, status, dispatched_at"
                    ") VALUES(?, ?, ?, ?)",
                    (outbox_id, dispatch_id, "DISPATCHED", timestamp),
                )
                conn.execute(
                    "UPDATE outbox SET status='DISPATCHED' WHERE outbox_id=?",
                    (outbox_id,),
                )
                event = {
                    "schema_id": "cathedral.external_effect_event.v1",
                    "outbox_id": outbox_id,
                    "dispatch_id": dispatch_id,
                    "transition": "PREPARED->DISPATCHED",
                    "recorded_at": timestamp,
                }
                conn.execute(
                    "INSERT INTO journal(operation_id, kind, record_json) VALUES(?, ?, ?)",
                    (
                        row["operation_id"],
                        "external.effect.dispatched",
                        canonicalize(event, JCS_RFC8785),
                    ),
                )
                conn.commit()
                row = self._external_state_row(conn, outbox_id)
                if row is None:
                    raise RuntimeError("external_state_row_missing_after_commit")
                return self._external_state_dict(row)

            if row["dispatch_id"] is None:
                raise ProtectedCommitRejected("external_state_missing")
            if row["dispatch_id"] != dispatch_id:
                raise ProtectedCommitRejected("dispatch_id_conflict")

            # Exact retry: return the current state and same payload. The caller
            # may retry an idempotent remote API with this same dispatch_id.
            conn.rollback()
            return self._external_state_dict(row)
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def record_external_observation(
        self,
        outbox_id: str,
        *,
        observation_id: str,
        status: str,
        evidence_digest: str,
        now: datetime,
    ) -> dict[str, Any]:
        """Record observed external state.

        Allowed observations are CONFIRMED, REJECTED, and UNKNOWN_EFFECT.
        UNKNOWN_EFFECT may later resolve to CONFIRMED or REJECTED when a new
        observation is recorded. CONFIRMED and REJECTED are terminal here.
        """
        self._validate_external_id(outbox_id, "outbox_id")
        self._validate_external_id(observation_id, "observation_id")
        self._validate_evidence_digest(evidence_digest)
        if status not in {"CONFIRMED", "REJECTED", "UNKNOWN_EFFECT"}:
            raise ProtectedCommitRejected("external_status_invalid")
        timestamp = _ts(now)

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            row = self._external_state_row(conn, outbox_id)
            if row is None:
                raise ProtectedCommitRejected("outbox_unknown")
            if row["status"] == "PREPARED" or row["dispatch_id"] is None:
                raise ProtectedCommitRejected("effect_not_dispatched")

            prior = conn.execute(
                "SELECT outbox_id, status, evidence_digest FROM external_effect_observations "
                "WHERE observation_id=?",
                (observation_id,),
            ).fetchone()
            if prior is not None:
                if (
                    prior["outbox_id"] != outbox_id
                    or prior["status"] != status
                    or prior["evidence_digest"] != evidence_digest
                ):
                    raise ProtectedCommitRejected("observation_id_conflict")
                conn.rollback()
                return self._external_state_dict(row)

            if row["status"] in {"CONFIRMED", "REJECTED"}:
                raise ProtectedCommitRejected("effect_terminal")
            if row["status"] not in {"DISPATCHED", "UNKNOWN_EFFECT"}:
                raise ProtectedCommitRejected("external_state_invalid")

            previous = row["status"]
            conn.execute(
                "INSERT INTO external_effect_observations("
                "outbox_id, observation_id, status, evidence_digest, observed_at"
                ") VALUES(?, ?, ?, ?, ?)",
                (outbox_id, observation_id, status, evidence_digest, timestamp),
            )
            conn.execute(
                "UPDATE external_effect_state SET status=?, last_observation_id=?, "
                "last_observed_at=?, last_evidence_digest=? WHERE outbox_id=?",
                (status, observation_id, timestamp, evidence_digest, outbox_id),
            )
            conn.execute(
                "UPDATE outbox SET status=? WHERE outbox_id=?",
                (status, outbox_id),
            )
            event = {
                "schema_id": "cathedral.external_effect_event.v1",
                "outbox_id": outbox_id,
                "dispatch_id": row["dispatch_id"],
                "observation_id": observation_id,
                "evidence_digest": evidence_digest,
                "transition": f"{previous}->{status}",
                "recorded_at": timestamp,
            }
            conn.execute(
                "INSERT INTO journal(operation_id, kind, record_json) VALUES(?, ?, ?)",
                (
                    row["operation_id"],
                    "external.effect.observed",
                    canonicalize(event, JCS_RFC8785),
                ),
            )
            conn.commit()
            row = self._external_state_row(conn, outbox_id)
            if row is None:
                raise RuntimeError("external_state_row_missing_after_commit")
            return self._external_state_dict(row)
        except Exception:
            if conn.in_transaction:
                conn.rollback()
            raise
        finally:
            conn.close()

    def get_counter(self, resource_id: str) -> int:
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT value FROM counter_state WHERE resource_id = ?",
                (resource_id,),
            ).fetchone()
            return int(row["value"]) if row is not None else 0
        finally:
            conn.close()

    def table_counts(self) -> dict[str, int]:
        conn = self._connect()
        try:
            return {
                table: int(conn.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0])
                for table in ("counter_state", "grants_consumed", "journal", "outbox", "operations")
            }
        finally:
            conn.close()
