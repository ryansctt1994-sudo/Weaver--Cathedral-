"""Local protected-effect reference for Cathedral.

This module implements one deliberately small consequential operation:
counter.increment. It is a reference profile for the resource-owned commit
boundary, not a deployment profile.

The owner enforces strict ProposalV1 shape and JCS identity, an
issuer-authenticated exact expiring single-use GrantV1, operation-id
idempotency with divergent-retry rejection, policy/revocation epoch checks at
the owner, and one SQLite transaction for protected state, grant consumption,
journal, outbox, and stored idempotent result.

HMAC is used here because the repository currently has no asymmetric signing
dependency. Issuer and owner therefore share verification secret material.
A later profile should replace this with separately custodied asymmetric keys
without changing the transaction invariants.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .canonical import JCS_RFC8785, canonicalize, profiled_sha256

PROPOSAL_SCHEMA = "cathedral.proposal.v1"
GRANT_SCHEMA = "cathedral.grant.v1"
PROPOSAL_DOMAIN = "CATHEDRAL-PROPOSAL-V1"
GRANT_DOMAIN = "CATHEDRAL-GRANT-V1"
MIN_KEY_BYTES = 32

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
    "grant_id",
    "issuer_id",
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


def _check_key(key: bytes) -> None:
    if not isinstance(key, (bytes, bytearray)) or len(key) < MIN_KEY_BYTES:
        raise ValueError(f"issuer key must be at least {MIN_KEY_BYTES} bytes")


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
    key: bytes,
    *,
    grant_id: str,
    issuer_id: str,
    principal_id: str,
    owner_id: str,
    proposal: Mapping[str, Any],
    policy_epoch: int,
    revocation_epoch: int,
    not_before: datetime,
    expires_at: datetime,
    nonce: str,
) -> dict[str, Any]:
    """Create a local-reference GrantV1 bound to one exact proposal."""
    _check_key(key)
    start = _require_aware(not_before, "not_before")
    end = _require_aware(expires_at, "expires_at")
    if end <= start:
        raise ValueError("expires_at must be after not_before")
    if not all(isinstance(v, str) and v for v in (grant_id, issuer_id, principal_id, owner_id, nonce)):
        raise ValueError("grant identifiers must be non-empty strings")
    if len(nonce) < 8:
        raise ValueError("nonce must be at least 8 characters")
    if isinstance(policy_epoch, bool) or not isinstance(policy_epoch, int) or policy_epoch < 0:
        raise ValueError("policy_epoch must be a non-negative integer")
    if isinstance(revocation_epoch, bool) or not isinstance(revocation_epoch, int) or revocation_epoch < 0:
        raise ValueError("revocation_epoch must be a non-negative integer")

    grant = {
        "schema_id": GRANT_SCHEMA,
        "grant_id": grant_id,
        "issuer_id": issuer_id,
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
    grant["signature"] = hmac.new(key, _grant_message(grant), hashlib.sha256).hexdigest()
    return grant


class ProtectedCounterOwner:
    """Resource owner for one SQLite-backed counter namespace."""

    def __init__(
        self,
        path: str | Path,
        *,
        owner_id: str,
        issuer_keys: Mapping[str, bytes],
        timeout_s: float = 10.0,
    ):
        if not isinstance(owner_id, str) or not owner_id:
            raise ValueError("owner_id must be non-empty")
        if not issuer_keys:
            raise ValueError("at least one issuer key is required")
        checked: dict[str, bytes] = {}
        for issuer_id, key in issuer_keys.items():
            if not isinstance(issuer_id, str) or not issuer_id:
                raise ValueError("issuer_id must be non-empty")
            _check_key(key)
            checked[issuer_id] = bytes(key)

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
        finally:
            conn.close()

    def _validate_grant_shape(self, grant: Mapping[str, Any]) -> None:
        if not isinstance(grant, Mapping) or set(grant) != _GRANT_FIELDS:
            raise ProtectedCommitRejected("grant_shape_invalid")
        if grant["schema_id"] != GRANT_SCHEMA:
            raise ProtectedCommitRejected("grant_schema_unknown")
        for field in (
            "grant_id",
            "issuer_id",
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
            len(grant["signature"]) != 64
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
        issuer_key = self.issuer_keys.get(grant["issuer_id"])
        if issuer_key is None:
            raise ProtectedCommitRejected("issuer_unknown")
        expected = hmac.new(issuer_key, _grant_message(grant), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, grant["signature"]):
            raise ProtectedCommitRejected("grant_signature_invalid")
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
        current_policy_epoch: int,
        current_revocation_epoch: int,
        _fault_at: str | None = None,
    ) -> dict[str, Any]:
        """Commit one increment, or return the stored result for an exact retry."""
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

            self._validate_grant_for_new_effect(
                grant,
                proposal,
                digest,
                now=now,
                current_policy_epoch=current_policy_epoch,
                current_revocation_epoch=current_revocation_epoch,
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
            if _fault_at == "after_grant":
                raise RuntimeError("fault injection: after_grant")

            conn.execute(
                "INSERT INTO counter_state(resource_id, value) VALUES(?, ?) "
                "ON CONFLICT(resource_id) DO UPDATE SET value=excluded.value",
                (proposal["resource_id"], post_value),
            )
            if _fault_at == "after_state":
                raise RuntimeError("fault injection: after_state")

            journal_record = {
                "schema_id": "cathedral.commit_record.v1",
                "operation_id": proposal["operation_id"],
                "resource_id": proposal["resource_id"],
                "proposal_digest": digest,
                "grant_id": grant["grant_id"],
                "principal_id": grant["principal_id"],
                "policy_epoch": grant["policy_epoch"],
                "revocation_epoch": grant["revocation_epoch"],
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
            if _fault_at == "after_outbox":
                raise RuntimeError("fault injection: after_outbox")

            result = {
                "status": "COMMITTED",
                "operation_id": proposal["operation_id"],
                "resource_id": proposal["resource_id"],
                "proposal_digest": digest,
                "grant_id": grant["grant_id"],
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
            conn.commit()
            return result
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
