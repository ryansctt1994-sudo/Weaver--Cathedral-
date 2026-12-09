"""PC-H candidate: a hardening layer around the canonical ProtectedCounterOwner.

CANDIDATE ONLY. This module is not imported by the canonical implementation and
does not modify ``core/authority/protected_commit.py``. It wraps the canonical
owner so that three inputs the canonical ``commit_increment`` takes from its
caller are instead established by the owner side:

1. Commit time comes from an owner-held clock (``clock``). The caller cannot
   pass ``now``. A clock reading earlier than the latest anchored commit time
   is refused (``clock_regression``).
2. Policy and revocation epochs come from an Ed25519-signed authority
   statement that the owner fetches from an owner-held ``authority_feed``; the
   caller supplies nothing about authority. Statements are checked against
   owner-pinned authority keys and must be fresh (``max_statement_age``),
   addressed to this owner, and monotonic: a lower sequence number or lower
   epochs than the last accepted statement is refused
   (``authority_statement_rollback`` / ``authority_epoch_rollback``).
3. Grant consumption is recorded in a ``ConsumptionAnchor`` held outside the
   owner's SQLite database, *before* the protected effect. Every anchored,
   non-aborted grant must appear in the database's ``grants_consumed`` table;
   otherwise the database is behind the anchor (restored or rolled back) and
   every new commit is refused (``state_rollback_detected``) until a human
   reconciles it.

Trust assumptions (stated, not established here):
- The clock, the authority feed and the anchor are outside the caller's control.
- A revocation takes effect at the owner once the feed serves the new statement;
  a feed that lags can delay it by at most ``max_statement_age`` (residual R2).
- ``FileConsumptionAnchor`` is a reference anchor on the local filesystem. If an
  attacker can roll back the anchor file together with the database, the
  rollback is NOT detected. A production anchor belongs in a separate trust
  domain (a remote witness or monotonic counter). See README.md, residual R1.
- Cross-process exclusion uses ``fcntl.flock`` (POSIX only).

Fail-closed costs, preserved deliberately:
- A crash after the anchor append and before the database commit leaves the
  grant burned and the owner refusing new commits until reconciliation.
"""

from __future__ import annotations

import fcntl
import hashlib
import json
import os
import sqlite3
from collections.abc import Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from core.authority.canonical import JCS_RFC8785, canonicalize
from core.authority.protected_commit import (
    ProtectedCommitRejected,
    ProtectedCounterOwner,
    proposal_digest,
    validate_proposal,
)

STATEMENT_SCHEMA = "cathedral.authority_statement.v1"
STATEMENT_DOMAIN = "CATHEDRAL-AUTHORITY-STATEMENT-V1"
_STATEMENT_SIGNED = (
    "schema_id",
    "authority_id",
    "key_id",
    "owner_id",
    "seq",
    "policy_epoch",
    "revocation_epoch",
    "issued_at",
)
_STATEMENT_FIELDS = frozenset((*_STATEMENT_SIGNED, "signature"))
ANCHOR_SCHEMA = "cathedral.consumption_anchor.v1"


class HardenedCommitRefused(RuntimeError):
    """Refusal raised by the hardening layer (or wrapping a canonical refusal)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


def _aware(value: Any, name: str) -> datetime:
    if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
        raise HardenedCommitRefused(f"{name}_not_timezone_aware")
    return value


def _ts(value: datetime) -> str:
    return value.isoformat()


def _parse(value: Any, name: str) -> datetime:
    if not isinstance(value, str):
        raise HardenedCommitRefused(f"{name}_invalid")
    try:
        return _aware(datetime.fromisoformat(value), name)
    except ValueError:
        raise HardenedCommitRefused(f"{name}_invalid") from None


def _statement_message(statement: Mapping[str, Any]) -> bytes:
    body = {k: statement[k] for k in _STATEMENT_SIGNED}
    return canonicalize({"domain": STATEMENT_DOMAIN, "statement": body}, JCS_RFC8785).encode()


def issue_authority_statement(
    private_key: Ed25519PrivateKey,
    *,
    authority_id: str,
    key_id: str,
    owner_id: str,
    seq: int,
    policy_epoch: int,
    revocation_epoch: int,
    issued_at: datetime,
) -> dict[str, Any]:
    """Create a signed statement of the current policy and revocation epochs."""
    for name, value in (("seq", seq), ("policy_epoch", policy_epoch), ("revocation_epoch", revocation_epoch)):
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            raise ValueError(f"{name} must be a non-negative integer")
    statement: dict[str, Any] = {
        "schema_id": STATEMENT_SCHEMA,
        "authority_id": authority_id,
        "key_id": key_id,
        "owner_id": owner_id,
        "seq": seq,
        "policy_epoch": policy_epoch,
        "revocation_epoch": revocation_epoch,
        "issued_at": _ts(_aware(issued_at, "issued_at")),
    }
    statement["signature"] = private_key.sign(_statement_message(statement)).hex()
    return statement


class ConsumptionAnchor(Protocol):
    """Append-only record held outside the owner's database."""

    def records(self) -> list[dict[str, Any]]: ...

    def append(self, kind: str, body: Mapping[str, Any]) -> int: ...

    def lock(self) -> Any: ...


class FileConsumptionAnchor:
    """Reference anchor: an fsync'd, hash-chained JSONL file (single host)."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=True)
        self._lock_path = Path(str(self.path) + ".lock")
        self._lock_path.touch(exist_ok=True)

    def lock(self) -> _FileLock:
        return _FileLock(self._lock_path)

    def records(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        prev = "0" * 64
        for i, line in enumerate(self.path.read_text(encoding="utf-8").splitlines()):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                raise HardenedCommitRefused("anchor_corrupt") from None
            if not isinstance(rec, dict) or set(rec) != {"schema_id", "seq", "prev", "kind", "body", "hash"}:
                raise HardenedCommitRefused("anchor_corrupt")
            if rec["schema_id"] != ANCHOR_SCHEMA or rec["seq"] != i + 1 or rec["prev"] != prev:
                raise HardenedCommitRefused("anchor_corrupt")
            if rec["hash"] != _record_hash(rec):
                raise HardenedCommitRefused("anchor_corrupt")
            prev = rec["hash"]
            out.append(rec)
        return out

    def append(self, kind: str, body: Mapping[str, Any]) -> int:
        existing = self.records()
        rec: dict[str, Any] = {
            "schema_id": ANCHOR_SCHEMA,
            "seq": len(existing) + 1,
            "prev": existing[-1]["hash"] if existing else "0" * 64,
            "kind": kind,
            "body": dict(body),
        }
        rec["hash"] = _record_hash(rec)
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        return int(rec["seq"])


def _record_hash(rec: Mapping[str, Any]) -> str:
    body = {k: rec[k] for k in ("schema_id", "seq", "prev", "kind", "body")}
    return hashlib.sha256(canonicalize(body, JCS_RFC8785).encode()).hexdigest()


class _FileLock:
    def __init__(self, path: Path):
        self.path = path
        self.fh: Any = None

    def __enter__(self) -> _FileLock:
        self.fh = open(self.path, "a+")  # noqa: SIM115 - released in __exit__
        fcntl.flock(self.fh.fileno(), fcntl.LOCK_EX)
        return self

    def __exit__(self, *exc: object) -> None:
        fcntl.flock(self.fh.fileno(), fcntl.LOCK_UN)
        self.fh.close()


class HardenedCounterOwner:
    """Wraps a canonical ProtectedCounterOwner; see the module docstring."""

    def __init__(
        self,
        inner: ProtectedCounterOwner,
        *,
        clock: Callable[[], datetime],
        authority_feed: Callable[[], Mapping[str, Any]],
        authority_keys: Mapping[str, Mapping[str, bytes]],
        anchor: ConsumptionAnchor,
        max_statement_age: timedelta,
        clock_tolerance: timedelta = timedelta(0),
    ):
        if not isinstance(inner, ProtectedCounterOwner):
            raise TypeError("inner must be a ProtectedCounterOwner")
        if not authority_keys:
            raise ValueError("at least one authority key is required")
        if max_statement_age <= timedelta(0) or clock_tolerance < timedelta(0):
            raise ValueError("max_statement_age must be positive and clock_tolerance non-negative")
        self.inner = inner
        self.clock = clock
        self.authority_feed = authority_feed
        self.anchor = anchor
        self.max_statement_age = max_statement_age
        self.clock_tolerance = clock_tolerance
        self.authority_keys: dict[str, dict[str, Ed25519PublicKey]] = {
            aid: {kid: Ed25519PublicKey.from_public_bytes(raw) for kid, raw in keys.items()}
            for aid, keys in authority_keys.items()
        }

    # -- owner-side reads -------------------------------------------------
    def _db_rows(self, sql: str, args: tuple[Any, ...] = ()) -> list[tuple[Any, ...]]:
        conn = sqlite3.connect(f"file:{self.inner.path}?mode=ro", uri=True)
        try:
            return list(conn.execute(sql, args).fetchall())
        finally:
            conn.close()

    def _db_consumed(self) -> set[str]:
        return {r[0] for r in self._db_rows("SELECT grant_id FROM grants_consumed")}

    @staticmethod
    def _live(records: list[dict[str, Any]]) -> set[str]:
        """Grants whose most recent anchor record is a consumption (not an abort)."""
        last: dict[str, str] = {}
        for r in records:
            if r["kind"] in ("consume", "abort"):
                last[r["body"]["grant_id"]] = r["kind"]
        return {g for g, kind in last.items() if kind == "consume"}

    def pending_reconciliation(self) -> list[str]:
        """Anchored, non-aborted grants missing from the database (needs a human)."""
        return sorted(self._live(self.anchor.records()) - self._db_consumed())

    # -- authority statement ---------------------------------------------
    def _check_statement(
        self, statement: Mapping[str, Any], now: datetime, records: list[dict[str, Any]]
    ) -> tuple[int, int, bool]:
        if not isinstance(statement, Mapping) or set(statement) != _STATEMENT_FIELDS:
            raise HardenedCommitRefused("authority_statement_shape_invalid")
        if statement["schema_id"] != STATEMENT_SCHEMA:
            raise HardenedCommitRefused("authority_statement_schema_unknown")
        if statement["owner_id"] != self.inner.owner_id:
            raise HardenedCommitRefused("authority_statement_owner_mismatch")
        for f in ("seq", "policy_epoch", "revocation_epoch"):
            v = statement[f]
            if isinstance(v, bool) or not isinstance(v, int) or v < 0:
                raise HardenedCommitRefused(f"authority_statement_{f}_invalid")
        key = self.authority_keys.get(statement["authority_id"], {}).get(statement["key_id"])
        if key is None:
            raise HardenedCommitRefused("authority_key_unknown")
        sig = statement["signature"]
        if not isinstance(sig, str) or len(sig) != 128:
            raise HardenedCommitRefused("authority_statement_signature_invalid")
        try:
            key.verify(bytes.fromhex(sig), _statement_message(statement))
        except (InvalidSignature, ValueError):
            raise HardenedCommitRefused("authority_statement_signature_invalid") from None
        issued = _parse(statement["issued_at"], "issued_at")
        if issued > now + self.clock_tolerance:
            raise HardenedCommitRefused("authority_statement_from_future")
        if now - issued > self.max_statement_age:
            raise HardenedCommitRefused("authority_statement_stale")

        accepted = [r["body"] for r in records if r["kind"] == "statement"]
        is_new = True
        if accepted:
            last = accepted[-1]
            if statement["seq"] < last["seq"]:
                raise HardenedCommitRefused("authority_statement_rollback")
            if statement["seq"] == last["seq"]:
                if (statement["policy_epoch"], statement["revocation_epoch"]) != (
                    last["policy_epoch"],
                    last["revocation_epoch"],
                ):
                    raise HardenedCommitRefused("authority_statement_conflict")
                is_new = False
            if (
                statement["policy_epoch"] < last["policy_epoch"]
                or statement["revocation_epoch"] < last["revocation_epoch"]
            ):
                raise HardenedCommitRefused("authority_epoch_rollback")
        return int(statement["policy_epoch"]), int(statement["revocation_epoch"]), is_new

    # -- commit ----------------------------------------------------------
    def commit_increment(
        self,
        proposal: Mapping[str, Any],
        grant: Mapping[str, Any],
        *,
        in_transaction: Callable[[sqlite3.Connection, Mapping[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        """Commit one increment with owner-established time, authority and consumption.

        ``in_transaction`` is passed to the canonical owner (R1 decision D1): it runs inside
        the owner's database transaction, so a ledger entry appended there commits with the
        effect. If it refuses, the effect rolls back and the anchor records an abort.
        """
        try:
            validate_proposal(proposal)
            digest = proposal_digest(proposal)
            self.inner._validate_grant_shape(grant)
        except ProtectedCommitRejected as exc:
            raise HardenedCommitRefused(str(exc)) from None

        with self.anchor.lock():
            now = _aware(self.clock(), "clock")
            records = self.anchor.records()
            authority_statement = self.authority_feed()

            consume_times = [_parse(r["body"]["at"], "anchor_at") for r in records if r["kind"] == "consume"]
            if consume_times and now < max(consume_times) - self.clock_tolerance:
                raise HardenedCommitRefused("clock_regression")

            policy_epoch, revocation_epoch, statement_is_new = self._check_statement(
                authority_statement, now, records
            )

            live = self._live(records)
            db_consumed = self._db_consumed()
            if live - db_consumed:
                raise HardenedCommitRefused("state_rollback_detected")

            prior = self._db_rows(
                "SELECT grant_id FROM operations WHERE operation_id = ?",
                (proposal["operation_id"],),
            )
            if prior:
                # Exact retry: the canonical owner returns the stored result without a new effect.
                return self._inner_commit(
                    proposal, grant, now, policy_epoch, revocation_epoch, in_transaction
                )

            if grant["grant_id"] in live or grant["grant_id"] in db_consumed:
                raise HardenedCommitRefused("grant_already_consumed")

            try:
                self.inner._validate_grant_for_new_effect(
                    grant,
                    proposal,
                    digest,
                    now=now,
                    current_policy_epoch=policy_epoch,
                    current_revocation_epoch=revocation_epoch,
                )
            except ProtectedCommitRejected as exc:
                raise HardenedCommitRefused(str(exc)) from None

            if statement_is_new:
                self.anchor.append(
                    "statement",
                    {k: authority_statement[k] for k in (*_STATEMENT_SIGNED, "signature")},
                )
            anchor_seq = self.anchor.append(
                "consume",
                {
                    "grant_id": grant["grant_id"],
                    "operation_id": proposal["operation_id"],
                    "proposal_digest": digest,
                    "at": _ts(now),
                },
            )
            try:
                result = self._inner_commit(
                    proposal, grant, now, policy_epoch, revocation_epoch, in_transaction
                )
            except Exception:
                if grant["grant_id"] not in self._db_consumed():
                    self.anchor.append("abort", {"grant_id": grant["grant_id"], "anchor_seq": anchor_seq})
                raise
            result = dict(result)
            result["anchor_seq"] = anchor_seq
            return result

    def _inner_commit(
        self,
        proposal: Mapping[str, Any],
        grant: Mapping[str, Any],
        now: datetime,
        policy_epoch: int,
        revocation_epoch: int,
        in_transaction: Callable[[sqlite3.Connection, Mapping[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        try:
            return self.inner.commit_increment(
                proposal,
                grant,
                now=now,
                current_policy_epoch=policy_epoch,
                current_revocation_epoch=revocation_epoch,
                in_transaction=in_transaction,
            )
        except ProtectedCommitRejected as exc:
            raise HardenedCommitRefused(str(exc)) from None
