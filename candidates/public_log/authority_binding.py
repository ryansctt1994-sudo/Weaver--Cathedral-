"""Bind revocation state and spent overrides into what the public log witnesses.

PROTOTYPE (sandbox only, CANDIDATE_UNRATIFIED). Mock log only; nothing is
submitted to any real log.

Two additions on top of PublicLogAnchor:

1. Authority statements on the log. The authority (the revoker) publishes every
   signed policy/revocation statement to the public log under its own key
   BEFORE serving it. LogBoundAuthorityFeed wraps the owner's authority feed:
   the statement it hands the owner must be the NEWEST statement that any pinned
   authority key has put on the log. An older statement, even a correctly signed
   one that is still inside max_statement_age, is refused. So a rolled-back
   anchor plus a replayed feed cannot lower the revocation epoch, and the owner
   no longer depends on the feed being current (PC-H residual R2 becomes "as
   current as the log").

2. Spent overrides on the log. LogWitnessedReplayStore implements the gate's
   replay-cache interface on top of a PublicLogAnchor: spending an override
   nonce is an anchor record, published before it counts. Restoring an older
   replay state is caught like any other anchor rollback, so a spent override
   cannot be used a second time to get past a VETO.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from candidates.pc_hardened.hardened_commit import HardenedCommitRefused, _statement_message
from candidates.public_log.log_anchor import (
    LogUnavailable,
    MockTransparencyLog,
    PublicLogAnchor,
    _leaf,
    _raw,
    merkle_root,
)

STATEMENT_LOG_DOMAIN = b"cathedral.authority_statement.log-entry.v1\n"


def verified_log_view(log: MockTransparencyLog, log_pub: Ed25519PublicKey) -> list[dict[str, str]]:
    try:
        cp = log.checkpoint()
        entries = log.read(0, cp["size"])
    except LogUnavailable:
        raise HardenedCommitRefused("witness_log_unreachable") from None
    body = f"mock-log\n{cp['size']}\n{cp['root']}\n".encode()
    try:
        log_pub.verify(bytes.fromhex(cp["signature"]), body)
    except (InvalidSignature, ValueError):
        raise HardenedCommitRefused("witness_log_checkpoint_invalid") from None
    if len(entries) != cp["size"] or merkle_root([_leaf(e) for e in entries]).hex() != cp["root"]:
        raise HardenedCommitRefused("witness_log_inconsistent")
    return entries


def statement_log_digest(statement: Mapping[str, Any]) -> str:
    """Domain-separated digest of the signed statement fields plus its signature."""
    return hashlib.sha256(
        STATEMENT_LOG_DOMAIN + _statement_message(statement) + bytes.fromhex(str(statement["signature"]))
    ).hexdigest()


def publish_authority_statement(
    log: MockTransparencyLog, authority_key: Ed25519PrivateKey, statement: Mapping[str, Any]
) -> int:
    """Authority side: put the statement on the log before anyone is served it."""
    digest = statement_log_digest(statement)
    sig = authority_key.sign(bytes.fromhex(digest)).hex()
    return log.submit(digest, sig, _raw(authority_key.public_key()).hex())


class LogBoundAuthorityFeed:
    """Owner side: only the newest logged authority statement is accepted."""

    def __init__(
        self,
        feed: Callable[[], Mapping[str, Any]],
        *,
        log: MockTransparencyLog,
        log_public_key: bytes,
        authority_public_keys: list[bytes],
    ):
        self.feed = feed
        self.log = log
        self._log_pub = Ed25519PublicKey.from_public_bytes(log_public_key)
        self._auth_hex = {k.hex() for k in authority_public_keys}

    def __call__(self) -> Mapping[str, Any]:
        statement = self.feed()
        if not isinstance(statement, Mapping) or "signature" not in statement:
            raise HardenedCommitRefused("authority_statement_shape_invalid")
        try:
            digest = statement_log_digest(statement)
        except (KeyError, TypeError, ValueError):
            raise HardenedCommitRefused("authority_statement_shape_invalid") from None
        logged: list[str] = []
        for e in verified_log_view(self.log, self._log_pub):
            if e["public_key"] not in self._auth_hex:
                continue
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["public_key"])).verify(
                    bytes.fromhex(e["signature"]), bytes.fromhex(e["digest"])
                )
            except (InvalidSignature, ValueError):
                continue
            logged.append(e["digest"])
        if not logged:
            raise HardenedCommitRefused("authority_log_empty")
        if digest == logged[-1]:
            return statement
        if digest in logged:
            raise HardenedCommitRefused("authority_statement_superseded")
        raise HardenedCommitRefused("authority_statement_not_on_log")


class LogWitnessedReplayStore:
    """Gate replay-cache interface whose spent nonces live in a PublicLogAnchor."""

    def __init__(self, anchor: PublicLogAnchor):
        self.anchor = anchor

    def _spent(self) -> set[str]:
        return {r["body"]["nonce"] for r in self.anchor.records() if r["kind"] == "override_spent"}

    def check_and_store(self, nonce: str, *, expires_at: datetime | None = None) -> bool:
        if not isinstance(nonce, str) or not nonce:
            raise ValueError("nonce must be a non-empty string")
        with self.anchor.lock():
            if nonce in self._spent():
                return False
            self.anchor.append(
                "override_spent",
                {"nonce": nonce, "expires_at": None if expires_at is None else expires_at.isoformat()},
            )
            return True

    def contains(self, nonce: str) -> bool:
        return nonce in self._spent()

    def prune_expired(self, now: datetime) -> int:
        return 0  # spent records stay on the log; pruning the local cache is a later step (PROPOSED)
