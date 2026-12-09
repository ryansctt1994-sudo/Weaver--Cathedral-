from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.authority.protected_commit import ProtectedCounterOwner, issue_grant

NOW = datetime(2026, 11, 29, 23, 0, tzinfo=timezone.utc)
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def ledger_probe(conn, result) -> None:
    """Stands in for a ledger append in the owner's transaction (R1 D1)."""
    conn.execute("CREATE TABLE IF NOT EXISTS ledger_probe (operation_id TEXT NOT NULL)")
    conn.execute("INSERT INTO ledger_probe VALUES (?)", (result["operation_id"],))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("db", type=Path)
    parser.add_argument(
        "checkpoint",
        choices=["after_grant", "after_state", "after_journal", "after_outbox", "after_ledger"],
    )
    args = parser.parse_args()

    proposal = {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": "jcs.rfc8785",
        "environment_hash": "a" * 64,
        "operation_id": "op-001",
        "resource_id": "counter:demo",
        "verb": "counter.increment",
        "typed_args": {"amount": 1},
        "preconditions": {},
        "origin_metadata": {"source": "process-crash-worker"},
    }
    grant = issue_grant(
        PRIVATE_KEY,
        grant_id="grant-001",
        issuer_id="issuer:human",
        issuer_key_id="key:test-1",
        principal_id="principal:operator",
        owner_id="owner:counter",
        proposal=proposal,
        policy_epoch=7,
        revocation_epoch=3,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=5),
        nonce="nonce-grant-001",
    )
    owner = ProtectedCounterOwner(
        args.db,
        owner_id="owner:counter",
        issuer_keys={"issuer:human": {"key:test-1": PUBLIC_KEY}},
    )
    owner.commit_increment(
        proposal,
        grant,
        now=NOW,
        current_policy_epoch=7,
        current_revocation_epoch=3,
        in_transaction=ledger_probe if args.checkpoint == "after_ledger" else None,
        _crash_at=args.checkpoint,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
