from __future__ import annotations

import argparse
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.authority.canonical import JCS_RFC8785, canonicalize
from core.authority.protected_commit import ProtectedCounterOwner, issue_grant

NOW = datetime(2026, 11, 30, 0, 30, tzinfo=timezone.utc)


def write_json(path: Path, value) -> None:
    path.write_text(canonicalize(value, JCS_RFC8785) + "\n", encoding="utf-8")


def cmd_propose(args) -> None:
    proposal = {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": JCS_RFC8785,
        "environment_hash": "d" * 64,
        "operation_id": "os-isolation-op-001",
        "resource_id": "counter:os-isolation",
        "verb": "counter.increment",
        "typed_args": {"amount": 1},
        "preconditions": {},
        "origin_metadata": {"source": "os-isolation-proposer", "authority": "none"},
    }
    write_json(args.out, proposal)


def cmd_issue(args) -> None:
    proposal = json.loads(args.proposal.read_text(encoding="utf-8"))
    seed = bytes.fromhex(args.private_seed.read_text(encoding="utf-8").strip())
    private_key = Ed25519PrivateKey.from_private_bytes(seed)
    grant = issue_grant(
        private_key,
        grant_id="os-isolation-grant-001",
        issuer_id="issuer:os-isolation",
        issuer_key_id="key:os-isolation-1",
        principal_id="principal:os-isolation-operator",
        owner_id="owner:os-isolation",
        proposal=proposal,
        policy_epoch=1,
        revocation_epoch=0,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=5),
        nonce="nonce-os-isolation-001",
    )
    write_json(args.out, grant)


def cmd_commit(args) -> None:
    proposal = json.loads(args.proposal.read_text(encoding="utf-8"))
    grant = json.loads(args.grant.read_text(encoding="utf-8"))
    public_key = bytes.fromhex(args.public_key.read_text(encoding="utf-8").strip())
    owner = ProtectedCounterOwner(
        args.db,
        owner_id="owner:os-isolation",
        issuer_keys={"issuer:os-isolation": {"key:os-isolation-1": public_key}},
    )
    result = owner.commit_increment(
        proposal,
        grant,
        now=NOW,
        current_policy_epoch=1,
        current_revocation_epoch=0,
    )
    write_json(
        args.out,
        {
            "result": result,
            "counter_value": owner.get_counter("counter:os-isolation"),
            "table_counts": owner.table_counts(),
        },
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("propose")
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_propose)

    p = sub.add_parser("issue")
    p.add_argument("--proposal", type=Path, required=True)
    p.add_argument("--private-seed", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_issue)

    p = sub.add_parser("commit")
    p.add_argument("--proposal", type=Path, required=True)
    p.add_argument("--grant", type=Path, required=True)
    p.add_argument("--public-key", type=Path, required=True)
    p.add_argument("--db", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    p.set_defaults(func=cmd_commit)

    args = parser.parse_args()
    args.func(args)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
