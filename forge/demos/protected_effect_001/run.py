from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.authority.canonical import JCS_RFC8785, canonicalize
from core.authority.protected_commit import (
    ProtectedCommitRejected,
    ProtectedCounterOwner,
    issue_grant,
)

NOW = datetime(2026, 11, 29, 23, 30, tzinfo=timezone.utc)
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x31" * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def proposal(operation_id: str = "demo-op-001", amount: int = 1) -> dict:
    return {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": JCS_RFC8785,
        "environment_hash": "b" * 64,
        "operation_id": operation_id,
        "resource_id": "counter:protected-effect-demo",
        "verb": "counter.increment",
        "typed_args": {"amount": amount},
        "preconditions": {},
        "origin_metadata": {"source": "protected_effect_001", "authority": "none"},
    }


def make_owner(path: Path) -> ProtectedCounterOwner:
    return ProtectedCounterOwner(
        path,
        owner_id="owner:protected-counter",
        issuer_keys={"issuer:demo-human": {"key:fixture-1": PUBLIC_KEY}},
    )


def grant_for(p: dict, *, grant_id: str = "demo-grant-001", expires_at: datetime | None = None) -> dict:
    return issue_grant(
        PRIVATE_KEY,
        grant_id=grant_id,
        issuer_id="issuer:demo-human",
        issuer_key_id="key:fixture-1",
        principal_id="principal:demo-operator",
        owner_id="owner:protected-counter",
        proposal=p,
        policy_epoch=11,
        revocation_epoch=4,
        not_before=NOW - timedelta(seconds=1),
        expires_at=expires_at or NOW + timedelta(minutes=5),
        nonce=f"nonce-{grant_id}",
    )


def commit(owner: ProtectedCounterOwner, p: dict, grant: dict, **kwargs) -> dict:
    return owner.commit_increment(
        p,
        grant,
        now=kwargs.pop("now", NOW),
        current_policy_epoch=11,
        current_revocation_epoch=4,
        **kwargs,
    )


def rejected_code(fn) -> str:
    try:
        fn()
    except ProtectedCommitRejected as exc:
        return exc.code
    raise AssertionError("negative case unexpectedly committed")


def write_json(path: Path, value) -> None:
    path.write_text(canonicalize(value, JCS_RFC8785) + "\n", encoding="utf-8")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build(output: Path) -> dict:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)

    with tempfile.TemporaryDirectory(prefix="cathedral-protected-effect-") as td:
        db = Path(td) / "owner.sqlite"
        owner = make_owner(db)
        p = proposal()
        grant = grant_for(p)

        first = commit(owner, p, grant)
        retry = commit(owner, p, grant, now=NOW + timedelta(minutes=10))

        forged = dict(grant)
        forged["signature"] = "0" * 128
        forged_owner = make_owner(Path(td) / "forged.sqlite")

        changed_p = proposal(operation_id="demo-op-002", amount=2)
        changed_owner = make_owner(Path(td) / "changed.sqlite")

        expired_p = proposal(operation_id="demo-op-003")
        expired_grant = grant_for(
            expired_p,
            grant_id="demo-grant-expired",
            expires_at=NOW - timedelta(microseconds=1),
        )
        expired_owner = make_owner(Path(td) / "expired.sqlite")

        fault_p = proposal(operation_id="demo-op-004")
        fault_grant = grant_for(fault_p, grant_id="demo-grant-fault")
        fault_owner = make_owner(Path(td) / "fault.sqlite")
        try:
            commit(fault_owner, fault_p, fault_grant, _fault_at="after_journal")
        except RuntimeError as exc:
            fault_code = str(exc)
        else:
            raise AssertionError("fault injection unexpectedly committed")

        negatives = {
            "forged_signature": rejected_code(lambda: commit(forged_owner, p, forged)),
            "changed_proposal": rejected_code(lambda: commit(changed_owner, changed_p, grant)),
            "expired_grant": rejected_code(lambda: commit(expired_owner, expired_p, expired_grant)),
            "fault_after_journal": {
                "exception": fault_code,
                "counter_value": fault_owner.get_counter("counter:protected-effect-demo"),
                "table_counts": fault_owner.table_counts(),
            },
        }

        result = {
            "first": first,
            "retry": retry,
            "counter_value": owner.get_counter("counter:protected-effect-demo"),
            "table_counts": owner.table_counts(),
        }

    write_json(output / "proposal.json", p)
    write_json(output / "grant.json", grant)
    write_json(output / "result.json", result)
    write_json(output / "negative_cases.json", negatives)

    artifact_names = ["grant.json", "negative_cases.json", "proposal.json", "result.json"]
    manifest = {
        "schema_id": "cathedral.protected_effect.demo_manifest.v1",
        "demo_id": "protected_effect_001",
        "canonical_profile": JCS_RFC8785,
        "synthetic_fixture_key": True,
        "artifacts": {name: sha256_file(output / name) for name in artifact_names},
    }
    write_json(output / "MANIFEST.json", manifest)
    return manifest


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    manifest = build(args.output)
    print(canonicalize(manifest, JCS_RFC8785))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
