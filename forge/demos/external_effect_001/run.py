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
from core.authority.protected_commit import ProtectedCounterOwner, issue_grant

NOW = datetime(2026, 11, 30, 2, 0, tzinfo=timezone.utc)
PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x71" * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)


def digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def write_json(path: Path, value) -> None:
    path.write_text(canonicalize(value, JCS_RFC8785) + "\n", encoding="utf-8")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class RemoteFixture:
    def __init__(self):
        self.applied = {}
        self.apply_count = 0

    def dispatch(self, dispatch_id: str, payload: dict, *, lose_ack: bool = False):
        if dispatch_id not in self.applied:
            self.applied[dispatch_id] = dict(payload)
            self.apply_count += 1
        if lose_ack:
            raise TimeoutError("synthetic acknowledgement loss")
        return {"dispatch_id": dispatch_id, "applied": True}

    def query(self, dispatch_id: str):
        return {"dispatch_id": dispatch_id, "applied": dispatch_id in self.applied}


def build(output: Path) -> dict:
    if output.exists():
        shutil.rmtree(output)
    output.mkdir(parents=True)

    proposal = {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": JCS_RFC8785,
        "environment_hash": "f" * 64,
        "operation_id": "external-demo-op-001",
        "resource_id": "counter:external-demo",
        "verb": "counter.increment",
        "typed_args": {"amount": 1},
        "preconditions": {},
        "origin_metadata": {"source": "external_effect_001", "authority": "none"},
    }
    grant = issue_grant(
        PRIVATE_KEY,
        grant_id="external-demo-grant-001",
        issuer_id="issuer:external-demo",
        issuer_key_id="key:external-demo-1",
        principal_id="principal:external-demo",
        owner_id="owner:external-demo",
        proposal=proposal,
        policy_epoch=1,
        revocation_epoch=0,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=5),
        nonce="nonce-external-demo-001",
    )

    with tempfile.TemporaryDirectory(prefix="cathedral-external-effect-") as td:
        owner = ProtectedCounterOwner(
            Path(td) / "owner.sqlite",
            owner_id="owner:external-demo",
            issuer_keys={"issuer:external-demo": {"key:external-demo-1": PUBLIC_KEY}},
        )
        committed = owner.commit_increment(
            proposal,
            grant,
            now=NOW,
            current_policy_epoch=1,
            current_revocation_epoch=0,
        )
        prepared = owner.get_external_effect(committed["outbox_id"])
        dispatched = owner.dispatch_external_effect(
            committed["outbox_id"],
            dispatch_id="dispatch-external-demo-001",
            now=NOW + timedelta(seconds=1),
        )

        remote = RemoteFixture()
        try:
            remote.dispatch(dispatched["dispatch_id"], dispatched["payload"], lose_ack=True)
        except TimeoutError:
            pass
        else:
            raise AssertionError("synthetic lost-ack path did not raise")

        unknown = owner.record_external_observation(
            committed["outbox_id"],
            observation_id="obs-external-demo-timeout",
            status="UNKNOWN_EFFECT",
            evidence_digest=digest("synthetic-lost-ack"),
            now=NOW + timedelta(seconds=2),
        )

        retry = owner.dispatch_external_effect(
            committed["outbox_id"],
            dispatch_id="dispatch-external-demo-001",
            now=NOW + timedelta(seconds=3),
        )
        remote.dispatch(retry["dispatch_id"], retry["payload"])
        query = remote.query(retry["dispatch_id"])

        confirmed = owner.record_external_observation(
            committed["outbox_id"],
            observation_id="obs-external-demo-query",
            status="CONFIRMED",
            evidence_digest=digest("synthetic-query-confirmed"),
            now=NOW + timedelta(seconds=4),
        )

        result = {
            "local_commit_status": committed["status"],
            "prepared": prepared,
            "dispatched": dispatched,
            "unknown": unknown,
            "confirmed": confirmed,
            "remote_query": query,
            "remote_apply_count": remote.apply_count,
        }

    write_json(output / "proposal.json", proposal)
    write_json(output / "grant.json", grant)
    write_json(output / "result.json", result)

    files = ["grant.json", "proposal.json", "result.json"]
    manifest = {
        "schema_id": "cathedral.external_effect.demo_manifest.v1",
        "demo_id": "external_effect_001",
        "canonical_profile": JCS_RFC8785,
        "synthetic_fixture_key": True,
        "artifacts": {name: sha256_file(output / name) for name in files},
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
