from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.authority.protected_commit import (
    ProtectedCommitRejected,
    ProtectedCounterOwner,
    issue_grant,
)

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x61" * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
NOW = datetime(2026, 11, 30, 1, 0, tzinfo=timezone.utc)


def digest(label: str) -> str:
    return hashlib.sha256(label.encode("utf-8")).hexdigest()


def proposal() -> dict:
    return {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": "jcs.rfc8785",
        "environment_hash": "e" * 64,
        "operation_id": "external-op-001",
        "resource_id": "counter:external",
        "verb": "counter.increment",
        "typed_args": {"amount": 1},
        "preconditions": {},
        "origin_metadata": {"source": "external-effect-tests"},
    }


def committed_owner(tmp_path):
    p = proposal()
    grant = issue_grant(
        PRIVATE_KEY,
        grant_id="external-grant-001",
        issuer_id="issuer:external",
        issuer_key_id="key:external-1",
        principal_id="principal:external",
        owner_id="owner:external",
        proposal=p,
        policy_epoch=2,
        revocation_epoch=0,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=5),
        nonce="nonce-external-001",
    )
    owner = ProtectedCounterOwner(
        tmp_path / "owner.sqlite",
        owner_id="owner:external",
        issuer_keys={"issuer:external": {"key:external-1": PUBLIC_KEY}},
    )
    result = owner.commit_increment(
        p,
        grant,
        now=NOW,
        current_policy_epoch=2,
        current_revocation_epoch=0,
    )
    return owner, result


def test_local_commit_starts_prepared_and_does_not_imply_observation(tmp_path):
    owner, result = committed_owner(tmp_path)

    assert result["external_effect_status"] == "PREPARED"
    state = owner.get_external_effect(result["outbox_id"])
    assert state["status"] == "PREPARED"
    assert state["dispatch_id"] is None
    assert state["last_observation_id"] is None


def test_observation_before_dispatch_is_rejected(tmp_path):
    owner, result = committed_owner(tmp_path)

    with pytest.raises(ProtectedCommitRejected, match="effect_not_dispatched"):
        owner.record_external_observation(
            result["outbox_id"],
            observation_id="obs-too-early",
            status="CONFIRMED",
            evidence_digest=digest("too-early"),
            now=NOW,
        )


def test_dispatch_is_idempotent_and_binds_one_dispatch_id(tmp_path):
    owner, result = committed_owner(tmp_path)
    outbox_id = result["outbox_id"]

    first = owner.dispatch_external_effect(outbox_id, dispatch_id="dispatch-001", now=NOW)
    retry = owner.dispatch_external_effect(
        outbox_id,
        dispatch_id="dispatch-001",
        now=NOW + timedelta(seconds=1),
    )

    assert first["status"] == "DISPATCHED"
    assert retry["status"] == "DISPATCHED"
    assert retry["dispatch_id"] == "dispatch-001"
    assert retry["payload"]["operation_id"] == "external-op-001"

    with pytest.raises(ProtectedCommitRejected, match="dispatch_id_conflict"):
        owner.dispatch_external_effect(
            outbox_id,
            dispatch_id="dispatch-002",
            now=NOW + timedelta(seconds=2),
        )


def test_unknown_effect_can_later_resolve_to_confirmed(tmp_path):
    owner, result = committed_owner(tmp_path)
    outbox_id = result["outbox_id"]
    owner.dispatch_external_effect(outbox_id, dispatch_id="dispatch-001", now=NOW)

    unknown = owner.record_external_observation(
        outbox_id,
        observation_id="obs-timeout",
        status="UNKNOWN_EFFECT",
        evidence_digest=digest("transport-timeout"),
        now=NOW + timedelta(seconds=1),
    )
    assert unknown["status"] == "UNKNOWN_EFFECT"

    confirmed = owner.record_external_observation(
        outbox_id,
        observation_id="obs-query-confirmed",
        status="CONFIRMED",
        evidence_digest=digest("remote-query-confirmed"),
        now=NOW + timedelta(seconds=2),
    )
    assert confirmed["status"] == "CONFIRMED"
    assert confirmed["last_observation_id"] == "obs-query-confirmed"

    # Exact observation retry is idempotent.
    same = owner.record_external_observation(
        outbox_id,
        observation_id="obs-query-confirmed",
        status="CONFIRMED",
        evidence_digest=digest("remote-query-confirmed"),
        now=NOW + timedelta(seconds=3),
    )
    assert same["status"] == "CONFIRMED"

    # A conflicting new observation cannot rewrite a terminal verdict.
    with pytest.raises(ProtectedCommitRejected, match="effect_terminal"):
        owner.record_external_observation(
            outbox_id,
            observation_id="obs-conflicting-reject",
            status="REJECTED",
            evidence_digest=digest("conflicting-reject"),
            now=NOW + timedelta(seconds=4),
        )


def test_unknown_effect_can_later_resolve_to_rejected(tmp_path):
    owner, result = committed_owner(tmp_path)
    outbox_id = result["outbox_id"]
    owner.dispatch_external_effect(outbox_id, dispatch_id="dispatch-001", now=NOW)
    owner.record_external_observation(
        outbox_id,
        observation_id="obs-timeout",
        status="UNKNOWN_EFFECT",
        evidence_digest=digest("timeout"),
        now=NOW + timedelta(seconds=1),
    )

    rejected = owner.record_external_observation(
        outbox_id,
        observation_id="obs-query-rejected",
        status="REJECTED",
        evidence_digest=digest("remote-query-rejected"),
        now=NOW + timedelta(seconds=2),
    )
    assert rejected["status"] == "REJECTED"


def test_observation_id_is_bound_to_status_and_evidence(tmp_path):
    owner, result = committed_owner(tmp_path)
    outbox_id = result["outbox_id"]
    owner.dispatch_external_effect(outbox_id, dispatch_id="dispatch-001", now=NOW)
    owner.record_external_observation(
        outbox_id,
        observation_id="obs-001",
        status="UNKNOWN_EFFECT",
        evidence_digest=digest("timeout-a"),
        now=NOW + timedelta(seconds=1),
    )

    with pytest.raises(ProtectedCommitRejected, match="observation_id_conflict"):
        owner.record_external_observation(
            outbox_id,
            observation_id="obs-001",
            status="UNKNOWN_EFFECT",
            evidence_digest=digest("timeout-b"),
            now=NOW + timedelta(seconds=2),
        )


class FakeIdempotentRemote:
    def __init__(self):
        self.applied: dict[str, dict] = {}
        self.apply_count = 0

    def dispatch(self, dispatch_id: str, payload: dict, *, lose_ack: bool = False) -> dict:
        if dispatch_id not in self.applied:
            self.applied[dispatch_id] = dict(payload)
            self.apply_count += 1
        if lose_ack:
            raise TimeoutError("ack lost after remote application")
        return {"dispatch_id": dispatch_id, "applied": True}

    def query(self, dispatch_id: str) -> dict:
        return {"dispatch_id": dispatch_id, "applied": dispatch_id in self.applied}


def test_lost_ack_remains_unknown_until_query_and_remote_idempotency_prevents_duplicate_effect(tmp_path):
    owner, result = committed_owner(tmp_path)
    outbox_id = result["outbox_id"]
    dispatch_id = "dispatch-loss-001"
    remote = FakeIdempotentRemote()

    dispatch = owner.dispatch_external_effect(outbox_id, dispatch_id=dispatch_id, now=NOW)
    with pytest.raises(TimeoutError):
        remote.dispatch(dispatch_id, dispatch["payload"], lose_ack=True)

    owner.record_external_observation(
        outbox_id,
        observation_id="obs-lost-ack",
        status="UNKNOWN_EFFECT",
        evidence_digest=digest("ack-lost"),
        now=NOW + timedelta(seconds=1),
    )
    assert owner.get_external_effect(outbox_id)["status"] == "UNKNOWN_EFFECT"

    # Retrying the same logical dispatch remains bound to the same idempotency key.
    retry = owner.dispatch_external_effect(
        outbox_id,
        dispatch_id=dispatch_id,
        now=NOW + timedelta(seconds=2),
    )
    remote.dispatch(dispatch_id, retry["payload"])
    assert remote.apply_count == 1

    query = remote.query(dispatch_id)
    assert query["applied"] is True
    final = owner.record_external_observation(
        outbox_id,
        observation_id="obs-remote-query",
        status="CONFIRMED",
        evidence_digest=digest("remote-query-applied"),
        now=NOW + timedelta(seconds=3),
    )
    assert final["status"] == "CONFIRMED"


def test_invalid_external_inputs_fail_closed(tmp_path):
    owner, result = committed_owner(tmp_path)

    with pytest.raises(ProtectedCommitRejected, match="outbox_unknown"):
        owner.dispatch_external_effect("outbox:missing", dispatch_id="dispatch-001", now=NOW)

    owner.dispatch_external_effect(result["outbox_id"], dispatch_id="dispatch-001", now=NOW)

    with pytest.raises(ProtectedCommitRejected, match="external_status_invalid"):
        owner.record_external_observation(
            result["outbox_id"],
            observation_id="obs-invalid",
            status="SUCCESS",
            evidence_digest=digest("invalid"),
            now=NOW,
        )

    with pytest.raises(ProtectedCommitRejected, match="evidence_digest_invalid"):
        owner.record_external_observation(
            result["outbox_id"],
            observation_id="obs-invalid-digest",
            status="UNKNOWN_EFFECT",
            evidence_digest="not-a-digest",
            now=NOW,
        )
