from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.authority.protected_commit import (
    ProtectedCommitRejected,
    ProtectedCounterOwner,
    issue_grant,
)

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x71" * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
NOW = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
ENV_A = "a" * 64
ENV_B = "b" * 64


def proposal(operation_id: str = "tx-auth-op-001", environment_hash: str = ENV_A) -> dict:
    return {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": "jcs.rfc8785",
        "environment_hash": environment_hash,
        "operation_id": operation_id,
        "resource_id": "counter:tx-auth-001",
        "verb": "counter.increment",
        "typed_args": {"amount": 1},
        "preconditions": {},
        "origin_metadata": {"source": "tx-auth-001-race"},
    }


def grant_for(p: dict, *, grant_id: str = "tx-auth-grant-001", revocation_epoch: int = 3) -> dict:
    return issue_grant(
        PRIVATE_KEY,
        grant_id=grant_id,
        issuer_id="issuer:tx-auth",
        issuer_key_id="key:tx-auth-1",
        principal_id="principal:tx-auth",
        owner_id="owner:tx-auth",
        proposal=p,
        policy_epoch=7,
        revocation_epoch=revocation_epoch,
        not_before=NOW - timedelta(seconds=1),
        expires_at=NOW + timedelta(minutes=5),
        nonce=f"nonce-{grant_id}",
    )


def governed_owner(tmp_path, filename: str = "owner.sqlite") -> ProtectedCounterOwner:
    owner = ProtectedCounterOwner(
        tmp_path / filename,
        owner_id="owner:tx-auth",
        issuer_keys={"issuer:tx-auth": {"key:tx-auth-1": PUBLIC_KEY}},
    )
    owner.initialize_authority_state(
        policy_epoch=7,
        revocation_epoch=3,
        environment_hash=ENV_A,
        actor_id="governance:bootstrap",
        reason="TX-AUTH-001 fixture",
        now=NOW,
    )
    return owner


def commit(owner: ProtectedCounterOwner, p: dict, g: dict, **kwargs):
    return owner.commit_increment(p, g, now=NOW, **kwargs)


def revoke(owner: ProtectedCounterOwner, *, hook=None):
    return owner.update_authority_state(
        revocation_epoch=4,
        actor_id="governance:revoker",
        reason="TX-AUTH-001 adversarial revocation",
        now=NOW + timedelta(seconds=1),
        _test_hook=hook,
    )


def test_owner_state_overrides_stale_caller_epoch(tmp_path):
    owner = governed_owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    revoke(owner)

    with pytest.raises(ProtectedCommitRejected, match="revocation_epoch_mismatch"):
        owner.commit_increment(
            p,
            g,
            now=NOW,
            current_policy_epoch=7,
            current_revocation_epoch=3,
        )

    assert owner.get_counter("counter:tx-auth-001") == 0


def test_revocation_transaction_linearizes_first_and_waiting_effect_refuses(tmp_path):
    owner = governed_owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    revocation_inside = threading.Event()
    release_revocation = threading.Event()
    revocation_result: dict[str, object] = {}
    effect_result: dict[str, object] = {}

    def revocation_hook(stage: str) -> None:
        if stage == "after_authority_write":
            revocation_inside.set()
            assert release_revocation.wait(timeout=10)

    def do_revoke() -> None:
        revocation_result["value"] = revoke(owner, hook=revocation_hook)

    def do_effect() -> None:
        try:
            effect_result["value"] = commit(owner, p, g)
        except Exception as exc:  # captured for deterministic cross-thread assertion
            effect_result["error"] = exc

    revoker = threading.Thread(target=do_revoke)
    revoker.start()
    assert revocation_inside.wait(timeout=10)

    effect = threading.Thread(target=do_effect)
    effect.start()

    release_revocation.set()
    revoker.join(timeout=10)
    effect.join(timeout=10)
    assert not revoker.is_alive()
    assert not effect.is_alive()

    assert revocation_result["value"]["revocation_epoch"] == 4
    assert isinstance(effect_result.get("error"), ProtectedCommitRejected)
    assert effect_result["error"].code == "revocation_epoch_mismatch"
    assert owner.get_counter("counter:tx-auth-001") == 0


def test_effect_transaction_linearizes_first_and_later_revocation_is_nonretroactive(tmp_path):
    owner = governed_owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    effect_inside = threading.Event()
    release_effect = threading.Event()
    revoker_started = threading.Event()
    effect_result: dict[str, object] = {}
    revocation_result: dict[str, object] = {}

    def effect_hook(stage: str) -> None:
        if stage == "after_authority_read":
            effect_inside.set()
            assert release_effect.wait(timeout=10)

    def do_effect() -> None:
        effect_result["value"] = commit(owner, p, g, _test_hook=effect_hook)

    def do_revoke() -> None:
        revoker_started.set()
        revocation_result["value"] = revoke(owner)

    effect = threading.Thread(target=do_effect)
    effect.start()
    assert effect_inside.wait(timeout=10)

    revoker = threading.Thread(target=do_revoke)
    revoker.start()
    assert revoker_started.wait(timeout=10)

    release_effect.set()
    effect.join(timeout=10)
    revoker.join(timeout=10)
    assert not effect.is_alive()
    assert not revoker.is_alive()

    assert effect_result["value"]["status"] == "COMMITTED"
    assert effect_result["value"]["authority_source"] == "resource_owner"
    assert effect_result["value"]["authority_revocation_epoch"] == 3
    assert revocation_result["value"]["revocation_epoch"] == 4
    assert owner.get_counter("counter:tx-auth-001") == 1


def test_environment_change_invalidates_stale_proposal_at_owner(tmp_path):
    owner = governed_owner(tmp_path)
    p = proposal(environment_hash=ENV_A)
    g = grant_for(p)

    owner.update_authority_state(
        environment_hash=ENV_B,
        actor_id="governance:environment",
        reason="environment revision changed",
        now=NOW + timedelta(seconds=1),
    )

    with pytest.raises(ProtectedCommitRejected, match="environment_hash_mismatch"):
        commit(owner, p, g)

    assert owner.get_counter("counter:tx-auth-001") == 0


def test_revocation_is_durable_first_class_evidence(tmp_path):
    owner = governed_owner(tmp_path)

    revoke(owner)

    events = owner.authority_events()
    assert [event["kind"] for event in events] == [
        "AUTHORITY_INITIALIZED",
        "REVOCATION_UPDATED",
    ]
    assert events[-1]["revocation_epoch"] == 4
    assert events[-1]["actor_id"] == "governance:revoker"
    assert events[-1]["reason"] == "TX-AUTH-001 adversarial revocation"

    reopened = ProtectedCounterOwner(
        tmp_path / "owner.sqlite",
        owner_id="owner:tx-auth",
        issuer_keys={"issuer:tx-auth": {"key:tx-auth-1": PUBLIC_KEY}},
    )
    assert reopened.get_authority_state()["revocation_epoch"] == 4
    assert reopened.authority_events() == events


def test_exact_retry_after_revocation_reports_prior_commit_without_second_effect(tmp_path):
    owner = governed_owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    first = commit(owner, p, g)
    revoke(owner)
    retry = commit(owner, p, g)

    assert first["status"] == "COMMITTED"
    assert retry["status"] == "ALREADY_COMMITTED"
    assert retry["post_value"] == 1
    assert owner.get_counter("counter:tx-auth-001") == 1


def test_authority_epoch_rollback_is_refused(tmp_path):
    owner = governed_owner(tmp_path)

    with pytest.raises(ProtectedCommitRejected, match="revocation_epoch_rollback"):
        owner.update_authority_state(
            revocation_epoch=2,
            actor_id="governance:bad-update",
            reason="rollback probe",
            now=NOW + timedelta(seconds=1),
        )

    assert owner.get_authority_state()["revocation_epoch"] == 3
