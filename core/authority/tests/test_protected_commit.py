from __future__ import annotations

from datetime import datetime, timedelta, timezone

import os
from pathlib import Path
import subprocess
import sys

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from core.authority.protected_commit import (
    ProtectedCommitRejected,
    ProtectedCounterOwner,
    issue_grant,
)

PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
OTHER_PRIVATE_KEY = Ed25519PrivateKey.from_private_bytes(b"\x22" * 32)
PUBLIC_KEY = PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
OTHER_PUBLIC_KEY = OTHER_PRIVATE_KEY.public_key().public_bytes(
    encoding=serialization.Encoding.Raw,
    format=serialization.PublicFormat.Raw,
)
NOW = datetime(2026, 11, 29, 23, 0, tzinfo=timezone.utc)


def proposal(operation_id: str = "op-001", amount: int = 1) -> dict:
    return {
        "schema_id": "cathedral.proposal.v1",
        "semantic_profile": "jcs.rfc8785",
        "environment_hash": "a" * 64,
        "operation_id": operation_id,
        "resource_id": "counter:demo",
        "verb": "counter.increment",
        "typed_args": {"amount": amount},
        "preconditions": {},
        "origin_metadata": {"source": "test-proposer"},
    }


def owner(tmp_path, *, public_key: bytes = PUBLIC_KEY) -> ProtectedCounterOwner:
    return ProtectedCounterOwner(
        tmp_path / "owner.sqlite",
        owner_id="owner:counter",
        issuer_keys={"issuer:human": {"key:test-1": public_key}},
    )


def grant_for(
    p: dict,
    *,
    private_key: Ed25519PrivateKey = PRIVATE_KEY,
    grant_id: str = "grant-001",
    issuer_id: str = "issuer:human",
    issuer_key_id: str = "key:test-1",
    policy_epoch: int = 7,
    revocation_epoch: int = 3,
    not_before: datetime = NOW - timedelta(seconds=1),
    expires_at: datetime = NOW + timedelta(minutes=5),
) -> dict:
    return issue_grant(
        private_key,
        grant_id=grant_id,
        issuer_id=issuer_id,
        issuer_key_id=issuer_key_id,
        principal_id="principal:operator",
        owner_id="owner:counter",
        proposal=p,
        policy_epoch=policy_epoch,
        revocation_epoch=revocation_epoch,
        not_before=not_before,
        expires_at=expires_at,
        nonce=f"nonce-{grant_id}",
    )


def commit(o: ProtectedCounterOwner, p: dict, g: dict, **kwargs):
    return o.commit_increment(
        p,
        g,
        now=kwargs.pop("now", NOW),
        current_policy_epoch=kwargs.pop("current_policy_epoch", 7),
        current_revocation_epoch=kwargs.pop("current_revocation_epoch", 3),
        **kwargs,
    )


def ledger_probe(conn, result) -> None:
    """Stands in for a ledger append in the owner's transaction (R1 D1)."""
    conn.execute("CREATE TABLE IF NOT EXISTS ledger_probe (operation_id TEXT NOT NULL)")
    conn.execute("INSERT INTO ledger_probe VALUES (?)", (result["operation_id"],))


def ledger_probe_rows(o: ProtectedCounterOwner) -> list[str]:
    conn = o._connect()
    try:
        if conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ledger_probe'"
        ).fetchone() is None:
            return []
        return [r[0] for r in conn.execute("SELECT operation_id FROM ledger_probe")]
    finally:
        conn.close()


def test_in_transaction_hook_sees_the_uncommitted_effect_and_commits_with_it(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p)
    seen = {}

    def hook(conn, result):
        assert conn.in_transaction
        seen["counter"] = conn.execute(
            "SELECT value FROM counter_state WHERE resource_id = ?", (p["resource_id"],)
        ).fetchone()[0]
        seen["operations"] = conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0]
        ledger_probe(conn, result)

    result = commit(o, p, g, in_transaction=hook)
    assert seen == {"counter": 1, "operations": 1}
    assert ledger_probe_rows(o) == [result["operation_id"]]
    # An exact retry returns the stored result and does not call the hook again.
    again = commit(o, p, g, in_transaction=hook)
    assert again["status"] == "ALREADY_COMMITTED"
    assert ledger_probe_rows(o) == [result["operation_id"]]


def test_in_transaction_hook_refusal_rolls_back_the_effect(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    class Refused(Exception):
        pass

    def hook(conn, result):
        ledger_probe(conn, result)
        raise Refused("ledger guard refused")

    with pytest.raises(Refused):
        commit(o, p, g, in_transaction=hook)
    assert ledger_probe_rows(o) == []
    assert o.get_counter("counter:demo") == 0
    assert set(o.table_counts().values()) == {0}
    # The grant was not consumed, so the same grant still works once the hook allows it.
    assert commit(o, p, g)["status"] == "COMMITTED"


def test_authorized_commit_is_atomic_recorded_and_prepared(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    result = commit(o, p, g)

    assert result["status"] == "COMMITTED"
    assert result["pre_value"] == 0
    assert result["post_value"] == 1
    assert result["external_effect_status"] == "PREPARED"
    assert result["issuer_id"] == "issuer:human"
    assert result["issuer_key_id"] == "key:test-1"
    assert o.get_counter("counter:demo") == 1
    assert o.table_counts() == {
        "counter_state": 1,
        "grants_consumed": 1,
        "journal": 1,
        "outbox": 1,
        "operations": 1,
    }


def test_exact_retry_is_idempotent_even_after_original_grant_expires(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p, expires_at=NOW + timedelta(seconds=5))

    first = commit(o, p, g)
    retry = commit(o, p, g, now=NOW + timedelta(minutes=1))

    assert first["status"] == "COMMITTED"
    assert retry["status"] == "ALREADY_COMMITTED"
    assert retry["post_value"] == 1
    assert o.get_counter("counter:demo") == 1
    assert o.table_counts()["journal"] == 1
    assert o.table_counts()["outbox"] == 1


def test_same_operation_id_with_changed_semantics_is_rejected(tmp_path):
    o = owner(tmp_path)
    p1 = proposal(amount=1)
    g1 = grant_for(p1)
    commit(o, p1, g1)

    p2 = proposal(amount=2)
    with pytest.raises(ProtectedCommitRejected, match="operation_id_conflict"):
        commit(o, p2, g1)

    assert o.get_counter("counter:demo") == 1


def test_forged_grant_signature_is_rejected_without_state_change(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p)
    g["signature"] = "0" * 128

    with pytest.raises(ProtectedCommitRejected, match="grant_signature_invalid"):
        commit(o, p, g)

    assert o.get_counter("counter:demo") == 0
    assert o.table_counts()["grants_consumed"] == 0


def test_grant_signed_by_untrusted_private_key_is_rejected(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p, private_key=OTHER_PRIVATE_KEY)

    with pytest.raises(ProtectedCommitRejected, match="grant_signature_invalid"):
        commit(o, p, g)

    assert o.get_counter("counter:demo") == 0


def test_unknown_issuer_key_id_is_rejected(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p, issuer_key_id="key:unknown")

    with pytest.raises(ProtectedCommitRejected, match="issuer_key_unknown"):
        commit(o, p, g)

    assert o.get_counter("counter:demo") == 0


def test_unknown_issuer_is_rejected(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p, issuer_id="issuer:unknown")

    with pytest.raises(ProtectedCommitRejected, match="issuer_unknown"):
        commit(o, p, g)

    assert o.get_counter("counter:demo") == 0


def test_changed_proposal_cannot_reuse_valid_grant(tmp_path):
    o = owner(tmp_path)
    p1 = proposal("op-001", 1)
    g = grant_for(p1)
    p2 = proposal("op-002", 1)

    with pytest.raises(ProtectedCommitRejected, match="proposal_digest_mismatch"):
        commit(o, p2, g)

    assert o.get_counter("counter:demo") == 0


def test_expired_grant_is_rejected(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(
        p,
        not_before=NOW - timedelta(minutes=2),
        expires_at=NOW - timedelta(minutes=1),
    )

    with pytest.raises(ProtectedCommitRejected, match="grant_expired"):
        commit(o, p, g)

    assert o.get_counter("counter:demo") == 0


@pytest.mark.parametrize(
    ("current", "expected"),
    [
        ({"current_policy_epoch": 8}, "policy_epoch_mismatch"),
        ({"current_revocation_epoch": 4}, "revocation_epoch_mismatch"),
    ],
)
def test_epoch_mismatch_is_rejected(tmp_path, current, expected):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    with pytest.raises(ProtectedCommitRejected, match=expected):
        commit(o, p, g, **current)

    assert o.get_counter("counter:demo") == 0


def test_consumed_grant_id_cannot_authorize_a_second_operation(tmp_path):
    o = owner(tmp_path)

    p1 = proposal("op-001", 1)
    g1 = grant_for(p1, grant_id="grant-shared")
    commit(o, p1, g1)

    p2 = proposal("op-002", 1)
    g2 = grant_for(p2, grant_id="grant-shared")

    with pytest.raises(ProtectedCommitRejected, match="grant_already_consumed"):
        commit(o, p2, g2)

    assert o.get_counter("counter:demo") == 1


@pytest.mark.parametrize(
    "fault_at", ["after_grant", "after_state", "after_journal", "after_outbox", "after_ledger"]
)
def test_fault_before_commit_rolls_back_every_component(tmp_path, fault_at):
    o = owner(tmp_path)
    p = proposal()
    g = grant_for(p)

    with pytest.raises(RuntimeError, match="fault injection"):
        commit(o, p, g, _fault_at=fault_at, in_transaction=ledger_probe)
    assert ledger_probe_rows(o) == []

    assert o.get_counter("counter:demo") == 0
    assert o.table_counts() == {
        "counter_state": 0,
        "grants_consumed": 0,
        "journal": 0,
        "outbox": 0,
        "operations": 0,
    }


@pytest.mark.parametrize(
    "crash_at", ["after_grant", "after_state", "after_journal", "after_outbox", "after_ledger"]
)
def test_process_death_before_commit_recovers_without_partial_effect(tmp_path, crash_at):
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path.cwd()) + os.pathsep + env.get("PYTHONPATH", "")
    worker = Path("core/authority/tests/process_crash_worker.py")
    result = subprocess.run(
        [sys.executable, str(worker), str(tmp_path / "owner.sqlite"), crash_at],
        cwd=Path.cwd(),
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
        check=False,
    )
    assert result.returncode == 73, (result.stdout, result.stderr)

    recovered = owner(tmp_path)
    assert ledger_probe_rows(recovered) == []
    assert recovered.get_counter("counter:demo") == 0
    assert recovered.table_counts() == {
        "counter_state": 0,
        "grants_consumed": 0,
        "journal": 0,
        "outbox": 0,
        "operations": 0,
    }


def test_strict_proposal_shape_rejects_boolean_amount(tmp_path):
    o = owner(tmp_path)
    p = proposal()
    p["typed_args"]["amount"] = True

    with pytest.raises(ProtectedCommitRejected, match="amount_not_integer"):
        grant_for(p)

    assert o.get_counter("counter:demo") == 0
