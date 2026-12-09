"""Tests for the PC-H candidate hardening layer (candidates/pc_hardened).

These tests exercise the candidate only. The canonical protected_commit module is
used unmodified as the inner owner. Residual R1 (co-located anchor rollback) is
pinned by a test so that the limitation stays visible.
"""

from __future__ import annotations

import json
import shutil
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from candidates.public_log.log_anchor import MockTransparencyLog, PublicLogAnchor
from candidates.pc_hardened.hardened_commit import (
    FileConsumptionAnchor,
    HardenedCommitRefused,
    HardenedCounterOwner,
    issue_authority_statement,
)
from core.authority.protected_commit import ProtectedCounterOwner, issue_grant

T0 = datetime(2026, 12, 4, 23, 0, tzinfo=timezone.utc)
ISSUER = Ed25519PrivateKey.from_private_bytes(b"\x11" * 32)
AUTHORITY = Ed25519PrivateKey.from_private_bytes(b"\x33" * 32)
ROGUE = Ed25519PrivateKey.from_private_bytes(b"\x22" * 32)


def _raw(key: Ed25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


class Clock:
    def __init__(self, t: datetime):
        self.t = t

    def __call__(self) -> datetime:
        return self.t


class Rig:
    def __init__(self, root: Path):
        self.root = root
        self.clock = Clock(T0)
        self.n = 0
        self.db = root / "owner.sqlite"
        self.log = MockTransparencyLog(Ed25519PrivateKey.from_private_bytes(b"\x55" * 32))
        self.anchor = PublicLogAnchor(root / "anchor" / "consumption.jsonl", log=self.log,
                                      log_public_key=self.log.public_key,
                                      anchor_key=Ed25519PrivateKey.from_private_bytes(b"\x66" * 32))
        self.current: dict[str, Any] = {}
        self.owner = self.make_owner()

    def make_owner(self) -> HardenedCounterOwner:
        inner = ProtectedCounterOwner(
            self.db, owner_id="owner:counter", issuer_keys={"issuer:human": {"key:1": _raw(ISSUER)}}
        )
        return HardenedCounterOwner(
            inner,
            clock=self.clock,
            authority_feed=lambda: self.current,
            authority_keys={"authority:gov": {"akey:1": _raw(AUTHORITY)}},
            anchor=self.anchor,
            max_statement_age=timedelta(minutes=5),
        )

    def proposal(self, op: str) -> dict[str, Any]:
        return {
            "schema_id": "cathedral.proposal.v1",
            "semantic_profile": "jcs.rfc8785",
            "environment_hash": "a" * 64,
            "operation_id": op,
            "resource_id": "counter:demo",
            "verb": "counter.increment",
            "typed_args": {"amount": 1},
            "preconditions": {},
            "origin_metadata": {"source": "pc-h-test"},
        }

    def grant(self, p: dict[str, Any], **kw: Any) -> dict[str, Any]:
        self.n += 1
        args: dict[str, Any] = dict(
            grant_id=f"g-{self.n}",
            issuer_id="issuer:human",
            issuer_key_id="key:1",
            principal_id="principal:alice",
            owner_id="owner:counter",
            proposal=p,
            policy_epoch=0,
            revocation_epoch=0,
            not_before=T0 - timedelta(minutes=1),
            expires_at=T0 + timedelta(minutes=5),
            nonce=f"nonce-{self.n:08d}",
        )
        args.update(kw)
        return issue_grant(ISSUER, **args)

    def statement(self, seq: int = 1, rev: int = 0, pol: int = 0, at: datetime | None = None,
                  key: Ed25519PrivateKey = AUTHORITY, owner: str = "owner:counter") -> dict[str, Any]:
        return issue_authority_statement(
            key, authority_id="authority:gov", key_id="akey:1", owner_id=owner, seq=seq,
            policy_epoch=pol, revocation_epoch=rev, issued_at=at or self.clock.t,
        )

    def counter(self) -> int:
        return self.owner.inner.get_counter("counter:demo")


@pytest.fixture
def rig(tmp_path: Path) -> Rig:
    return Rig(tmp_path)


def refused(rig: Rig, p: dict[str, Any], g: dict[str, Any], st: dict[str, Any]) -> str:
    rig.current = st
    with pytest.raises(HardenedCommitRefused) as exc:
        rig.owner.commit_increment(p, g)
    return exc.value.code


def commit(rig: Rig, p: dict[str, Any], g: dict[str, Any], st: dict[str, Any]) -> dict[str, Any]:
    rig.current = st
    return rig.owner.commit_increment(p, g)


def test_valid_commit_anchors_before_effect(rig: Rig) -> None:
    p = rig.proposal("op-1")
    r = commit(rig, p, rig.grant(p), rig.statement())
    assert r["status"] == "COMMITTED" and rig.counter() == 1
    kinds = [rec["kind"] for rec in rig.anchor.records()]
    assert kinds == ["statement", "consume"]


@pytest.mark.parametrize(
    "extra",
    [{"now": T0}, {"current_revocation_epoch": 0}, {"current_policy_epoch": 0}, {"authority_statement": {}}],
)
def test_caller_cannot_supply_time_epochs_or_statement(rig: Rig, extra: dict[str, Any]) -> None:
    p = rig.proposal("op-1")
    rig.current = rig.statement()
    with pytest.raises(TypeError):
        rig.owner.commit_increment(p, rig.grant(p), **extra)
    assert rig.counter() == 0


def test_residual_r2_lagging_feed_delays_revocation_within_window(rig: Rig) -> None:
    """Residual R2, pinned on purpose: a feed that still serves the pre-revocation
    statement (inside max_statement_age) lets a since-revoked grant commit. The
    delay is bounded by max_statement_age; past it the statement is refused."""
    lagging = rig.statement(seq=1, rev=0, at=T0 - timedelta(minutes=4))
    p = rig.proposal("op-1")
    assert commit(rig, p, rig.grant(p), lagging)["status"] == "COMMITTED"
    rig.clock.t = T0 + timedelta(minutes=2)
    p2 = rig.proposal("op-2")
    g2 = rig.grant(p2, not_before=T0, expires_at=T0 + timedelta(minutes=30))
    assert refused(rig, p2, g2, lagging) == "authority_statement_stale"


def test_revoked_grant_refused(rig: Rig) -> None:
    p = rig.proposal("op-1")
    assert refused(rig, p, rig.grant(p), rig.statement(seq=1, rev=1)) == "revocation_epoch_mismatch"
    assert rig.counter() == 0


def test_stale_statement_replay_refused_after_newer_seen(rig: Rig) -> None:
    old = rig.statement(seq=1, rev=0)
    p1 = rig.proposal("op-1")
    commit(rig, p1, rig.grant(p1, revocation_epoch=1), rig.statement(seq=2, rev=1))
    p2 = rig.proposal("op-2")
    assert refused(rig, p2, rig.grant(p2), old) == "authority_statement_rollback"
    assert rig.counter() == 1


def test_epoch_rollback_with_higher_seq_refused(rig: Rig) -> None:
    p1 = rig.proposal("op-1")
    commit(rig, p1, rig.grant(p1, revocation_epoch=2), rig.statement(seq=1, rev=2))
    p2 = rig.proposal("op-2")
    assert refused(rig, p2, rig.grant(p2), rig.statement(seq=2, rev=1)) == "authority_epoch_rollback"


def test_same_seq_conflicting_epochs_refused(rig: Rig) -> None:
    p1 = rig.proposal("op-1")
    commit(rig, p1, rig.grant(p1), rig.statement(seq=1, rev=0))
    p2 = rig.proposal("op-2")
    code = refused(rig, p2, rig.grant(p2, revocation_epoch=5), rig.statement(seq=1, rev=5))
    assert code == "authority_statement_conflict"


@pytest.mark.parametrize(
    ("kw", "code"),
    [
        ({"at": T0 - timedelta(minutes=6)}, "authority_statement_stale"),
        ({"at": T0 + timedelta(seconds=1)}, "authority_statement_from_future"),
        ({"key": ROGUE}, "authority_statement_signature_invalid"),
        ({"owner": "owner:other"}, "authority_statement_owner_mismatch"),
    ],
)
def test_statement_checks(rig: Rig, kw: dict[str, Any], code: str) -> None:
    p = rig.proposal("op-1")
    assert refused(rig, p, rig.grant(p), rig.statement(**kw)) == code
    assert rig.counter() == 0


def test_tampered_statement_refused(rig: Rig) -> None:
    st = rig.statement()
    st["revocation_epoch"] = 0 if st["revocation_epoch"] else 1
    p = rig.proposal("op-1")
    assert refused(rig, p, rig.grant(p), st) == "authority_statement_signature_invalid"


def test_expiry_uses_owner_clock(rig: Rig) -> None:
    p = rig.proposal("op-1")
    g = rig.grant(p, not_before=T0 - timedelta(hours=2), expires_at=T0 - timedelta(hours=1))
    assert refused(rig, p, g, rig.statement()) == "grant_expired"


def test_clock_regression_refused(rig: Rig) -> None:
    p1 = rig.proposal("op-1")
    commit(rig, p1, rig.grant(p1), rig.statement())
    rig.clock.t = T0 - timedelta(seconds=30)
    p2 = rig.proposal("op-2")
    assert refused(rig, p2, rig.grant(p2), rig.statement(seq=1)) == "clock_regression"


def test_exact_retry_returns_stored_result_without_effect(rig: Rig) -> None:
    p = rig.proposal("op-1")
    g = rig.grant(p)
    commit(rig, p, g, rig.statement())
    r = commit(rig, p, g, rig.statement())
    assert r["status"] == "ALREADY_COMMITTED" and rig.counter() == 1


def test_database_rollback_detected_and_replay_refused(rig: Rig, tmp_path: Path) -> None:
    snap = tmp_path / "snap"
    snap.mkdir()
    for suffix in ("", "-wal", "-shm"):
        f = Path(str(rig.db) + suffix)
        if f.exists():
            shutil.copy2(f, snap / f.name)
    p = rig.proposal("op-1")
    g = rig.grant(p)
    commit(rig, p, g, rig.statement())
    for suffix in ("", "-wal", "-shm"):
        Path(str(rig.db) + suffix).unlink(missing_ok=True)
    for f in snap.iterdir():
        shutil.copy2(f, tmp_path / f.name)
    rig.owner = rig.make_owner()
    assert rig.counter() == 0  # the database really was restored
    assert refused(rig, p, g, rig.statement()) == "state_rollback_detected"
    p2 = rig.proposal("op-2")
    assert refused(rig, p2, rig.grant(p2), rig.statement()) == "state_rollback_detected"
    assert rig.counter() == 0
    assert rig.owner.pending_reconciliation() == [g["grant_id"]]


def test_inner_failure_after_anchor_records_abort_and_frees_grant(rig: Rig, monkeypatch: pytest.MonkeyPatch) -> None:
    p = rig.proposal("op-1")
    g = rig.grant(p)
    real = rig.owner.inner.commit_increment

    def boom(*a: Any, **k: Any) -> Any:
        raise RuntimeError("injected")

    monkeypatch.setattr(rig.owner.inner, "commit_increment", boom)
    with pytest.raises(RuntimeError):
        commit(rig, p, g, rig.statement())
    assert [r["kind"] for r in rig.anchor.records()][-1] == "abort"
    monkeypatch.setattr(rig.owner.inner, "commit_increment", real)
    r = commit(rig, p, g, rig.statement())
    assert r["status"] == "COMMITTED" and rig.counter() == 1
    assert rig.owner.pending_reconciliation() == []


def test_anchor_tamper_refused(rig: Rig) -> None:
    p = rig.proposal("op-1")
    commit(rig, p, rig.grant(p), rig.statement())
    lines = rig.anchor.path.read_text().splitlines()
    rec = json.loads(lines[-1])
    rec["body"]["grant_id"] = "g-forged"
    lines[-1] = json.dumps(rec, sort_keys=True, separators=(",", ":"))
    rig.anchor.path.write_text("\n".join(lines) + "\n")
    p2 = rig.proposal("op-2")
    assert refused(rig, p2, rig.grant(p2), rig.statement()) == "anchor_corrupt"


def test_concurrent_same_grant_single_effect(rig: Rig) -> None:
    p = rig.proposal("op-1")
    g = rig.grant(p)
    rig.current = rig.statement()
    owners = [rig.make_owner() for _ in range(4)]
    outcomes: list[str] = []
    lock = threading.Lock()

    def go(o: HardenedCounterOwner) -> None:
        try:
            out = o.commit_increment(p, g)["status"]
        except HardenedCommitRefused as exc:
            out = exc.code
        with lock:
            outcomes.append(out)

    threads = [threading.Thread(target=go, args=(o,)) for o in owners]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert rig.counter() == 1
    assert outcomes.count("COMMITTED") == 1


def test_residual_r1_colocated_anchor_rollback_is_refused_with_log_anchor(rig: Rig, tmp_path: Path) -> None:
    """Residual R1 (R1 register CX-01): DB and local anchor rolled back together.

    With the public log anchor wired in, restoring both files no longer lets
    a consumed grant commit again: the rolled-back anchor disagrees with the
    log. (In test_candidate_pc_hardened.py, without the log, R1 stays pinned.)
    The log here is a mock; a real Rekor v2 run is still to do.
    """
    snap = tmp_path / "snap_all"
    snap.mkdir()
    for f in [Path(str(rig.db) + s) for s in ("", "-wal", "-shm")] + [rig.anchor.path]:
        if f.exists():
            shutil.copy2(f, snap / f.name)
    p = rig.proposal("op-1")
    g = rig.grant(p)
    commit(rig, p, g, rig.statement())
    for s in ("", "-wal", "-shm"):
        Path(str(rig.db) + s).unlink(missing_ok=True)
    for f in snap.iterdir():
        dest = rig.anchor.path if f.name == rig.anchor.path.name else tmp_path / f.name
        shutil.copy2(f, dest)
    with pytest.raises(HardenedCommitRefused):
        rig.owner = rig.make_owner()
        commit(rig, p, g, rig.statement())
