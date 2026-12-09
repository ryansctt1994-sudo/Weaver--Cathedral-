"""Rollback attacks on revocation and override state (sandbox prototype, mock log only).

Checks ChatGPT's WNX claim (anchor or joint rollback resurrects a revoked grant or
removes a veto) against Cathedral PR #23 (c007733) and the PublicLogAnchor prototype.
Tests named *_GETS_THROUGH pin a vulnerability: they pass when the attack succeeds.
"""
from __future__ import annotations

import shutil
from datetime import timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

import tests.test_pclog_suite as base
from candidates.pc_hardened.hardened_commit import FileConsumptionAnchor, HardenedCounterOwner
from candidates.public_log.authority_binding import (
    LogBoundAuthorityFeed,
    LogWitnessedReplayStore,
    publish_authority_statement,
)
from candidates.public_log.log_anchor import PublicLogAnchor, _raw
from core.authority.gate import GateDecision, UncertaintyGate, request_hash, sign_override
from core.authority.protected_commit import ProtectedCommitRejected, ProtectedCounterOwner, issue_grant
from core.authority.replay import SqliteReplayStore

ANCHOR_KEY = Ed25519PrivateKey.from_private_bytes(b"\x66" * 32)


# ---------------------------------------------------------------- rig helpers
def make_rig(tmp: Path, anchor_kind: str, bound_feed: bool = False) -> base.Rig:
    r = base.Rig(tmp)
    r.anchor_kind, r.bound_feed = anchor_kind, bound_feed
    reopen(r)
    return r


def reopen(r: base.Rig) -> None:
    path = r.root / "anchor" / "consumption.jsonl"
    if r.anchor_kind == "file":
        r.anchor = FileConsumptionAnchor(path)
    else:
        r.anchor = PublicLogAnchor(path, log=r.log, log_public_key=r.log.public_key, anchor_key=ANCHOR_KEY)
    feed = lambda: r.current  # noqa: E731
    if r.bound_feed:
        feed = LogBoundAuthorityFeed(feed, log=r.log, log_public_key=r.log.public_key,
                                     authority_public_keys=[_raw(base.AUTHORITY.public_key())])
    inner = ProtectedCounterOwner(r.db, owner_id="owner:counter",
                                  issuer_keys={"issuer:human": {"key:1": base._raw(base.ISSUER)}})
    r.owner = HardenedCounterOwner(inner, clock=r.clock, authority_feed=feed,
                                   authority_keys={"authority:gov": {"akey:1": base._raw(base.AUTHORITY)}},
                                   anchor=r.anchor, max_statement_age=timedelta(minutes=5))


def db_files(r):
    return [Path(str(r.db) + s) for s in ("", "-wal", "-shm")]


def anchor_files(r):
    p = r.root / "anchor" / "consumption.jsonl"
    return [p, Path(str(p) + ".logidx")]


def snapshot(files, dest: Path) -> dict[Path, Path]:
    dest.mkdir(exist_ok=True)
    saved = {}
    for f in files:
        if f.exists():
            saved[f] = dest / (f.parent.name + "__" + f.name)
            shutil.copy2(f, saved[f])
    return saved


def restore(files, saved) -> None:
    for f in files:
        f.unlink(missing_ok=True)
    for f, c in saved.items():
        shutil.copy2(c, f)


def statement(r, seq, rev):
    st = r.statement(seq=seq, rev=rev)
    if r.bound_feed:
        publish_authority_statement(r.log, base.AUTHORITY, st)
    return st


def attempt(r, p, g, st) -> str:
    r.current = st
    try:
        return r.owner.commit_increment(p, g)["status"]
    except Exception as exc:  # noqa: BLE001
        return getattr(exc, "code", type(exc).__name__)


def revoke_then_roll_back(r, tmp, scope: str):
    """Commit under S1 (rev 0), snapshot, revoke (S2 rev 1, used once), roll back, replay S1.

    Returns (status of the revoked grant under the replayed old statement, counter before, after).
    """
    s1 = statement(r, 1, 0)
    p1 = r.proposal("op-1")
    assert attempt(r, p1, r.grant(p1), s1) == "COMMITTED"
    px = r.proposal("op-x")
    gx = r.grant(px)  # issued at revocation epoch 0, not yet used
    files = {"joint": db_files(r) + anchor_files(r), "anchor_only": anchor_files(r)}[scope]
    saved = snapshot(files, tmp / f"snap-{scope}")
    r.clock.t += timedelta(seconds=60)
    s2 = statement(r, 2, 1)  # authority revokes everything issued at epoch 0
    p2 = r.proposal("op-2")
    assert attempt(r, p2, r.grant(p2, revocation_epoch=1), s2) == "COMMITTED"
    assert attempt(r, px, gx, s2) == "revocation_epoch_mismatch"  # revocation works
    before = r.counter()
    restore(files, saved)
    reopen(r)
    status = attempt(r, px, gx, s1)  # attacker's feed replays S1, signed and still fresh (60 s old)
    return status, before, r.counter()


# ---------------------------------------------------------------- A: owner alone
def test_A1_owner_alone_db_rollback_resurrects_revoked_grant_GETS_THROUGH(tmp_path):
    db = tmp_path / "owner.sqlite"
    mk = lambda: ProtectedCounterOwner(db, owner_id="owner:counter",  # noqa: E731
                                       issuer_keys={"issuer:human": {"key:1": base._raw(base.ISSUER)}})
    o = mk()
    o.initialize_authority_state(policy_epoch=0, revocation_epoch=0, environment_hash="a" * 64,
                                 actor_id="admin", reason="init", now=base.T0)
    rig = base.Rig(tmp_path / "rig")
    px = rig.proposal("op-x")
    gx = rig.grant(px)
    files = [Path(str(db) + s) for s in ("", "-wal", "-shm")]
    saved = snapshot(files, tmp_path / "snap")
    o.update_authority_state(revocation_epoch=1, actor_id="admin", reason="revoke", now=base.T0 + timedelta(seconds=10))
    with pytest.raises(ProtectedCommitRejected, match="revocation_epoch_mismatch"):
        o.commit_increment(px, gx, now=base.T0 + timedelta(seconds=20))
    restore(files, saved)
    r = mk().commit_increment(px, gx, now=base.T0 + timedelta(seconds=30))
    assert r["status"] == "COMMITTED"  # revocation lived in the rolled-back DB


# ---------------------------------------------------------------- B: PC-H, anchors
@pytest.mark.parametrize("scope", ["joint", "anchor_only"])
def test_B1_file_anchor_rollback_resurrects_revoked_grant_GETS_THROUGH(tmp_path, scope):
    r = make_rig(tmp_path / "rig", "file")
    status, before, after = revoke_then_roll_back(r, tmp_path, scope)
    assert status == "COMMITTED"


@pytest.mark.parametrize("scope", ["joint", "anchor_only"])
def test_B2_log_anchor_rollback_is_detected(tmp_path, scope):
    r = make_rig(tmp_path / "rig", "log")
    status, before, after = revoke_then_roll_back(r, tmp_path, scope)
    assert status == "anchor_rollback_detected"
    assert after == before or (scope == "joint" and after < before)  # no new effect


def test_B3_stale_feed_without_rollback_GETS_THROUGH_even_with_log_anchor(tmp_path):
    """PC-H residual R2: the owner never saw S2, so an old fresh statement still works."""
    r = make_rig(tmp_path / "rig", "log")
    s1 = r.statement(seq=1, rev=0)
    p1 = r.proposal("op-1")
    assert attempt(r, p1, r.grant(p1), s1) == "COMMITTED"
    px = r.proposal("op-x")
    gx = r.grant(px)
    r.clock.t += timedelta(seconds=60)
    r.statement(seq=2, rev=1)  # issued by the authority, withheld by the feed
    assert attempt(r, px, gx, s1) == "COMMITTED"


# ---------------------------------------------------------------- B fix: authority on the log
def test_F1_bound_feed_honest_flow(tmp_path):
    r = make_rig(tmp_path / "rig", "log", bound_feed=True)
    s1 = statement(r, 1, 0)
    p1 = r.proposal("op-1")
    assert attempt(r, p1, r.grant(p1), s1) == "COMMITTED"
    r.clock.t += timedelta(seconds=60)
    s2 = statement(r, 2, 1)
    p2 = r.proposal("op-2")
    assert attempt(r, p2, r.grant(p2, revocation_epoch=1), s2) == "COMMITTED"
    assert r.counter() == 2


def test_F2_bound_feed_refuses_withheld_revocation(tmp_path):
    r = make_rig(tmp_path / "rig", "log", bound_feed=True)
    s1 = statement(r, 1, 0)
    p1 = r.proposal("op-1")
    assert attempt(r, p1, r.grant(p1), s1) == "COMMITTED"
    px = r.proposal("op-x")
    gx = r.grant(px)
    r.clock.t += timedelta(seconds=60)
    statement(r, 2, 1)  # on the log, withheld by the feed
    assert attempt(r, px, gx, s1) == "authority_statement_superseded"
    assert r.counter() == 1


@pytest.mark.parametrize("anchor_kind", ["file", "log"])
@pytest.mark.parametrize("scope", ["joint", "anchor_only"])
def test_F3_bound_feed_refuses_revocation_rollback(tmp_path, anchor_kind, scope):
    r = make_rig(tmp_path / "rig", anchor_kind, bound_feed=True)
    status, before, after = revoke_then_roll_back(r, tmp_path, scope)
    assert status in ("authority_statement_superseded", "anchor_rollback_detected")
    assert after <= before


def test_F4_bound_feed_alone_does_not_stop_consumption_replay_GETS_THROUGH(tmp_path):
    """Both bindings are needed: the authority log stops old epochs, the anchor log stops reuse."""
    r = make_rig(tmp_path / "rig", "file", bound_feed=True)
    s1 = statement(r, 1, 0)
    files = db_files(r) + anchor_files(r)
    saved = snapshot(files, tmp_path / "snap")
    p1 = r.proposal("op-1")
    g1 = r.grant(p1)
    assert attempt(r, p1, g1, s1) == "COMMITTED"
    restore(files, saved)
    reopen(r)
    assert attempt(r, p1, g1, s1) == "COMMITTED"  # same grant spent a second time


def test_F5_unpublished_statement_refused(tmp_path):
    r = make_rig(tmp_path / "rig", "log", bound_feed=True)
    statement(r, 1, 0)
    forged_order = r.statement(seq=2, rev=0)  # validly signed, never put on the log
    p = r.proposal("op-1")
    assert attempt(r, p, r.grant(p), forged_order) == "authority_statement_not_on_log"


# ---------------------------------------------------------------- C: gate overrides (veto bypass)
KEY = b"k" * 32
REQ = {"tool": "Bash", "command": "deploy"}


def _override(nonce="n-1"):
    return sign_override(KEY, operator_id="operator:1", reason="approved", request_hash=request_hash(REQ),
                         nonce=nonce, issued_at=base.T0)


def test_C1_replay_store_rollback_reuses_spent_override_GETS_THROUGH(tmp_path):
    path = tmp_path / "replay.sqlite"
    files = [Path(str(path) + s) for s in ("", "-wal", "-shm")]
    SqliteReplayStore(path)
    saved = snapshot(files, tmp_path / "snap")
    gate = lambda: UncertaintyGate(threshold=0.5, override_key=KEY, replay_cache=SqliteReplayStore(path))  # noqa: E731
    now = base.T0 + timedelta(seconds=30)
    assert gate().evaluate(REQ, 0.9, now=now, override=_override()).decision == GateDecision.ALLOW_WITH_OVERRIDE
    second = gate().evaluate(REQ, 0.9, now=now, override=_override())
    assert second.decision == GateDecision.VETO and second.reason == "override_rejected:replayed"
    restore(files, saved)
    third = gate().evaluate(REQ, 0.9, now=now + timedelta(seconds=30), override=_override())
    assert third.decision == GateDecision.ALLOW_WITH_OVERRIDE  # the VETO is bypassed a second time


def test_C2_log_witnessed_replay_store_refuses_reuse_after_rollback(tmp_path):
    r = base.Rig(tmp_path / "rig")
    apath = tmp_path / "gate-anchor" / "overrides.jsonl"
    mk_anchor = lambda: PublicLogAnchor(apath, log=r.log, log_public_key=r.log.public_key, anchor_key=ANCHOR_KEY)  # noqa: E731
    mk_anchor()
    files = [apath, Path(str(apath) + ".logidx")]
    saved = snapshot(files, tmp_path / "snap")
    gate = lambda: UncertaintyGate(threshold=0.5, override_key=KEY,  # noqa: E731
                                   replay_cache=LogWitnessedReplayStore(mk_anchor()))
    now = base.T0 + timedelta(seconds=30)
    assert gate().evaluate(REQ, 0.9, now=now, override=_override()).decision == GateDecision.ALLOW_WITH_OVERRIDE
    assert gate().evaluate(REQ, 0.9, now=now, override=_override()).reason == "override_rejected:replayed"
    restore(files, saved)
    third = gate().evaluate(REQ, 0.9, now=now + timedelta(seconds=30), override=_override())
    assert third.decision == GateDecision.VETO
    assert third.reason == "gate_error:HardenedCommitRefused"


def test_C3_log_unreachable_means_veto(tmp_path):
    r = base.Rig(tmp_path / "rig")
    anchor = PublicLogAnchor(tmp_path / "g" / "o.jsonl", log=r.log, log_public_key=r.log.public_key, anchor_key=ANCHOR_KEY)
    gate = UncertaintyGate(threshold=0.5, override_key=KEY, replay_cache=LogWitnessedReplayStore(anchor))
    r.log.reachable = False
    rec = gate.evaluate(REQ, 0.9, now=base.T0 + timedelta(seconds=30), override=_override())
    assert rec.decision == GateDecision.VETO
