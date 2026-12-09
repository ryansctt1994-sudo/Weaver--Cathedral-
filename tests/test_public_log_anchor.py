"""Sandbox tests for PublicLogAnchor against a mocked transparency log (prototype only)."""
from __future__ import annotations

import shutil
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from candidates.public_log.log_anchor import MockTransparencyLog, PublicLogAnchor
from candidates.pc_hardened.hardened_commit import HardenedCommitRefused
import tests.test_pclog_suite as base

ANCHOR_KEY = Ed25519PrivateKey.from_private_bytes(b"\x66" * 32)
OTHER_KEY = Ed25519PrivateKey.from_private_bytes(b"\x77" * 32)
FAKE_LOG = Ed25519PrivateKey.from_private_bytes(b"\x88" * 32)


@pytest.fixture
def rig(tmp_path: Path) -> base.Rig:
    return base.Rig(tmp_path)


def local_files(rig: base.Rig) -> list[Path]:
    return [Path(str(rig.db) + s) for s in ("", "-wal", "-shm")] + [rig.anchor.path, Path(str(rig.anchor.path) + ".logidx")]


def snapshot(rig: base.Rig, dest: Path) -> dict[Path, Path]:
    dest.mkdir()
    saved = {}
    for f in local_files(rig):
        if f.exists():
            saved[f] = dest / (f.parent.name + "__" + f.name)
            shutil.copy2(f, saved[f])
    return saved


def restore(rig: base.Rig, saved: dict[Path, Path]) -> None:
    for f in local_files(rig):
        f.unlink(missing_ok=True)
    for f, copy in saved.items():
        shutil.copy2(copy, f)


def reopen(rig: base.Rig) -> None:
    rig.anchor = PublicLogAnchor(rig.anchor.path, log=rig.log, log_public_key=rig.log.public_key, anchor_key=ANCHOR_KEY)
    rig.owner = rig.make_owner()


def test_P0_honest_reopen_accepts(rig):
    p = rig.proposal("op-1")
    base.commit(rig, p, rig.grant(p), rig.statement())
    reopen(rig)
    p2 = rig.proposal("op-2")
    assert base.commit(rig, p2, rig.grant(p2), rig.statement())["status"] == "COMMITTED"
    assert rig.counter() == 2


def test_P1_joint_rollback_of_db_anchor_and_index_is_detected(rig, tmp_path):
    """The C13 R5 / PC-H residual R1 scenario: every local file rolled back together."""
    saved = snapshot(rig, tmp_path / "snap")
    p = rig.proposal("op-1")
    g = rig.grant(p)
    base.commit(rig, p, g, rig.statement())
    restore(rig, saved)
    reopen(rig)
    assert rig.counter() == 0  # local state really is rolled back
    assert base.refused(rig, p, g, rig.statement()) == "anchor_rollback_detected"  # replay refused
    p2 = rig.proposal("op-2")
    assert base.refused(rig, p2, rig.grant(p2), rig.statement()) == "anchor_rollback_detected"
    assert rig.counter() == 0


def test_P2_partial_rollback_to_middle_is_detected(rig, tmp_path):
    p = rig.proposal("op-1")
    base.commit(rig, p, rig.grant(p), rig.statement())
    saved = snapshot(rig, tmp_path / "snap")
    p2 = rig.proposal("op-2")
    g2 = rig.grant(p2)
    base.commit(rig, p2, g2, rig.statement())
    restore(rig, saved)
    reopen(rig)
    assert rig.counter() == 1
    assert base.refused(rig, p2, g2, rig.statement()) == "anchor_rollback_detected"


def test_P3_log_unreachable_at_commit_means_no_effect(rig):
    rig.log.reachable = False
    p = rig.proposal("op-1")
    assert base.refused(rig, p, rig.grant(p), rig.statement()) == "witness_log_unreachable"
    rig.log.reachable = True
    assert rig.counter() == 0 and rig.anchor.records() == []


def test_P4_log_unreachable_on_reopen_refuses(rig):
    p = rig.proposal("op-1")
    base.commit(rig, p, rig.grant(p), rig.statement())
    rig.log.reachable = False
    reopen(rig)
    p2 = rig.proposal("op-2")
    assert base.refused(rig, p2, rig.grant(p2), rig.statement()) == "witness_log_unreachable"
    assert rig.counter() == 1


def test_P5_checkpoint_signed_by_wrong_key_refused(rig):
    p = rig.proposal("op-1")
    base.commit(rig, p, rig.grant(p), rig.statement())
    rig.anchor = PublicLogAnchor(rig.anchor.path, log=rig.log, log_public_key=MockTransparencyLog(FAKE_LOG).public_key, anchor_key=ANCHOR_KEY)
    rig.owner = rig.make_owner()
    p2 = rig.proposal("op-2")
    assert base.refused(rig, p2, rig.grant(p2), rig.statement()) == "witness_log_checkpoint_invalid"


def test_P6_other_users_entries_are_ignored(rig):
    p = rig.proposal("op-1")
    base.commit(rig, p, rig.grant(p), rig.statement())
    d = "ab" * 32
    rig.log.submit(d, OTHER_KEY.sign(bytes.fromhex(d)).hex(), base._raw(OTHER_KEY).hex())
    p2 = rig.proposal("op-2")
    assert base.commit(rig, p2, rig.grant(p2), rig.statement())["status"] == "COMMITTED"


def test_P7_crash_after_publish_before_local_write_refuses_until_reconciled(rig, monkeypatch):
    p = rig.proposal("op-1")
    g = rig.grant(p)
    import builtins
    real_open = builtins.open
    def crash_open(path, *a, **k):
        if str(path) == str(rig.anchor.path) and a and a[0] == "a":
            raise OSError("crash")
        return real_open(path, *a, **k)
    monkeypatch.setattr(builtins, "open", crash_open)
    with pytest.raises(OSError):
        base.commit(rig, p, g, rig.statement())
    monkeypatch.setattr(builtins, "open", real_open)
    assert rig.counter() == 0
    p2 = rig.proposal("op-2")
    assert base.refused(rig, p2, rig.grant(p2), rig.statement()) == "anchor_rollback_detected"


def test_P8_stale_view_shorter_than_local_refused(rig):
    p = rig.proposal("op-1")
    base.commit(rig, p, rig.grant(p), rig.statement())
    rig.log.serve_truncated_at = 0
    p2 = rig.proposal("op-2")
    assert base.refused(rig, p2, rig.grant(p2), rig.statement()) in ("witness_log_behind_local", "anchor_not_on_log")


def test_P9_split_view_hiding_later_entries_is_NOT_detected(rig, tmp_path):
    """Residual, pinned: a log that signs a truncated view can hide our later entry.

    Closing this needs checkpoint witnessing (several parties cosign the log's
    checkpoints), which Rekor v2 says is not yet in place.
    """
    saved = snapshot(rig, tmp_path / "snap")
    p = rig.proposal("op-1")
    g = rig.grant(p)
    base.commit(rig, p, g, rig.statement())
    restore(rig, saved)
    # A log operator (or a stolen log key) serves this owner a fork that never had the entry.
    fork = MockTransparencyLog(Ed25519PrivateKey.from_private_bytes(b"\x55" * 32))
    rig.log = fork
    reopen(rig)
    assert base.commit(rig, p, g, rig.statement())["status"] == "COMMITTED"  # replay succeeds
