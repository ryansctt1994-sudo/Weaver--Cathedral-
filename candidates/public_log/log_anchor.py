"""PublicLogAnchor: a ConsumptionAnchor whose records are witnessed by an append-only public log.

PROTOTYPE (sandbox only, CANDIDATE_UNRATIFIED). The log here is a MOCK of a
Rekor-style transparency log: hashedrekord-like entries (digest, Ed25519
signature, public key), a log key that signs checkpoints (tree size + RFC 6962
Merkle root), and no search API (Rekor v2 has none). Nothing is submitted to
any real log.

Rules:
* append(): the record's hash is published to the log BEFORE the record is
  written locally and before the protected effect. If the log cannot be
  reached the append raises, so no effect happens (fail closed).
* records(): the local file must verify, then the log's signed checkpoint must
  verify against the pinned log key, then every log entry from the scan start
  to the checkpoint's tree size is read. Any entry signed with this owner's
  anchor key whose digest is not a local record means local state is behind
  the log (rolled back, or a crash after publish): refused.
* Scan start = the log index of the newest local record, or the genesis index
  pinned in the owner's configuration when the local file is empty.
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from candidates.pc_hardened.hardened_commit import FileConsumptionAnchor, HardenedCommitRefused


def _raw(pub: Ed25519PublicKey) -> bytes:
    return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def merkle_root(leaves: list[bytes]) -> bytes:
    """RFC 6962 Merkle tree hash over leaf data."""
    if not leaves:
        return hashlib.sha256(b"").digest()
    nodes = [hashlib.sha256(b"\x00" + leaf).digest() for leaf in leaves]

    def mth(ns: list[bytes]) -> bytes:
        if len(ns) == 1:
            return ns[0]
        k = 1
        while k * 2 < len(ns):
            k *= 2
        return hashlib.sha256(b"\x01" + mth(ns[:k]) + mth(ns[k:])).digest()

    return mth(nodes)


def _leaf(entry: Mapping[str, str]) -> bytes:
    return json.dumps(dict(entry), sort_keys=True, separators=(",", ":")).encode()


class LogUnavailable(Exception):
    pass


class MockTransparencyLog:
    """Stands in for a public append-only log run by someone else. Not a real client."""

    def __init__(self, log_key: Ed25519PrivateKey):
        self._key = log_key
        self.entries: list[dict[str, str]] = []
        self.reachable = True
        self.serve_truncated_at: int | None = None  # simulate a split / stale view

    @property
    def public_key(self) -> bytes:
        return _raw(self._key.public_key())

    def _check(self) -> None:
        if not self.reachable:
            raise LogUnavailable("log unreachable")

    def submit(self, digest_hex: str, signature_hex: str, public_key_hex: str) -> int:
        self._check()
        pub = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        pub.verify(bytes.fromhex(signature_hex), bytes.fromhex(digest_hex))  # log refuses bad signatures
        self.entries.append({"digest": digest_hex, "signature": signature_hex, "public_key": public_key_hex})
        return len(self.entries) - 1

    def checkpoint(self) -> dict[str, Any]:
        self._check()
        size = len(self.entries) if self.serve_truncated_at is None else self.serve_truncated_at
        root = merkle_root([_leaf(e) for e in self.entries[:size]])
        body = f"mock-log\n{size}\n{root.hex()}\n".encode()
        return {"size": size, "root": root.hex(), "signature": self._key.sign(body).hex()}

    def read(self, start: int, end: int) -> list[dict[str, str]]:
        self._check()
        return [dict(e) for e in self.entries[start:end]]


class PublicLogAnchor:
    """ConsumptionAnchor protocol: records(), append(kind, body), lock()."""

    def __init__(
        self,
        path: str | Path,
        *,
        log: MockTransparencyLog,
        log_public_key: bytes,
        anchor_key: Ed25519PrivateKey,
        genesis_index: int = 0,
    ):
        self._local = FileConsumptionAnchor(path)
        self.path = self._local.path
        self._index_path = Path(str(self.path) + ".logidx")
        self._index_path.touch(exist_ok=True)
        self.log = log
        self._log_pub = Ed25519PublicKey.from_public_bytes(log_public_key)
        self._anchor_key = anchor_key
        self._anchor_pub_hex = _raw(anchor_key.public_key()).hex()
        self.genesis_index = genesis_index

    def lock(self) -> Any:
        return self._local.lock()

    # -- log side ---------------------------------------------------------
    def _verified_view(self) -> tuple[int, list[dict[str, str]]]:
        try:
            cp = self.log.checkpoint()
            entries = self.log.read(0, cp["size"])
        except LogUnavailable:
            raise HardenedCommitRefused("witness_log_unreachable") from None
        body = f"mock-log\n{cp['size']}\n{cp['root']}\n".encode()
        try:
            self._log_pub.verify(bytes.fromhex(cp["signature"]), body)
        except (InvalidSignature, ValueError):
            raise HardenedCommitRefused("witness_log_checkpoint_invalid") from None
        if len(entries) != cp["size"] or merkle_root([_leaf(e) for e in entries]).hex() != cp["root"]:
            raise HardenedCommitRefused("witness_log_inconsistent")
        return cp["size"], entries

    def _local_indexes(self) -> list[int]:
        out = []
        for line in self._index_path.read_text(encoding="utf-8").splitlines():
            try:
                out.append(int(line))
            except ValueError:
                raise HardenedCommitRefused("anchor_corrupt") from None
        return out

    # -- protocol ---------------------------------------------------------
    def records(self) -> list[dict[str, Any]]:
        local = self._local.records()
        idx = self._local_indexes()
        if len(idx) != len(local):
            raise HardenedCommitRefused("anchor_corrupt")
        size, entries = self._verified_view()
        mine_local = {r["hash"] for r in local}
        start = idx[-1] if idx else self.genesis_index
        if start > size:
            # Local state claims entries the log does not show: stale or split view.
            raise HardenedCommitRefused("witness_log_behind_local")
        for i, rec in zip(idx, local):
            if i >= size or entries[i]["digest"] != rec["hash"] or entries[i]["public_key"] != self._anchor_pub_hex:
                raise HardenedCommitRefused("anchor_not_on_log")
        for e in entries[start:size]:
            if e["public_key"] != self._anchor_pub_hex:
                continue  # other users of the public log
            try:
                Ed25519PublicKey.from_public_bytes(bytes.fromhex(e["public_key"])).verify(
                    bytes.fromhex(e["signature"]), bytes.fromhex(e["digest"])
                )
            except (InvalidSignature, ValueError):
                continue
            if e["digest"] not in mine_local:
                raise HardenedCommitRefused("anchor_rollback_detected")
        return local

    def append(self, kind: str, body: Mapping[str, Any]) -> int:
        existing = self.records()  # also runs the log check
        from candidates.pc_hardened.hardened_commit import ANCHOR_SCHEMA, _record_hash

        rec: dict[str, Any] = {
            "schema_id": ANCHOR_SCHEMA,
            "seq": len(existing) + 1,
            "prev": existing[-1]["hash"] if existing else "0" * 64,
            "kind": kind,
            "body": dict(body),
        }
        rec["hash"] = _record_hash(rec)
        sig = self._anchor_key.sign(bytes.fromhex(rec["hash"])).hex()
        try:
            log_index = self.log.submit(rec["hash"], sig, self._anchor_pub_hex)  # publish first
        except LogUnavailable:
            raise HardenedCommitRefused("witness_log_unreachable") from None
        with open(self.path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec, sort_keys=True, separators=(",", ":")) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        with open(self._index_path, "a", encoding="utf-8") as fh:
            fh.write(f"{log_index}\n")
            fh.flush()
            os.fsync(fh.fileno())
        return int(rec["seq"])
