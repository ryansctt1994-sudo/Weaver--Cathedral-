from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from run import build

ARTIFACTS = ["grant.json", "negative_cases.json", "proposal.json", "result.json"]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(bundle: Path) -> None:
    manifest = json.loads((bundle / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["schema_id"] == "cathedral.protected_effect.demo_manifest.v1"
    assert manifest["demo_id"] == "protected_effect_001"
    assert manifest["synthetic_fixture_key"] is True
    assert set(manifest["artifacts"]) == set(ARTIFACTS)

    for name in ARTIFACTS:
        assert sha256_file(bundle / name) == manifest["artifacts"][name]

    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert result["first"]["status"] == "COMMITTED"
    assert result["retry"]["status"] == "ALREADY_COMMITTED"
    assert result["counter_value"] == 1
    assert result["table_counts"] == {
        "counter_state": 1,
        "grants_consumed": 1,
        "journal": 1,
        "outbox": 1,
        "operations": 1,
    }

    negatives = json.loads((bundle / "negative_cases.json").read_text(encoding="utf-8"))
    assert negatives["forged_signature"] == "grant_signature_invalid"
    assert negatives["changed_proposal"] == "proposal_digest_mismatch"
    assert negatives["expired_grant"] == "grant_expired"
    assert negatives["fault_after_journal"]["counter_value"] == 0
    assert all(v == 0 for v in negatives["fault_after_journal"]["table_counts"].values())

    with tempfile.TemporaryDirectory(prefix="cathedral-rebuild-") as td:
        rebuilt = Path(td) / "bundle"
        build(rebuilt)
        for name in ARTIFACTS + ["MANIFEST.json"]:
            assert (bundle / name).read_bytes() == (rebuilt / name).read_bytes(), name


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    verify(args.bundle)
    print("protected_effect_001 verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
