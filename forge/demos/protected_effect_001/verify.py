from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from run import build

ARTIFACTS = ["grant.json", "negative_cases.json", "proposal.json", "result.json"]


class DemoCheckFailed(AssertionError):
    """Explicit check that still runs under python -O (R1 register CX-07)."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(bundle: Path) -> None:
    manifest = json.loads((bundle / "MANIFEST.json").read_text(encoding="utf-8"))
    if not (manifest["schema_id"] == "cathedral.protected_effect.demo_manifest.v1"):
        raise DemoCheckFailed('check failed: manifest["schema_id"] == "cathedral.protected_effect.demo_manifest.v1"')
    if not (manifest["demo_id"] == "protected_effect_001"):
        raise DemoCheckFailed('check failed: manifest["demo_id"] == "protected_effect_001"')
    if not (manifest["synthetic_fixture_key"] is True):
        raise DemoCheckFailed('check failed: manifest["synthetic_fixture_key"] is True')
    if not (set(manifest["artifacts"]) == set(ARTIFACTS)):
        raise DemoCheckFailed('check failed: set(manifest["artifacts"]) == set(ARTIFACTS)')

    for name in ARTIFACTS:
        if not (sha256_file(bundle / name) == manifest["artifacts"][name]):
            raise DemoCheckFailed('check failed: sha256_file(bundle / name) == manifest["artifacts"][name]')

    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    if not (result["first"]["status"] == "COMMITTED"):
        raise DemoCheckFailed('check failed: result["first"]["status"] == "COMMITTED"')
    if not (result["retry"]["status"] == "ALREADY_COMMITTED"):
        raise DemoCheckFailed('check failed: result["retry"]["status"] == "ALREADY_COMMITTED"')
    if not (result["counter_value"] == 1):
        raise DemoCheckFailed('check failed: result["counter_value"] == 1')
    if not (result["table_counts"] == {
        "counter_state": 1,
        "grants_consumed": 1,
        "journal": 1,
        "outbox": 1,
        "operations": 1,
    }):
        raise DemoCheckFailed('check failed: result["table_counts"] == { "counter_state": 1, "grants_consumed": 1, "journal": 1, "outbox": 1, "operations": 1, }')

    negatives = json.loads((bundle / "negative_cases.json").read_text(encoding="utf-8"))
    if not (negatives["forged_signature"] == "grant_signature_invalid"):
        raise DemoCheckFailed('check failed: negatives["forged_signature"] == "grant_signature_invalid"')
    if not (negatives["changed_proposal"] == "proposal_digest_mismatch"):
        raise DemoCheckFailed('check failed: negatives["changed_proposal"] == "proposal_digest_mismatch"')
    if not (negatives["expired_grant"] == "grant_expired"):
        raise DemoCheckFailed('check failed: negatives["expired_grant"] == "grant_expired"')
    if not (negatives["fault_after_journal"]["counter_value"] == 0):
        raise DemoCheckFailed('check failed: negatives["fault_after_journal"]["counter_value"] == 0')
    if not (all(v == 0 for v in negatives["fault_after_journal"]["table_counts"].values())):
        raise DemoCheckFailed('check failed: all(v == 0 for v in negatives["fault_after_journal"]["table_counts"].values())')

    with tempfile.TemporaryDirectory(prefix="cathedral-rebuild-") as td:
        rebuilt = Path(td) / "bundle"
        build(rebuilt)
        for name in ARTIFACTS + ["MANIFEST.json"]:
            if not ((bundle / name).read_bytes() == (rebuilt / name).read_bytes()):
                raise DemoCheckFailed(name)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    verify(args.bundle)
    print("protected_effect_001 verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
