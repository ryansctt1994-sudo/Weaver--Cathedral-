from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from run import build

FILES = ["grant.json", "proposal.json", "result.json"]


class DemoCheckFailed(AssertionError):
    """Explicit check that still runs under python -O (R1 register CX-07)."""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(bundle: Path) -> None:
    manifest = json.loads((bundle / "MANIFEST.json").read_text(encoding="utf-8"))
    if not (manifest["schema_id"] == "cathedral.external_effect.demo_manifest.v1"):
        raise DemoCheckFailed('check failed: manifest["schema_id"] == "cathedral.external_effect.demo_manifest.v1"')
    if not (manifest["demo_id"] == "external_effect_001"):
        raise DemoCheckFailed('check failed: manifest["demo_id"] == "external_effect_001"')
    if not (manifest["synthetic_fixture_key"] is True):
        raise DemoCheckFailed('check failed: manifest["synthetic_fixture_key"] is True')
    if not (set(manifest["artifacts"]) == set(FILES)):
        raise DemoCheckFailed('check failed: set(manifest["artifacts"]) == set(FILES)')
    for name in FILES:
        if not (sha256_file(bundle / name) == manifest["artifacts"][name]):
            raise DemoCheckFailed('check failed: sha256_file(bundle / name) == manifest["artifacts"][name]')

    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    if not (result["local_commit_status"] == "COMMITTED"):
        raise DemoCheckFailed('check failed: result["local_commit_status"] == "COMMITTED"')
    if not (result["prepared"]["status"] == "PREPARED"):
        raise DemoCheckFailed('check failed: result["prepared"]["status"] == "PREPARED"')
    if not (result["dispatched"]["status"] == "DISPATCHED"):
        raise DemoCheckFailed('check failed: result["dispatched"]["status"] == "DISPATCHED"')
    if not (result["unknown"]["status"] == "UNKNOWN_EFFECT"):
        raise DemoCheckFailed('check failed: result["unknown"]["status"] == "UNKNOWN_EFFECT"')
    if not (result["confirmed"]["status"] == "CONFIRMED"):
        raise DemoCheckFailed('check failed: result["confirmed"]["status"] == "CONFIRMED"')
    if not (result["remote_query"]["applied"] is True):
        raise DemoCheckFailed('check failed: result["remote_query"]["applied"] is True')
    if not (result["remote_apply_count"] == 1):
        raise DemoCheckFailed('check failed: result["remote_apply_count"] == 1')

    with tempfile.TemporaryDirectory(prefix="cathedral-external-rebuild-") as td:
        rebuilt = Path(td) / "bundle"
        build(rebuilt)
        for name in FILES + ["MANIFEST.json"]:
            if not ((bundle / name).read_bytes() == (rebuilt / name).read_bytes()):
                raise DemoCheckFailed(name)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    verify(args.bundle)
    print("external_effect_001 verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
