from __future__ import annotations

import argparse
import hashlib
import json
import tempfile
from pathlib import Path

from run import build

FILES = ["grant.json", "proposal.json", "result.json"]


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify(bundle: Path) -> None:
    manifest = json.loads((bundle / "MANIFEST.json").read_text(encoding="utf-8"))
    assert manifest["schema_id"] == "cathedral.external_effect.demo_manifest.v1"
    assert manifest["demo_id"] == "external_effect_001"
    assert manifest["synthetic_fixture_key"] is True
    assert set(manifest["artifacts"]) == set(FILES)
    for name in FILES:
        assert sha256_file(bundle / name) == manifest["artifacts"][name]

    result = json.loads((bundle / "result.json").read_text(encoding="utf-8"))
    assert result["local_commit_status"] == "COMMITTED"
    assert result["prepared"]["status"] == "PREPARED"
    assert result["dispatched"]["status"] == "DISPATCHED"
    assert result["unknown"]["status"] == "UNKNOWN_EFFECT"
    assert result["confirmed"]["status"] == "CONFIRMED"
    assert result["remote_query"]["applied"] is True
    assert result["remote_apply_count"] == 1

    with tempfile.TemporaryDirectory(prefix="cathedral-external-rebuild-") as td:
        rebuilt = Path(td) / "bundle"
        build(rebuilt)
        for name in FILES + ["MANIFEST.json"]:
            assert (bundle / name).read_bytes() == (rebuilt / name).read_bytes(), name


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("bundle", type=Path)
    args = parser.parse_args()
    verify(args.bundle)
    print("external_effect_001 verified")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
