"""Tests for R1 register rows that live in this repo and had no test yet.

CX-07: -O must not change what a check does.
CX-08: the full-run gate in conftest.py must fail a green-looking run.
CX-09: Cathedral's intake path must refuse the WX-CJSON-1 reject vectors.
"""

from __future__ import annotations

import ast
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core.authority.canonical import JCS_RFC8785, canonicalize

ROOT = Path(__file__).resolve().parent.parent
NON_CODE_DIRS = {".git", "__pycache__", ".venv", "node_modules"}


def _non_test_modules():
    for path in ROOT.rglob("*.py"):
        rel = path.relative_to(ROOT)
        if NON_CODE_DIRS & set(rel.parts) or "tests" in rel.parts:
            continue
        if path.name.startswith("test_") or path.name == "conftest.py":
            continue
        yield rel, path


def test_cx07_no_assert_outside_tests():
    found = []
    for rel, path in _non_test_modules():
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Assert):
                found.append(f"{rel}:{node.lineno}")
    if found:
        raise AssertionError("assert used as a check outside tests (stripped by -O): " + ", ".join(found))


@pytest.mark.parametrize("demo,field,value", [
    ("protected_effect_001", "counter_value", 7),
    ("external_effect_001", "remote_apply_count", 2),
])
def test_cx07_demo_verifier_refuses_tampered_bundle_under_O(tmp_path, demo, field, value):
    demo_dir = ROOT / "forge" / "demos" / demo
    env = {**os.environ, "PYTHONPATH": str(ROOT)}
    bundle = tmp_path / "bundle"
    built = subprocess.run([sys.executable, "run.py", str(bundle)], cwd=demo_dir, env=env,
                           capture_output=True, text=True)
    if built.returncode != 0:
        raise AssertionError(built.stderr[-400:])
    result_path = bundle / "result.json"
    result = json.loads(result_path.read_text(encoding="utf-8"))
    result[field] = value
    result_path.write_text(json.dumps(result), encoding="utf-8")
    for flags in ([], ["-O"]):
        run = subprocess.run([sys.executable, *flags, "verify.py", str(bundle)], cwd=demo_dir,
                             env=env, capture_output=True, text=True)
        if run.returncode == 0:
            raise AssertionError(f"{demo} verify.py {flags} accepted a tampered bundle")


GATE_PROJECT_TESTS = """
import pytest
def test_ok():
    pass
def test_required():
    {body}
"""


def _gate_project(tmp_path, body, required, floor=2, deps=()):
    proj = tmp_path / "proj"
    (proj / "tests" / "regressions").mkdir(parents=True)
    shutil.copy(ROOT / "conftest.py", proj / "conftest.py")
    (proj / "pytest.ini").write_text("[pytest]\ntestpaths = tests\n", encoding="utf-8")
    (proj / "tests" / "test_mini.py").write_text(GATE_PROJECT_TESTS.format(body=body), encoding="utf-8")
    register = {"min_collected": floor, "required_dependencies": list(deps),
                "entries": [{"id": "CX-T", "tests": {"tests/test_mini.py::test_required": required}}]}
    (proj / "tests" / "regressions" / "cx_register.json").write_text(json.dumps(register), encoding="utf-8")
    return proj


def _run(proj, *args):
    return subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", *args],
                          cwd=proj, capture_output=True, text=True)


GATE_CASES = [
    ("all as expected", "pass", "passed", 2, (), False),
    ("required test skipped", "pytest.skip('solver missing')", "passed", 2, (), True),
    ("too few collected", "pass", "passed", 3, (), True),
    ("dependency missing", "pass", "passed", 2, ("no_such_module_cx08",), True),
    ("pinned gap still open", "pytest.xfail('open')", "xfailed", 2, (), False),
    ("pinned gap silently closed", "pass", "xfailed", 2, (), True),
]


@pytest.mark.parametrize("case,body,required,floor,deps,want_fail",
                         [pytest.param(*c, id=c[0]) for c in GATE_CASES])
def test_cx08_full_run_gate(tmp_path, case, body, required, floor, deps, want_fail):
    proj = _gate_project(tmp_path, body, required, floor, deps)
    full = _run(proj)
    if (full.returncode != 0) != want_fail:
        raise AssertionError(f"{case}: exit {full.returncode}\n{full.stdout[-600:]}{full.stderr[-300:]}")


def test_cx08_partial_run_is_labelled(tmp_path):
    proj = _gate_project(tmp_path, "pytest.skip('x')", "passed")
    part = _run(proj, "tests/test_mini.py")
    if "PARTIAL RUN" not in part.stdout:
        raise AssertionError(part.stdout[-400:])


VECTORS = json.loads((ROOT / "tests" / "regressions" / "wx_cjson_1_reject.json").read_text(encoding="utf-8"))["reject"]
# Accepted by Cathedral's json.loads + JCS path on Dec 8 (R1 CX-09). Closing
# these is R1 step 3 (WX-CJSON-1 strict reader at intake); each then XPASSes
# and strict=True turns that into a failure until this list is updated.
KNOWN_ACCEPTED = {"X01", "X02", "X03", "X06", "X10", "X11", "X14"}


def _intake(raw: bytes) -> str:
    return canonicalize(json.loads(raw.decode("utf-8")), JCS_RFC8785)


@pytest.mark.parametrize("vector", [
    pytest.param(v, id=v["id"], marks=pytest.mark.xfail(strict=True, reason="CX-09 open until WX-CJSON-1 at intake"))
    if v["id"].split("-")[0] in KNOWN_ACCEPTED else pytest.param(v, id=v["id"])
    for v in VECTORS
])
def test_cx09_intake_refuses_wx_cjson_1_reject_vector(vector):
    with pytest.raises(Exception):
        _intake(bytes.fromhex(vector["input_hex"]))
