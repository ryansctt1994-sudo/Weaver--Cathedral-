"""Full-run gate for the R1 counterexample register (CX-07, CX-08).

A full run (pytest with no path, -k or -m arguments, so the configured
testpaths) must:
  * import every required dependency (a missing one is an error, never a skip),
  * collect at least the recorded number of tests,
  * collect every test the register requires, and see each finish with its
    expected outcome (passed, or xfailed for a gap pinned as open).
Otherwise the session exits non-zero even if every collected test passed.
A partial run is allowed and says so in the summary: it is not evidence.
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path

import pytest

REGISTER = Path("tests") / "regressions" / "cx_register.json"
_STATE: dict = {}


def _load_register(root: Path) -> dict:
    path = root / REGISTER
    return json.loads(path.read_text(encoding="utf-8")) if path.exists() else {}


def _is_full_run(config: pytest.Config) -> bool:
    if config.option.keyword or config.option.markexpr or config.option.deselect or config.option.ignore:
        return False
    testpaths = config.getini("testpaths") or []
    given = {str(Path(a)) for a in config.args}
    return bool(testpaths) and given == {str(Path(t)) for t in testpaths}


def pytest_configure(config: pytest.Config) -> None:
    register = _load_register(config.rootpath)
    _STATE.update(register=register, full=_is_full_run(config), collected=[], outcomes={}, problems=[])
    if _STATE["full"]:
        for module in register.get("required_dependencies", []):
            try:
                importlib.import_module(module)
            except Exception as exc:  # a missing dependency is a failure, not a skip
                raise pytest.UsageError(f"CX-08 gate: required dependency {module!r} not importable: {exc}")


def pytest_collection_modifyitems(session, config, items) -> None:
    _STATE["collected"] = [item.nodeid for item in items]


def pytest_runtest_logreport(report) -> None:
    nodeid, outcomes = report.nodeid, _STATE.setdefault("outcomes", {})
    if hasattr(report, "wasxfail"):
        outcomes[nodeid] = "xpassed" if report.passed else "xfailed"
    elif report.failed:
        outcomes[nodeid] = "failed"
    elif report.skipped:
        outcomes.setdefault(nodeid, "skipped")
    elif report.when == "call" and report.passed:
        outcomes[nodeid] = "passed"


def _check() -> list[str]:
    register, problems = _STATE.get("register") or {}, []
    collected, outcomes = set(_STATE.get("collected", [])), _STATE.get("outcomes", {})
    floor = register.get("min_collected", 0)
    if len(collected) < floor:
        problems.append(f"collected {len(collected)} tests, register requires at least {floor}")
    for cx in register.get("entries", []):
        for nodeid, expected in cx.get("tests", {}).items():
            if nodeid not in collected:
                problems.append(f"{cx['id']}: required test not collected: {nodeid}")
            elif outcomes.get(nodeid) != expected:
                problems.append(f"{cx['id']}: {nodeid} ended {outcomes.get(nodeid, 'not run')}, expected {expected}")
    return problems


def pytest_sessionfinish(session, exitstatus) -> None:
    if _STATE.get("full") and _STATE.get("register"):
        _STATE["problems"] = _check()
        if _STATE["problems"] and session.exitstatus == 0:
            session.exitstatus = 1


def pytest_terminal_summary(terminalreporter) -> None:
    if not _STATE.get("register"):
        return
    if not _STATE.get("full"):
        terminalreporter.write_line("CX gate: PARTIAL RUN (paths, -k, -m, --ignore or --deselect given); not a full-suite result.", yellow=True)
    elif _STATE.get("problems"):
        for line in _STATE["problems"]:
            terminalreporter.write_line(f"CX gate FAIL: {line}", red=True)
    else:
        terminalreporter.write_line(f"CX gate: {len(_STATE['collected'])} collected; every required register test ended as expected.", green=True)
