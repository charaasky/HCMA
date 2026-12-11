# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""pytest collector for HCMA's script-style tests (issue #177).

The core suite splits into two kinds of test files:

* `tests/` — proper pytest/unittest tests, collected and run in-process by pytest.
* `architecture/scripts|dashboard|benchmark`, `spec/thread`, `architecture/firecracker|px-motor`
  — standalone-script tests (a `check()` helper + `sys.exit()`, some also define `def test_*` but
  still rely on module-level setup). These are designed to run in an ISOLATED process; importing
  them under pytest leaks module-level state between tests (and trips their unguarded `sys.exit()`).

This collector runs each `test_*.py` in those six directories as a SINGLE pytest item executed in
a SUBPROCESS — exactly what `.gitlab-ci/run_python_tests.sh` did — so `pytest` can run the whole
suite without the isolation regressions. Coverage of those files is measured with coverage's
subprocess mode (`COVERAGE_PROCESS_START`). The four script-style files under `tests/` (no
`def test_*`) are also run this way; the rest of `tests/` is left to pytest's normal collection.

Why a hookwrapper: since pytest 8, `pytest_collect_file` is NOT firstresult — pytest's default
implementation contributes a `Module` for `test_*.py` too. We wrap the hook and REPLACE the
collected nodes for the script-style files.
"""
import pathlib
import re
import subprocess
import sys

import pytest

# Directories whose test_*.py files ALWAYS run as a subprocess (they are script-style, even the
# ones that happen to define `def test_*`).
SCRIPT_DIRS = (
    "architecture/scripts",
    "architecture/dashboard",
    "architecture/benchmark",
    "spec/thread",
    "architecture/firecracker",
    "architecture/px-motor",
)

_ROOT = pathlib.Path(__file__).resolve().parent

_DEF_TEST_RE = re.compile(r"(?m)^\s*def test_")


class ScriptTestFile(pytest.File):
    def collect(self):
        yield ScriptTestItem.from_parent(self, name="run")


class ScriptTestItem(pytest.Item):
    def runtest(self):
        path = self.parent.path
        try:
            r = subprocess.run(
                [sys.executable, str(path)],
                capture_output=True,
                text=True,
                cwd=str(_ROOT),
                timeout=600,
            )
        except subprocess.TimeoutExpired:
            pytest.fail("timeout (>600s) ejecutando el script", pytrace=False)
        out = (r.stdout or "") + (r.stderr or "")
        # (fix) returncode ANTES del marcador de skip: un script que FALLA (exit != 0) jamás se
        # reclasifica como "skipped" por un substring "SKIP:" en su detalle. El marcador de skip
        # solo cuenta como línea que EMPIEZA con "SKIP:" y únicamente cuando el script salió 0.
        if r.returncode != 0:
            tail = "\n".join(out.strip().splitlines()[-30:])
            pytest.fail(f"exit {r.returncode}:\n{tail}", pytrace=False)
        skip_lines = [ln.strip() for ln in out.splitlines() if ln.strip().startswith("SKIP:")]
        if skip_lines:
            pytest.skip(skip_lines[-1])

    def reportinfo(self):
        return self.parent.path, 0, f"script-style test: {self.parent.path}"


def _relative(file_path: pathlib.Path) -> str:
    try:
        return file_path.relative_to(_ROOT).as_posix()
    except ValueError:
        return file_path.as_posix()


def _is_script_style(file_path: pathlib.Path) -> bool:
    if not (file_path.name.startswith("test_") and file_path.suffix == ".py"):
        return False
    rel = _relative(file_path)
    for d in SCRIPT_DIRS:
        if rel.startswith(d + "/"):
            return True
    # tests/: only the script-style files (no def test_*) run as subprocess; the pytest tests
    # are collected normally.
    if rel.startswith("tests/"):
        try:
            src = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True
        return not _DEF_TEST_RE.search(src)
    return False


@pytest.hookimpl(hookwrapper=True)
def pytest_collect_file(file_path, parent):
    outcome = yield
    if _is_script_style(file_path):
        outcome.force_result([ScriptTestFile.from_parent(parent, path=file_path)])
