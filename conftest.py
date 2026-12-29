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
    "architecture/deploy",
    # Quirófano (fuera del TCB): script-style — sus `def test_*` usan check() sin assert, así que
    # recolectados in-process darían verde siempre; corren como subproceso (exit code manda).
    "tools/weight_surgery/tests",
)

_ROOT = pathlib.Path(__file__).resolve().parent

_DEF_TEST_RE = re.compile(r"(?m)^\s*def test_")

# Razones de skip LEGÍTIMAS: dependencias/entorno ausentes en CI o en un checkout limpio
# (Lean, PyMuPDF, web_search/pint, KVM/Firecracker, ngspice, OpenFOAM, numpy, firma, telemetría
# real, clave de red). Un skip cuya razón NO matchea esta allowlist es un FALLO: cobertura que
# desapareció sin revisión (el verde del CI deja de significar lo que dice).
ALLOWED_SKIP_PATTERNS = (
    "firecracker",    # VM end-to-end (requiere KVM)
    "kvm",
    "leanchecker",    # validación integral de Lean (sandbox/leanchecker); evita matchear "clean"
    "sandbox, lean",
    "fitz",           # PyMuPDF (extracción de PDFs)
    "pymupdf",
    "sympy",         # verificación simbólica (verify_ecuaciones en bwrap; ausente en CI setup-python)
    "pint",           # web_search / prototype (solo en .deps)
    "prototype",
    "web_search",
    "ngspice",
    "hhem",          # HHEM-2.1-Open (Vectara) — modelo de faithfulness, ausente en CI
    "reranker",      # cross-encoder de rerank (mmarco/bge-reranker) — ausente en CI
    "mmarco",
    "openfoam",
    "numpy",
    "psutil",         # dependencia del dashboard (unittest.skipIf en tests/)
    "cryptography",
    "paquete hcma",
    "telemetry.db",
    "openrouter",
    "api_key",
    "mldsa",          # ML-DSA (cryptography<45)
    "ml-dsa",
    "llguidance",      # structured output (json_schema) live: requiere binario llama-server + tag con llguidance
    "llama-server",    # verificación live del binario de inferencia local (ausente en CI)
    ".deps",          # dependencia faltante en .deps
    "dependencia",
)


def _skip_allowed(line: str) -> bool:
    """Un skip cuenta como permitido solo si su razón matchea la allowlist de dependencias/entorno."""
    low = line.lower()
    return any(p in low for p in ALLOWED_SKIP_PATTERNS)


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
            unexpected = [ln for ln in skip_lines if not _skip_allowed(ln)]
            if unexpected:
                tail = "\n".join(out.strip().splitlines()[-30:])
                pytest.fail(
                    "skip NO permitido (revisá ALLOWED_SKIP_PATTERNS en conftest.py): "
                    f"{unexpected[-1]}\n{tail}",
                    pytrace=False,
                )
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


def _report_skip_reason(report):
    """Extrae la razón de un report skipped (pytest.skip / importorskip / skipif / unittest.skipIf)."""
    lr = getattr(report, "longrepr", None)
    if isinstance(lr, tuple) and len(lr) == 3:
        return str(lr[2])
    if lr is None:
        return None
    return str(lr)


_UNEXPECTED_SKIPS = []


def pytest_runtest_logreport(report):
    """Acumula (no decide) los skips cuya razón no matchea la allowlist. Hook CORE: corre aunque
    el plugin de terminal esté deshabilitado (`-p no:terminal`), a diferencia de
    pytest_terminal_summary. Cubre skips script-style E in-process (pytest.skip / importorskip /
    skipif / unittest.skipIf)."""
    if getattr(report, "skipped", False):
        reason = _report_skip_reason(report)
        if reason and not _skip_allowed(reason):
            _UNEXPECTED_SKIPS.append((getattr(report, "nodeid", "?"), reason))


def pytest_sessionfinish(session, exitstatus):
    """Decisión fail-closed en un hook CORE (no depende del plugin de terminal): si hubo un skip
    inesperado, la sesión termina con exit status 1 aunque el resto haya pasado."""
    if _UNEXPECTED_SKIPS:
        session.exitstatus = 1


def pytest_terminal_summary(terminalreporter, exitstatus):
    """Solo muestra el mensaje de los skips inesperados (el FAIL real ya lo puso pytest_sessionfinish)."""
    if _UNEXPECTED_SKIPS:
        terminalreporter.section(
            "skips NO permitidos (cobertura perdida sin revisión)", sep="=", red=True
        )
        for nodeid, reason in _UNEXPECTED_SKIPS:
            terminalreporter.line(f"  {nodeid}: {reason}")
        terminalreporter.line(
            f"Revisá ALLOWED_SKIP_PATTERNS en conftest.py ({len(_UNEXPECTED_SKIPS)} skip(s) inesperado(s))."
        )
