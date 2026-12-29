# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""CI regression gate for TCB size budgets, physical channel isolation, and auditor doc anchors."""
from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_audit_tcb():
    spec = importlib.util.spec_from_file_location("audit_tcb", REPO_ROOT / "tools" / "audit_tcb.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_tcb_audit_report_passes_all_budgets_and_anchors():
    audit_tcb = _load_audit_tcb()
    report = audit_tcb.build_report(REPO_ROOT)
    assert report["ok"] is True, f"audit_tcb failed: {report['errors']}"
    assert report["tcb_summary"]["checked_doc_anchors"] >= 45
    assert report["tcb_summary"]["lean_signed_ratifications"] >= 66
    for mod in report["tcb_modules"]:
        assert mod["loc"] <= audit_tcb.MAX_MODULE_LOC, mod
    for mod in report["modularized_perimeter"]:
        assert mod["loc"] <= audit_tcb.MAX_MODULE_LOC, mod


def test_resolve_python_symbol_detects_missing_anchors():
    audit_tcb = _load_audit_tcb()
    assert audit_tcb.resolve_python_symbol("hcma/_core/sqlite_memory.py::HCMAMemorySQLite.write", REPO_ROOT) is not None
    assert audit_tcb.resolve_python_symbol("hcma/_core/sqlite_memory.py::HCMAMemorySQLite.nonexistent", REPO_ROOT) is None
    assert audit_tcb.resolve_python_symbol("hcma/_core/does_not_exist.py::foo", REPO_ROOT) is None
