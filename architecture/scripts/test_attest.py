#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_attest.py — la attestation content-addressed (issue #88) está en sync y detecta drift."""
import importlib.util
import json
import os
import subprocess
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load():
    spec = importlib.util.spec_from_file_location("hcma_attest", os.path.join(REPO, "hcma_attest.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_manifest_in_sync():
    r = subprocess.run(["python3", "hcma_attest.py", "--check"], cwd=REPO,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    print("  ✔ MANIFEST.sha256 en sync con el árbol (attestation)")


def test_scan_deterministic():
    mod = _load()
    files = mod._scan()
    assert len(files) > 100, f"sospechoso: solo {len(files)} archivos"
    assert files == mod._scan()  # determinista
    print(f"  ✔ _scan() determinista ({len(files)} archivos)")


def test_detect_drift():
    mod = _load()
    files = mod._scan()
    some = next(iter(files))
    wrong = dict(files)
    wrong[some] = "0" * 64
    tmp = os.path.join(tempfile.mkdtemp(), "M.json")
    with open(tmp, "w") as fh:
        json.dump({"schema": 1, "commit": "x", "files": wrong}, fh)
    orig = mod.MANIFEST
    mod.MANIFEST = tmp
    try:
        rc = mod.check()
    finally:
        mod.MANIFEST = orig
    assert rc == 1, f"esperaba drift (exit 1), got {rc}"
    print("  ✔ drift detectado (hash incorrecto => exit 1)")


if __name__ == "__main__":
    test_manifest_in_sync()
    test_scan_deterministic()
    test_detect_drift()
    print("\nTEST_ATTEST OK")
