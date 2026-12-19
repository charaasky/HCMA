#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_security_scan.py — fail-closed de security_scan.scan() ante fallos de ClamAV (#222).

Cubre los 5 caminos deterministas (monkeypatch de `shutil.which` y `subprocess.run`):
  1. clamscan ausente            → ok True, av False, malware False (solo hash)
  2. rc=0                        → ok True, av True, malware False (limpio)
  3. rc=1                        → ok True, av True, malware True
  4. rc=2                        → ok False, av True, malware False (error de escaneo)
  5. TimeoutExpired              → ok False

Uso: python3 architecture/scripts/test_security_scan.py
Exit 0 = OK, 1 = FAIL.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import security_scan as ES

FAIL = []


def check(cond, label, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + label + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(label)


print("== test_security_scan (fail-closed de ClamAV) ==")

fd, path = tempfile.mkstemp(prefix="hcma_scan_test_")
os.close(fd)
with open(path, "w") as f:
    f.write("artifact")

real_which = ES.shutil.which
real_run = ES.subprocess.run


class _R:
    def __init__(self, rc, out="", err=""):
        self.returncode = rc
        self.stdout = out
        self.stderr = err


# 1) clamscan ausente → degradación honesta (solo hash)
ES.shutil.which = lambda *a, **k: None
try:
    r = ES.scan(path)
    check(r["ok"] is True and r["av_disponible"] is False and r["malware_encontrado"] is False,
          "clamscan ausente → ok True, av False, malware False (solo hash)", r)
finally:
    ES.shutil.which = real_which

# 2) rc=0 (limpio)
ES.shutil.which = lambda *a, **k: "/usr/bin/clamscan"
ES.subprocess.run = lambda *a, **k: _R(0)
try:
    r = ES.scan(path)
    check(r["ok"] is True and r["av_disponible"] is True and r["malware_encontrado"] is False,
          "rc=0 → ok True, av True, malware False", r)
finally:
    ES.subprocess.run = real_run

# 3) rc=1 (malware)
ES.shutil.which = lambda *a, **k: "/usr/bin/clamscan"
ES.subprocess.run = lambda *a, **k: _R(1, out="FOUND")
try:
    r = ES.scan(path)
    check(r["ok"] is True and r["av_disponible"] is True and r["malware_encontrado"] is True,
          "rc=1 → ok True, av True, malware True", r)
finally:
    ES.subprocess.run = real_run

# 4) rc=2 (error de escaneo → fail-closed, sin evento de malware)
ES.shutil.which = lambda *a, **k: "/usr/bin/clamscan"
ES.subprocess.run = lambda *a, **k: _R(2)
try:
    r = ES.scan(path)
    check(r["ok"] is False and r["av_disponible"] is True and r["malware_encontrado"] is False
          and "detalle" in r,
          "rc=2 → ok False, av True, malware False", r)
finally:
    ES.subprocess.run = real_run

# 5) TimeoutExpired → fail-closed
def _timeout(*a, **k):
    raise subprocess.TimeoutExpired(cmd="clamscan", timeout=180)


ES.shutil.which = lambda *a, **k: "/usr/bin/clamscan"
ES.subprocess.run = _timeout
try:
    r = ES.scan(path)
    check(r["ok"] is False and r["av_disponible"] is True and r["malware_encontrado"] is False,
          "TimeoutExpired → ok False", r)
finally:
    ES.subprocess.run = real_run
    ES.shutil.which = real_which

os.remove(path)

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
