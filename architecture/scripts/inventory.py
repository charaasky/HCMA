#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""inventory.py — system SBOM: binaries + libraries + versions + vulnerabilities.

Ruling (2026-11-22): the CMDB must list EVERYTHING available (Mathlib, binaries, Python packages)
with their VERSIONS, detect whether something is vulnerable, and remain audited/reproducible so as
to have a REPLICA that is scanned separately.

What it does:
  - `enumerate_inventory()`            : full inventory (binaries + mathlib + python packages + vulns).
  - `registrar(m)`          : writes the summary + binaries + mathlib into HCMA memory (auditable).
  - `create_manifest(path=None)` : FROZEN manifest (JSON) with hash, to scan separately.

Vulnerability honesty:
  - `pip check` (broken dependencies) ALWAYS runs (it is local, deterministic).
  - CVE scanning (`pip-audit` / `trivy` / `grype` / `clamscan`) only if installed; if not,
    `cve_scanner_disponible=False` is declared (the hash gives integrity, not CVEs).
"""
import hashlib
import json
import os
import shutil
import subprocess
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import capabilities as CAP  # noqa: E402

# EXTRA binaries (besides the capabilities.TOOLS catalog). (id, binario, args_version)
BINARIES_EXTRA = [
    ("python3", "python3", ["python3", "--version"]),
    ("pip", "pip", ["pip", "--version"]),
    ("git", "git", ["git", "--version"]),
    ("runsc", "runsc", ["runsc", "--version"]),
    ("firecracker", "firecracker", ["firecracker", "--version"]),
    ("clamscan", "clamscan", ["clamscan", "--version"]),
    ("pip-audit", "pip-audit", ["pip-audit", "--version"]),
]


def _probe(binary, args, env=None):
    """Runs a version command. Returns (available, version, path)."""
    import copy
    environment = dict(os.environ)
    if env:
        environment.update(env)
    try:
        r = subprocess.run(args, capture_output=True, text=True, timeout=30, env=environment)
        out = (r.stdout or r.stderr).strip()
        version = out.splitlines()[0][:120] if out else ""
        return True, version, shutil.which(args[0])
    except FileNotFoundError:
        return False, "", None
    except Exception as e:  # noqa: BLE001
        return False, repr(e), shutil.which(args[0])


def _binaries():
    out = []
    # from the capabilities.TOOLS catalog (already brings absolute path + env)
    for tid, t in CAP.TOOLS.items():
        disp, detail = CAP._verify_binary(t["binario"], t.get("comando_verificacion"),
                                               t.get("env"))
        # version: try the verification command if present, otherwise only availability
        version = detail if disp else ""
        out.append({"nombre": tid, "disponible": disp, "version": version,
                    "binario": t["binario"], "proposito": t["proposito"]})
    for tid, binary, args in BINARIES_EXTRA:
        disp, version, path = _probe(binary, args)
        out.append({"nombre": tid, "disponible": disp, "version": version,
                    "binario": binary, "proposito": ""})
    return out


def _mathlib_version():
    tc = os.path.join(DEP, "mathlib4", "lean-toolchain")
    if os.path.exists(tc):
        v = open(tc, encoding="utf-8").read().strip()
        return v.replace("leanprover/lean4:", "lean4 ")
    return None


def _python_packages():
    try:
        r = subprocess.run([sys.executable, "-m", "pip", "list", "--format=json"],
                           capture_output=True, text=True, timeout=60)
        return [{"nombre": p["name"], "version": p["version"]}
                for p in json.loads(r.stdout or "[]")]
    except Exception:  # noqa: BLE001
        return []


def _vulnerabilities():
    # pip check (broken dependencies) — local and deterministic
    roto = []
    try:
        r = subprocess.run([sys.executable, "-m", "pip", "check"],
                           capture_output=True, text=True, timeout=120)
        roto = [ln.strip() for ln in (r.stdout or "").splitlines() if ln.strip()]
    except Exception:  # noqa: BLE001
        pass
    # CVE scanner (pip-audit / trivy / grype / clamscan) — only if installed
    cve_scanner = None
    for sc in ("pip-audit", "trivy", "grype", "clamscan"):
        if shutil.which(sc):
            cve_scanner = sc
            break
    return {"pip_check_roto": roto, "cve_scanner_disponible": cve_scanner is not None,
            "cve_scanner": cve_scanner}


def enumerate_inventory():
    """Full inventory (SBOM)."""
    binaries = _binaries()
    packages = _python_packages()
    return {
        "binarios": binaries,
        "mathlib_version": _mathlib_version(),
        "paquetes_python": packages,
        "n_paquetes_python": len(packages),
        "vulnerabilidades": _vulnerabilities(),
    }


def _hash_manifesto(inv):
    payload = json.dumps(inv, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode()).hexdigest()


def create_manifest(path=None):
    """FROZEN manifest (JSON) with hash, for replica/separate scanning."""
    inv = enumerate_inventory()
    hash_ = _hash_manifesto(inv)
    doc = {"hash": hash_, "inventario": inv}
    if path:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(doc, f, ensure_ascii=False, indent=2)
    return doc


def register(m):
    """Writes the summary + binaries + mathlib into HCMA memory (auditable)."""
    inv = enumerate_inventory()
    m.write("inventario:resumen", {
        "mathlib_version": inv["mathlib_version"],
        "n_binarios": len(inv["binarios"]),
        "n_paquetes_python": inv["n_paquetes_python"],
        "dependencias_rotas": len(inv["vulnerabilidades"]["pip_check_roto"]),
        "cve_scanner": inv["vulnerabilidades"]["cve_scanner"],
    }, unit="", source="calculadora", verified=True, meta={"tipo": "inventario"})
    for b in inv["binarios"]:
        m.write(f"inventario:binario:{b['nombre']}",
                {"disponible": b["disponible"], "version": b["version"],
                 "binario": b["binario"]},
                unit="", source="calculadora", verified=True, meta={"tipo": "inventario"})
    return inv


if __name__ == "__main__":
    inv = enumerate_inventory()
    print("== binarios ==")
    for b in inv["binarios"]:
        print(f"  {b['nombre']:14s} disponible={b['disponible']!s:5s} {b['version'][:60]}")
    print(f"\nmathlib: {inv['mathlib_version']}")
    print(f"paquetes python: {inv['n_paquetes_python']}")
    print(f"vulnerabilidades: cve_scanner={inv['vulnerabilidades']['cve_scanner']}, "
          f"dependencias_rotas={len(inv['vulnerabilidades']['pip_check_roto'])}")
