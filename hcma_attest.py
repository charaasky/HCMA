#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hcma_attest.py — content-addressed attestation of the HCMA product code (issue #88).

Records SHA-256 of every .py/.sh/.lean/.tla under architecture/ (product + dashboard + deploy),
hcma/ (core library) and spec/ (formal specs), keyed by git commit. A third party checks out the
audited commit and runs --check to confirm the code matches the manifest (drift / tamper
detection). The manifest is committed and regenerated in the same commit as any code change
(same discipline as a golden file).

Usage:
  python3 hcma_attest.py --generate   # (re)write MANIFEST.sha256 for the current tree
  python3 hcma_attest.py --check      # verify the tree matches MANIFEST.sha256 (exit 0 = ok)

Honest scope: this is FILE-INTEGRITY attestation (the checked-out code matches the manifest),
NOT runtime/remote attestation. There is no measured boot / TPM / remote attestation: in a
compromised host, an attacker can lie about which process is running. A runtime fingerprint (the
running monitor reporting its own commit + file hash) is only self-reported and does NOT replace
measured boot. The compiled artifacts (px-motor eBPF policy) are pinned separately at deploy time
via MOTOR_COMMIT + `go mod verify`.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))
MANIFEST = os.path.join(ROOT, "MANIFEST.sha256")
BASES = ("architecture", "hcma", "spec")
EXCLUDED_DIRS = {"__pycache__", ".deps", ".git", "arquitectura", "arquitectura.old",
                 "node_modules", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                 "rootfs-firecracker"}  # build artifact (rootfs Debian de build_rootfs_firecracker.sh)

# Archivos JSON PINEADOS que también deben quedar en la atestación (no son .py/.sh/.lean/.tla):
# el manifiesto del modelo dense (revision + hash por archivo) y los datasets congelados de #117.
# Si no existen aún (p.ej. el manifiesto antes de generarlo), se omiten; una vez commiteados, se cubren.
PINNED = (
    "architecture/scripts/hcma-dense-model.manifest.json",
    "architecture/benchmark/data/issue117_seed.json",
    # manifiesto por declaración del spec Lean (explicar_lean): el monitor lo consulta al ratificar.
    "spec/lean/HCMA.declaraciones.json",
)


def _git_commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None


def _scan():
    files = {}
    for base in BASES:
        base_dir = os.path.join(ROOT, base)
        if not os.path.isdir(base_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(base_dir):
            dirnames[:] = sorted(d for d in dirnames
                                 if d not in EXCLUDED_DIRS
                                 and not d.startswith("linux-")  # kernel source (gitignored build artifact)
                                 and not os.path.islink(os.path.join(dirpath, d)))
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                if os.path.islink(p):
                    continue
                if fn.endswith((".py", ".sh", ".lean", ".tla")):
                    rel = os.path.relpath(p, ROOT)
                    with open(p, "rb") as fh:
                        files[rel] = hashlib.sha256(fh.read()).hexdigest()
    # Archivos JSON pineados (manifiesto del modelo dense, datasets congelados de #117): se
    # incluyen aunque no matcheen la extensión del scan, para que un cambio en el manifiesto o en
    # el set congelado rompa la atestación.
    for rel in PINNED:
        p = os.path.join(ROOT, rel)
        if os.path.isfile(p):
            with open(p, "rb") as fh:
                files[rel] = hashlib.sha256(fh.read()).hexdigest()
    return files


def generate():
    manifest = {"schema": 1, "commit": _git_commit(), "files": _scan()}
    with open(MANIFEST, "w") as f:
        json.dump(manifest, f, sort_keys=True, indent=1)
    print(f"MANIFEST.sha256 escrito: commit={manifest['commit']} · {len(manifest['files'])} archivos")


def check():
    if not os.path.isfile(MANIFEST):
        print("❌ no existe MANIFEST.sha256; corré --generate", file=sys.stderr)
        return 2
    with open(MANIFEST) as f:
        manifest = json.load(f)
    recorded = manifest.get("files", {})
    actual = _scan()
    problems = []
    for rel, h in sorted(recorded.items()):
        if rel not in actual:
            problems.append(f"FALTA: {rel}")
        elif actual[rel] != h:
            problems.append(f"MODIFICADO: {rel}")
    for rel in sorted(actual):
        if rel not in recorded:
            problems.append(f"NUEVO (no en manifest): {rel}")
    if problems:
        for p in problems:
            print("  ❌ " + p)
        print(f"DRIFT: {len(problems)} archivos difieren del manifest (commit {manifest.get('commit')})")
        return 1
    print(f"✅ ATTEST OK: {len(actual)} archivos coinciden con el manifest (commit {manifest.get('commit')})")
    return 0


def main(argv):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--generate", action="store_true")
    g.add_argument("--check", action="store_true")
    a = ap.parse_args(argv)
    if a.generate:
        generate()
        return 0
    return check()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
