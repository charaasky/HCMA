#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""security_scan.py — artifact scanning (integrity + antivirus) for wiring.

Closes the "the hash is declared by hand" gap: the hash of the installed artifact is COMPUTED
deterministically (SHA-256), and the malware scan runs with ClamAV IF available. If there is no
antivirus, `av_disponible=False` is declared (honesty: the hash gives INTEGRITY, not malware
detection; malware detection requires the operator's AV or installing clamav).

The scan is a deterministic, READ-ONLY operation (it does not execute the artifact): it reads
bytes, computes a hash and, optionally, passes the path to clamscan. It does not run in the
agent's sandbox; it is a TCB (monitor/operator) operation over the installed artifact path.
"""
import hashlib
import os
import shutil
import subprocess
import sys


def hash_sha256_file(path):
    """SHA-256 of a file (block reading, without loading it entirely into RAM)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def sha256_directory_hash(path, _memo=None, _active=None):
    """Manifest-hash of a directory: hash of the sorted listing (relpath + file hash).

    Symlinks enter the manifest too (target + hash of what they resolve to); a dangling
    symlink is recorded as 'dangling' instead of crashing. Symlink cycles are guarded by a
    memo of visited realpaths. Deterministic: no dependency on filesystem order nor timestamps."""
    if _memo is None:
        _memo = {}
        _active = set()
    rp = os.path.realpath(path)
    if rp in _memo:
        return _memo[rp]
    if rp in _active:
        return hashlib.sha256(b"loop").hexdigest()
    _active.add(rp)

    rows = []
    for root, dirs, files in os.walk(path):
        dirs.sort()
        for fn in sorted(files):
            fp = os.path.join(root, fn)
            rel = os.path.relpath(fp, path)
            if os.path.islink(fp):
                target = os.readlink(fp)
                resolved = os.path.realpath(fp)
                if not os.path.exists(resolved):
                    rows.append(f"{rel} dangling {target}")
                elif os.path.isdir(resolved):
                    rows.append(f"{rel} dir {target} {sha256_directory_hash(resolved, _memo, _active)}")
                else:
                    rows.append(f"{rel} file {target} {hash_sha256_file(resolved)}")
            else:
                rows.append(f"{rel} {hash_sha256_file(fp)}")

    _active.discard(rp)
    payload = "\n".join(sorted(rows)).encode("utf-8")
    h = hashlib.sha256(payload).hexdigest()
    _memo[rp] = h
    return h


def hash_sha256(path):
    """SHA-256 of a file or a directory (manifest). None if missing/invalid."""
    if os.path.isfile(path):
        return hash_sha256_file(path)
    if os.path.isdir(path):
        return sha256_directory_hash(path)
    return None


def _clamscan(path):
    """ClamAV si está disponible. Devuelve {av_disponible, malware_encontrado, detalle, error}.

    `error=True` SOLO cuando ClamAV está instalado pero el escaneo falló (rc>=2 / timeout /
    excepción): es un fallo fail-closed — el artefacto NO debe pasar como limpio. Si ClamAV no está
    instalado, `av_disponible=False` y `error=False` (degradación honesta: solo hash de integridad)."""
    if shutil.which("clamscan") is None:
        return {"av_disponible": False, "malware_encontrado": False,
                "detalle": "ClamAV unavailable (hash integrity only)", "error": False}
    try:
        r = subprocess.run(["clamscan", "--no-summary", "-r", "--", path],
                           capture_output=True, text=True, timeout=180)
    except subprocess.TimeoutExpired as e:
        return {"av_disponible": True, "malware_encontrado": False,
                "detalle": f"clamscan timeout: {e}", "error": True}
    except Exception as e:  # noqa: BLE001
        return {"av_disponible": True, "malware_encontrado": False,
                "detalle": f"clamscan failed: {e}", "error": True}
    if r.returncode == 0:
        return {"av_disponible": True, "malware_encontrado": False,
                "detalle": "clean", "error": False}
    if r.returncode == 1:
        return {"av_disponible": True, "malware_encontrado": True,
                "detalle": "MALWARE detected: " + (r.stdout or r.stderr)[:200], "error": False}
    return {"av_disponible": True, "malware_encontrado": False,
            "detalle": f"clamscan error rc={r.returncode}", "error": True}


def scan(path):
    """Scans an artifact. Returns {ok, hash_sha256, malware_encontrado, av_disponible,
    detalle_av}. If the path is missing/invalid, {ok: False, detalle}. If ClamAV IS available but
    the scan errors (rc>=2/timeout), {ok: False, av_disponible: True, malware_encontrado: False,
    detalle} — fail-closed, sin fingir un evento de malware (issue #222)."""
    if not os.path.exists(path):
        return {"ok": False, "detalle": f"path does not exist: {path}"}
    h = hash_sha256(path)
    if h is None:
        return {"ok": False, "detalle": f"path is neither a file nor a directory: {path}"}
    res = _clamscan(path)
    out = {"ok": not res["error"], "hash_sha256": h,
           "malware_encontrado": res["malware_encontrado"],
           "av_disponible": res["av_disponible"],
           "detalle_av": res["detalle"]}
    if res["error"]:
        out["detalle"] = res["detalle"]
    return out


if __name__ == "__main__":
    import tempfile
    tmp = tempfile.mkdtemp(prefix="hcma_scan_")
    with open(os.path.join(tmp, "a.txt"), "w") as f:
        f.write("hello")
    print(scan(tmp))
