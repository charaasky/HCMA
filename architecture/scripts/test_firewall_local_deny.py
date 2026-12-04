#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_firewall_local_deny.py — issue #29: los UIDs SOLO-locales (signer/monitor) sin egreso.

El firewall anterior solo acotaba hcma-proxy (997); signer (102) y monitor (999) tenían salida
libre a internet. Este test verifica el ruleset nft GENERADO por firewall_local_deny.sh:
  - default-deny egreso para signer y monitor (meta skuid <uid> drop),
  - policy accept en output (nunca bloquea el host),
  - fail-closed: un UID faltante aborta.

No ejecuta nft real: usa un NFT fake que captura stdin (el entorno no tiene nft).
Exit 0 = OK, 1 = FAIL.
"""
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "firewall_local_deny.sh")

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _run(env_extra, args=("check",), fake_id=False):
    """Ejecuta el script con un NFT fake que vuelca stdin, y devuelve (ruleset, exit).
    Si fake_id=True, mete un `id` fake en PATH que devuelve 1 (usuario inexistente),
    para ejercitar el camino fail-closed del resolve()."""
    tmpdir = tempfile.mkdtemp(prefix="fw_test_")
    with open(os.path.join(tmpdir, "nft"), "w") as f:
        f.write("#!/bin/sh\ncat\n")
    os.chmod(os.path.join(tmpdir, "nft"), 0o755)
    if fake_id:
        with open(os.path.join(tmpdir, "id"), "w") as f:
            f.write("#!/bin/sh\nexit 1\n")
        os.chmod(os.path.join(tmpdir, "id"), 0o755)
    env = dict(os.environ)
    env["NFT"] = os.path.join(tmpdir, "nft")
    env["PATH"] = tmpdir + ":" + env.get("PATH", "")
    env.update(env_extra)
    p = subprocess.run(["sh", SCRIPT, *args], env=env, capture_output=True, text=True)
    import shutil
    shutil.rmtree(tmpdir)
    return p.stdout, p.returncode


def main():
    # 1) ruleset correcto: drop para signer(102) y monitor(999), policy accept.
    out, rc = _run({"HCMA_SIGNER_UID": "102", "HCMA_MONITOR_UID": "999"})
    check("check genera ruleset (exit 0)", rc == 0, rc)
    check("output chain policy accept (no bloquea el host)",
          "policy accept" in out, out)
    check("drop egreso signer (skuid 102)", "meta skuid 102 drop" in out, out)
    check("drop egreso monitor (skuid 999)", "meta skuid 999 drop" in out, out)

    # 2) fail-closed: `id` no resuelve al usuario => aborta (no emite ruleset).
    out2, rc2 = _run({"HCMA_SIGNER_UID": "", "HCMA_MONITOR_UID": ""}, fake_id=True)
    check("signer sin UID aborta (fail-closed)", rc2 != 0, rc2)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
