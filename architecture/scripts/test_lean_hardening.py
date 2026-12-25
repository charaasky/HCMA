#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_lean_hardening.py — hardening del verificador Lean + pins de versión/hash de tools.

Verifica (por lectura del código; la parte de versión es conductual):
  1. Hay un tope de VA (RLIMIT_AS configurable) contra un .lean hostil que reserva decenas de GB.
  2. NO se usa RLIMIT_NPROC (es per-UID y rompe bwrap en un desktop ocupado); el límite de procesos
     es cgroup TasksMax en el camino gVisor.
  3. Ya NO se bindea TODO /etc (exponía /etc/hcma/*): se bindean solo las entradas mínimas
     (ld.so.cache/conf/alternatives/localtime/fonts), en sandbox._command.
  4. Los pins de versión/hash están declarados (capabilities.TOOLS) y check_version falla cerrado.
Exit 0 = OK, 1 = FAIL.
"""
import inspect
import os
import shutil
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import capabilities as CAP  # noqa: E402
import lean_verifier as LV  # noqa: E402
import sandbox as SBOX  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    # 1) RLIMIT_AS backstop.
    check("RLIMIT_AS configurable (>0)", isinstance(LV._RLIMIT_AS_GB, int) and LV._RLIMIT_AS_GB >= 1,
          LV._RLIMIT_AS_GB)
    res_src = inspect.getsource(LV._resource_limits)
    check("_resource_limits setea RLIMIT_AS", "RLIMIT_AS" in res_src, "")

    # 2) sin RLIMIT_NPROC (per-UID rompe bwrap; el límite es cgroup TasksMax en gVisor).
    check("_resource_limits NO setea RLIMIT_NPROC", "RLIMIT_NPROC" not in res_src, "")

    # 3) /etc restringido (en sandbox._command, el builder genérico de bwrap).
    bwrap_src = inspect.getsource(SBOX._command)
    check("no se bindea TODO /etc", '"--ro-bind", "/etc", "/etc"' not in bwrap_src, "")
    check("se bindea /etc/ld.so.cache (mínimo)", '"/etc/ld.so.cache"' in bwrap_src, "")
    check("se bindean ld.so.conf/alternatives/localtime",
          all(x in bwrap_src for x in ('"/etc/ld.so.conf"', '"/etc/alternatives"', '"/etc/localtime"')), "")
    check("se bindea /etc/fonts (fontconfig)", '"/etc/fonts"' in bwrap_src, "")
    # _bwrap (Lean) delega en el helper genérico: la restricción de /etc aplica también a Lean.
    check("_bwrap delega en run_sandboxed", "run_sandboxed" in inspect.getsource(LV._bwrap), "")

    # 4) Pins de versión/hash declarados en capabilities.py (fail-closed).
    check("pin de versión lean declarado", CAP.TOOLS["lean"].get("version") == "4.36.0",
          CAP.TOOLS["lean"].get("version"))
    check("pin de versión kicad declarado", CAP.TOOLS["kicad"].get("version") == "10.0.6",
          CAP.TOOLS["kicad"].get("version"))
    check("pin de hash openfoam declarado",
          (CAP.TOOLS["openfoam"].get("hash") or "").startswith("sha256:"),
          CAP.TOOLS["openfoam"].get("hash"))

    # 5) check_version fail-closed (conductual, si lean está disponible).
    lean_bin = shutil.which("lean") or os.path.expanduser("~/.elan/bin/lean")
    if lean_bin and os.path.exists(lean_bin):
        ok_v, _ = SBOX.check_version("4.36.0", [lean_bin, "--version"])
        check("check_version acepta la versión correcta", ok_v is True, "")
        ok_bad, detail_bad = SBOX.check_version("9.9.9", [lean_bin, "--version"])
        check("check_version rechaza versión incorrecta", ok_bad is False, detail_bad)
        check("mensaje legible 'versión esperada X'", "versión esperada 9.9.9" in detail_bad, detail_bad)
    else:
        print("  (lean no disponible; se salta la parte conductual de check_version)")

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
