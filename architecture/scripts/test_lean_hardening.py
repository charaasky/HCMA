#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_lean_hardening.py — issue #38: memory backstop + /etc restriction en el verificador Lean.

Verifica (por lectura del código, no ejecuta lean):
  1. Hay un tope de VA (RLIMIT_AS configurable) contra un .lean hostil que reserva decenas de GB.
  2. NO se usa RLIMIT_NPROC (es per-UID y rompe bwrap en un desktop ocupado); el límite de procesos
     es cgroup TasksMax en el camino gVisor.
  3. Ya NO se bindea TODO /etc (exponía /etc/hcma/*): se bindean solo ld.so.cache/conf/alternatives/localtime.
Exit 0 = OK, 1 = FAIL.
"""
import inspect
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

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

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
