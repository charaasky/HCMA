#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_vcs.py — conformance del contrato VCS v0.1.

Verifica, sin fingir aislamiento:
  1. `capability_discovery()` devuelve estructura y (si resctrl está montado) lee capacidades reales.
  2. **Fail-closed**: un espacio recién creado NUNCA se reporta verificado (verified=False) ni
     `ISOLATED`, aunque el backend esté disponible. `verify_isolation` no eleva `verified`.
  3. (solo root + resctrl montado) backend CAT: create/assign/audit real.

Exit 0 = OK, 1 = FAIL. No usa "SKIP:" (siempre corre las comprobaciones fail-closed que no
dependen de root); las partes que requieren root se saltan silenciosamente.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import vcs as VCS  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    caps = VCS.capability_discovery()
    check("capability_discovery devuelve backends", "backends" in caps, "")
    check("capability_discovery devuelve l3/mba", "l3" in caps and "mba" in caps, "")

    mounted = caps.get("resctrl_mounted", False)
    if mounted:
        check("capability_discovery lee cbm_mask", bool(caps["l3"].get("cbm_mask")), caps["l3"].get("cbm_mask"))
        check("capability_discovery lee num_closids", bool(caps["l3"].get("num_closids")), caps["l3"].get("num_closids"))
        print(f"  (resctrl montado: L3 cbm={caps['l3'].get('cbm_mask')} closids={caps['l3'].get('num_closids')})")
    else:
        print("  (resctrl NO montado: capability_discovery reporta backends no disponibles)")
        check("CAT no disponible sin resctrl", caps["backends"][VCS.BACKEND_CAT]["available"] is False, caps["backends"][VCS.BACKEND_CAT])

    # ── fail-closed: un espacio (aunque sea sin backend real) NUNCA reporta verificado ──
    fake = VCS.CacheSpace("fake", "fake", ["LLC"], "partitioned", VCS.BACKEND_CAT, "/nonexistent")
    rep = VCS.audit(fake, requested=(VCS.CAPACITY_ISOLATION,))
    check("reporte tiene guarantees + overall", "guarantees" in rep and "overall_status" in rep, "")
    check("CAPACITY_ISOLATION verified=False (sin verificación)",
          rep["guarantees"][VCS.CAPACITY_ISOLATION]["verified"] is False, rep["guarantees"][VCS.CAPACITY_ISOLATION])
    check("TIMING_ISOLATION available=False (CAT no la da)",
          rep["guarantees"][VCS.TIMING_ISOLATION]["available"] is False, rep["guarantees"][VCS.TIMING_ISOLATION])
    check("overall NO es ISOLATED (fail-closed)", rep["overall_status"] != VCS.ISOLATED, rep["overall_status"])
    v = VCS.verify_isolation(fake, fake)
    check("verify_isolation no eleva verified (no implementado)", v["verified"] is False, v)

    # regression: marcar CAPACITY verificada NO debe reportar ISOLATED (solo PARTIAL).
    fake.mark_verified(VCS.CAPACITY_ISOLATION)
    rep2 = VCS.audit(fake, requested=(VCS.CAPACITY_ISOLATION,))
    check("CAPACITY verified -> overall PARTIAL (no ISOLATED)",
          rep2["overall_status"] == VCS.PARTIAL, rep2["overall_status"])
    check("CAPACITY verified -> verified=True",
          rep2["guarantees"][VCS.CAPACITY_ISOLATION]["verified"] is True,
          rep2["guarantees"][VCS.CAPACITY_ISOLATION])

    # ── backend CAT real (solo root + resctrl montado) ──
    if os.geteuid() == 0 and mounted:
        caps = VCS.capability_discovery()
        if caps["backends"][VCS.BACKEND_CAT]["available"]:
            space = VCS.create("vcs_test", name="vcs_test", mask="00ff")
            check("create crea grupo CAT", space.backend == VCS.BACKEND_CAT
                  and os.path.isdir(space.group_path), space.group_path)
            check("assign escribe tasks", VCS.assign(space, os.getpid()), "")
            rep = VCS.audit(space, requested=(VCS.CAPACITY_ISOLATION,))
            check("audit: CAPACITY available=True", rep["guarantees"][VCS.CAPACITY_ISOLATION]["available"] is True, rep)
            check("audit: CAPACITY verified=False (recién creado)", rep["guarantees"][VCS.CAPACITY_ISOLATION]["verified"] is False, rep)
            # backend MBA: experimental, NO eleva ninguna garantía
            if caps["backends"][VCS.BACKEND_MBA]["available"]:
                mspace = VCS.create("vcs_mba", name="vcs_mba", backend=VCS.BACKEND_MBA, mba_value=2048)
                check("create MBA crea grupo", mspace.backend == VCS.BACKEND_MBA
                      and os.path.isdir(mspace.group_path), mspace.group_path)
                mrep = VCS.audit(mspace, requested=(VCS.TIMING_ISOLATION,))
                check("MBA: CAPACITY available=False (no particiona capacidad)",
                      mrep["guarantees"][VCS.CAPACITY_ISOLATION]["available"] is False, mrep["guarantees"][VCS.CAPACITY_ISOLATION])
                check("MBA: TIMING available=False (hipótesis sin verificar)",
                      mrep["guarantees"][VCS.TIMING_ISOLATION]["available"] is False, mrep["guarantees"][VCS.TIMING_ISOLATION])
                check("MBA: overall NOT_ISOLATED (no eleva garantía)",
                      mrep["overall_status"] == VCS.NOT_ISOLATED, mrep["overall_status"])
            # limpieza: devolver el PID al grupo default (no dejar tasks colgando)
            try:
                with open(f"{VCS.RESCTRL}/tasks", "w", encoding="utf-8") as f:
                    f.write(f"{os.getpid()}\n")
            except OSError:
                pass
    else:
        print("  (backend CAT real no testeado: requiere root + resctrl montado)")

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
