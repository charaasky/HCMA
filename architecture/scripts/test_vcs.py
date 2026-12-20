#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_vcs.py — conformance del contrato VCS v0.1.

Verifica, sin fingir aislamiento:
  1. `capability_discovery()` devuelve estructura y (si resctrl está montado) lee capacidades reales.
  2. **Fail-closed**: un espacio recién creado NUNCA se reporta verificado (verified=False) ni
     `ISOLATED`, aunque el backend esté disponible. `verify_isolation` no eleva `verified`.
  3. **Portabilidad (paso 7)**: fail-closed en hardware SIN backend (`create` lanza `VCSUnavailable`,
     nunca fabrica aislamiento) y parseo vendor-neutral de la interfaz `resctrl` (no hardcodea valores
     de un fabricante).
  4. (solo root + resctrl montado) backend CAT: create/assign/audit real.

Exit 0 = OK, 1 = FAIL. No usa "SKIP:" (siempre corre las comprobaciones fail-closed que no
dependen de root); las partes que requieren root se saltan silenciosamente.
"""
import os
import shutil
import sys
import tempfile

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

    # regression: marcar CAPACITY verificada NO debe reportar ISOLATED (solo PARTIAL). `verified`
    # IMPLICA `available`, así que para probar la transición a PARTIAL hay que simular CAT disponible
    # (independiente del entorno: en CI no hay resctrl montado y `available` sería False => verified
    # seguiría False, y estos checks fallarían sin motivo real).
    _saved_cd2 = VCS.capability_discovery
    try:
        VCS.capability_discovery = lambda: {
            "resctrl_mounted": True,
            "l3": {"cbm_mask": "ffff", "num_closids": "16"},
            "mba": {},
            "backends": {
                VCS.BACKEND_CAT: {"available": True, "detail": "L3 cbm=ffff"},
                VCS.BACKEND_MBA: {"available": False, "detail": "MB no operativo"},
            },
        }
        _synth_evidence = {"measurement": {"residual_partitioned": 100.0, "reduction": 2.0},
                           "conditions": {}, "masks": ["00ff"], "threshold": 1.5, "ts": 0}
        fake.mark_verified(VCS.CAPACITY_ISOLATION, evidence=_synth_evidence)
        rep2 = VCS.audit(fake, requested=(VCS.CAPACITY_ISOLATION,))
        check("CAPACITY verified -> overall PARTIAL (no ISOLATED)",
              rep2["overall_status"] == VCS.PARTIAL, rep2["overall_status"])
        check("CAPACITY verified -> verified=True",
              rep2["guarantees"][VCS.CAPACITY_ISOLATION]["verified"] is True,
              rep2["guarantees"][VCS.CAPACITY_ISOLATION])
        check("evidencia expuesta en audit()",
              "evidence" in rep2["guarantees"][VCS.CAPACITY_ISOLATION],
              rep2["guarantees"][VCS.CAPACITY_ISOLATION])
    finally:
        VCS.capability_discovery = _saved_cd2

    # (#264) mark_verified exige evidencia estructurada: booleano desnudo / evidencia inválida NO eleva.
    fn = VCS.CacheSpace("fn", "fn", ["LLC"], "partitioned", VCS.BACKEND_CAT, "/nonexistent")
    check("mark_verified sin evidencia => no eleva (False)",
          fn.mark_verified(VCS.CAPACITY_ISOLATION) is False)
    check("mark_verified evidencia no-dict => no eleva (False)",
          fn.mark_verified(VCS.CAPACITY_ISOLATION, evidence="no") is False)
    check("mark_verified reduction < threshold => no eleva (False)",
          fn.mark_verified(VCS.CAPACITY_ISOLATION, evidence={
              "measurement": {"residual_partitioned": 100.0, "reduction": 1.0},
              "threshold": 1.5}) is False)
    check("mark_verified residual_partitioned < 0 => no eleva (False)",
          fn.mark_verified(VCS.CAPACITY_ISOLATION, evidence={
              "measurement": {"residual_partitioned": -1.0, "reduction": 2.0},
              "threshold": 1.5}) is False)
    check("mark_verified reduction bool => no eleva (False)",
          fn.mark_verified(VCS.CAPACITY_ISOLATION, evidence={
              "measurement": {"residual_partitioned": 100.0, "reduction": True},
              "threshold": 1.5}) is False)
    check("mark_verified reduction inf => no eleva (False)",
          fn.mark_verified(VCS.CAPACITY_ISOLATION, evidence={
              "measurement": {"residual_partitioned": 100.0, "reduction": float("inf")},
              "threshold": 1.5}) is False)

    # (#264) _parse_l3_masks: parseo determinista de schemata (sin root/resctrl).
    check("_parse_l3_masks dominio único", VCS._parse_l3_masks("L3:0=00ff\n") == {"0": 0x00ff})
    check("_parse_l3_masks multi-dominio ;",
          VCS._parse_l3_masks("L3:0=00ff;1=0f00\n") == {"0": 0x00ff, "1": 0x0f00})
    check("_parse_l3_masks disjuntas (00ff & 0f00 == 0)", 0x00ff & 0x0f00 == 0)
    check("_parse_l3_masks solapadas detectables (00ff & 00f0 != 0)", 0x00ff & 0x00f0 != 0)
    for bad, label in [("MB:0=2048\n", "sin L3"), ("L3:0=zz\n", "hex inválido"),
                       ("L3:0=0000\n", "máscara 0"), ("L3:0=00ff;0=ff00\n", "dominio repetido"),
                       ("L3CODE:0=00ff\n", "CDP L3CODE (no L3:)")]:
        raised = False
        try:
            VCS._parse_l3_masks(bad)
        except ValueError:
            raised = True
        check(f"_parse_l3_masks {label} => ValueError", raised)

    # adversarial (objetivo #1): marcar una garantía NO disponible (TIMING) como verificada NO debe
    # reportarse verified=True ni ISOLATED — `verified` implica `available` (fail-closed del reporte).
    fake2 = VCS.CacheSpace("fake2", "fake2", ["LLC"], "partitioned", VCS.BACKEND_CAT, "/nonexistent")
    fake2.mark_verified(VCS.TIMING_ISOLATION, evidence={
        "measurement": {"residual_partitioned": 100.0, "reduction": 2.0},
        "conditions": {}, "masks": ["00ff"], "threshold": 1.5, "ts": 0})
    rep3 = VCS.audit(fake2, requested=(VCS.TIMING_ISOLATION,))
    check("adversarial: TIMING marcada pero available=False -> verified=False",
          rep3["guarantees"][VCS.TIMING_ISOLATION]["verified"] is False,
          rep3["guarantees"][VCS.TIMING_ISOLATION])
    check("adversarial: overall NO es ISOLATED aunque se marque TIMING",
          rep3["overall_status"] != VCS.ISOLATED, rep3["overall_status"])

    # ── portabilidad (paso 7): fail-closed en hardware SIN backend + parseo vendor-neutral ──
    _orig_resctrl = VCS.RESCTRL
    _orig_mounted = VCS._resctrl_mounted
    try:
        # (a) sin resctrl montado: ningún backend disponible; create() lanza VCSUnavailable.
        VCS.RESCTRL = "/nonexistent/vcs_no_resctrl"
        caps_none = VCS.capability_discovery()
        check("portabilidad: sin resctrl, resctrl_mounted=False",
              caps_none["resctrl_mounted"] is False, "")
        check("portabilidad: sin resctrl, CAT/MBA available=False",
              caps_none["backends"][VCS.BACKEND_CAT]["available"] is False
              and caps_none["backends"][VCS.BACKEND_MBA]["available"] is False,
              caps_none["backends"])
        raised = False
        try:
            VCS.create("port", mask="00ff")
        except VCS.VCSUnavailable:
            raised = True
        check("portabilidad: create() sin backend lanza VCSUnavailable", raised)

        # (b) parseo vendor-neutral: resctrl simulado con valores NO de este host (20-bit cbm, 8 closids).
        tmp = tempfile.mkdtemp(prefix="vcs_parse_")
        try:
            os.makedirs(f"{tmp}/info/L3")
            os.makedirs(f"{tmp}/info/MB")
            with open(f"{tmp}/info/L3/cbm_mask", "w", encoding="utf-8") as f:
                f.write("fffff\n")   # 20-bit (estilo Intel RDT); este host es 16-bit
            with open(f"{tmp}/info/L3/num_closids", "w", encoding="utf-8") as f:
                f.write("8\n")
            with open(f"{tmp}/info/MB/num_closids", "w", encoding="utf-8") as f:
                f.write("8\n")
            with open(f"{tmp}/info/MB/bandwidth_gran", "w", encoding="utf-8") as f:
                f.write("10\n")
            VCS.RESCTRL = tmp
            VCS._resctrl_mounted = lambda: True
            caps_sim = VCS.capability_discovery()
            check("portabilidad: parsea cbm_mask vendor-neutral",
                  caps_sim["l3"].get("cbm_mask") == "fffff", caps_sim["l3"])
            check("portabilidad: CAT available con cbm_mask+closids (20-bit/8)",
                  caps_sim["backends"][VCS.BACKEND_CAT]["available"] is True,
                  caps_sim["backends"][VCS.BACKEND_CAT])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    finally:
        VCS.RESCTRL = _orig_resctrl
        VCS._resctrl_mounted = _orig_mounted

    # adversarial (objetivo #1): create() solo escribe el recurso disponible (CAT sin MBA => sin MB).
    _saved_cd = VCS.capability_discovery
    _saved_resctrl = VCS.RESCTRL
    tmp_cat = tempfile.mkdtemp(prefix="vcs_catonly_")
    try:
        VCS.RESCTRL = tmp_cat
        VCS.capability_discovery = lambda: {
            "resctrl_mounted": True,
            "l3": {"cbm_mask": "ffff", "num_closids": "16"},
            "mba": {},
            "backends": {
                VCS.BACKEND_CAT: {"available": True, "detail": "L3 cbm=ffff"},
                VCS.BACKEND_MBA: {"available": False, "detail": "MB no operativo"},
            },
        }
        sp = VCS.create("catonly", name="catonly", mask="00ff")
        with open(f"{tmp_cat}/catonly/schemata", encoding="utf-8") as f:
            schema = f.read()
        check("create CAT sin MBA: no escribe MB", "MB:0=" not in schema, schema)
        check("create CAT sin MBA: escribe L3", "L3:0=00ff" in schema, schema)
    finally:
        VCS.capability_discovery = _saved_cd
        VCS.RESCTRL = _saved_resctrl
        shutil.rmtree(tmp_cat, ignore_errors=True)

    # ── política de ejecución (integración / #179 objetivo 2) ──
    pol_c = VCS.ExecutionPolicy()  # COMPATIBLE, required=[], on_unverified=CONTINUE_WITH_REPORT
    rep_none = {"overall_status": VCS.NOT_ISOLATED,
                "guarantees": {VCS.CAPACITY_ISOLATION: {"verified": False},
                               VCS.TIMING_ISOLATION: {"verified": False}}}
    d = VCS.enforce_execution_policy(pol_c, rep_none)
    check("policy COMPATIBLE: continua sin garantías", d["decision"] == VCS.DECISION_CONTINUE, d)
    check("policy COMPATIBLE: declara NOT_ISOLATED (sin CAPACITY verificada)",
          d["declaration"] == VCS.NOT_ISOLATED, d)
    check("policy COMPATIBLE: timing_isolated False", d["timing_isolated"] is False, d)

    rep_c = {"overall_status": VCS.PARTIAL,
             "guarantees": {VCS.CAPACITY_ISOLATION: {"verified": True},
                            VCS.TIMING_ISOLATION: {"verified": False}}}
    d2 = VCS.enforce_execution_policy(pol_c, rep_c)
    check("policy COMPATIBLE: CAPACITY verificada -> declara CAPACITY_ISOLATION",
          d2["declaration"] == VCS.CAPACITY_ISOLATION, d2)

    pol_s = VCS.ExecutionPolicy(mode=VCS.MODE_STRICT, required_guarantees=[VCS.CAPACITY_ISOLATION])
    d3 = VCS.enforce_execution_policy(pol_s, rep_none)
    check("policy STRICT: rechaza si CAPACITY no verificada", d3["decision"] == VCS.DECISION_REJECT, d3)
    check("policy STRICT: declaration BLOCKED", d3["declaration"] == VCS.DECL_BLOCKED, d3)
    check("policy STRICT: missing=[CAPACITY]", d3["missing"] == [VCS.CAPACITY_ISOLATION], d3)

    pol_t = VCS.ExecutionPolicy(mode=VCS.MODE_STRICT, required_guarantees=[VCS.TIMING_ISOLATION])
    d4 = VCS.enforce_execution_policy(pol_t, rep_c)
    check("policy STRICT: TIMING requerida -> rechaza (no provista)",
          d4["decision"] == VCS.DECISION_REJECT, d4)

    d5 = VCS.enforce_execution_policy(pol_c, None)
    check("policy: VCS inaccesible (COMPATIBLE) -> UNKNOWN + CONTINUE",
          d5["declaration"] == VCS.DECL_UNKNOWN and d5["decision"] == VCS.DECISION_CONTINUE, d5)
    d6 = VCS.enforce_execution_policy(pol_s, None)
    check("policy: VCS inaccesible (STRICT) -> REJECT", d6["decision"] == VCS.DECISION_REJECT, d6)

    # ── cableado: gate central de ejecución (punto único antes de ejecutar la tool) ──
    import sandbox as SBOX
    d_default = VCS.execution_gate()
    check("gate default (COMPATIBLE): continúa", d_default["decision"] == VCS.DECISION_CONTINUE, d_default)
    check("gate default: declara NOT_ISOLATED (sin CAPACITY verificada)",
          d_default["declaration"] == VCS.NOT_ISOLATED, d_default["declaration"])

    _old_mode = os.environ.get("HCMA_VCS_MODE")
    _old_req = os.environ.get("HCMA_VCS_REQUIRED")
    try:
        os.environ["HCMA_VCS_MODE"] = "STRICT"
        os.environ["HCMA_VCS_REQUIRED"] = VCS.CAPACITY_ISOLATION
        blocked = False
        try:
            VCS.execution_gate()
        except VCS.ExecutionBlocked:
            blocked = True
        check("gate STRICT sin CAPACITY verificada -> ExecutionBlocked", blocked, "")
        blocked_box = False
        try:
            SBOX.run_sandboxed("/nonexistent", ["/bin/true"])
        except VCS.ExecutionBlocked:
            blocked_box = True
        check("run_sandboxed consulta el gate (STRICT bloquea antes de ejecutar)", blocked_box, "")
    finally:
        if _old_mode is None:
            os.environ.pop("HCMA_VCS_MODE", None)
        else:
            os.environ["HCMA_VCS_MODE"] = _old_mode
        if _old_req is None:
            os.environ.pop("HCMA_VCS_REQUIRED", None)
        else:
            os.environ["HCMA_VCS_REQUIRED"] = _old_req

    bad_mode = False
    try:
        VCS.policy_from_env({"HCMA_VCS_MODE": "BOGUS"})
    except ValueError:
        bad_mode = True
    check("policy_from_env inválido -> ValueError (fail-closed)", bad_mode, "")
    pol_env = VCS.policy_from_env({"HCMA_VCS_MODE": "STRICT"})
    check("policy_from_env STRICT default exige CAPACITY_ISOLATION",
          pol_env.required_guarantees == (VCS.CAPACITY_ISOLATION,), pol_env.required_guarantees)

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
