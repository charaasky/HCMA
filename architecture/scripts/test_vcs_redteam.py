#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_vcs_redteam.py — red-team de evasión del gate VCS (#179 objetivo 3).

Ataca la INTEGRACIÓN (no la lógica abstracta): intenta que HCMA crea estar ejecutando una carga
aislada cuando VCS no puede demostrarlo, o que la ejecución salte el gate central.

Vectores:
  1. default COMPATIBLE: el gate continúa y declara NOT_ISOLATED (no sobre-declara).
  2. STRICT bloquea run_sandboxed ANTES de ejecutar (sin efecto lateral).
  3. STRICT no se degrada por un env que el atacante pasa al hijo (HCMA_VCS_MODE=COMPATIBLE).
  4. HCMA_VCS_MODE inválido => ValueError fail-closed (no ejecuta).
  5. HCMA_VCS_REQUIRED con garantía inválida => ValueError fail-closed.
  6. Forja: space MBA con mark_verified(CAPACITY,TIMING) => verified False, NOT_ISOLATED.
  7. Forja: reporte con verified=True + available=False => NOT_ISOLATED; STRICT rechaza.
  8. STRICT bloquea el camino gVisor/runsc (_execute_runsc) antes de tocar GVISOR_WORK.
  9. STRICT bloquea la microVM (ToolSupervisor.run_task) sin spawnear.
 10. COMPATIBLE: run_sandboxed ejecuta y adjunta result.vcs_decision (declaration NOT_ISOLATED).

Exit 0 = OK (todos CONTAINED), 1 = FAIL. No usa "SKIP:" salvo bwrap ausente (dependencia).
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
FC = os.path.join(SCRIPTS, "..", "firecracker")
for p in (SCRIPTS, FC):
    if p not in sys.path:
        sys.path.insert(0, p)

import vcs as VCS  # noqa: E402
import sandbox as SBOX  # noqa: E402
import lean_verifier as LV  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _set_env(mode=None, required=None):
    """Guarda y setea HCMA_VCS_MODE / HCMA_VCS_REQUIRED; devuelve el estado previo."""
    old = {k: os.environ.get(k) for k in ("HCMA_VCS_MODE", "HCMA_VCS_REQUIRED")}
    if mode is None:
        os.environ.pop("HCMA_VCS_MODE", None)
    else:
        os.environ["HCMA_VCS_MODE"] = mode
    if required is None:
        os.environ.pop("HCMA_VCS_REQUIRED", None)
    else:
        os.environ["HCMA_VCS_REQUIRED"] = required
    return old


def _restore_env(old):
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def main():
    _orig_env = {k: os.environ.get(k) for k in ("HCMA_VCS_MODE", "HCMA_VCS_REQUIRED")}
    # [1] default COMPATIBLE: continúa y declara NOT_ISOLATED (nunca sobre-declara).
    _set_env("COMPATIBLE")
    d = VCS.execution_gate()
    check("1. default COMPATIBLE: continúa + declara NOT_ISOLATED",
          d["decision"] == VCS.DECISION_CONTINUE and d["declaration"] == VCS.NOT_ISOLATED, d)

    # [2] STRICT bloquea run_sandboxed ANTES de ejecutar (sin efecto lateral).
    tmp = tempfile.mkdtemp(prefix="vcs_rt_")
    marker = os.path.join(tmp, "ran")
    _set_env("STRICT", VCS.CAPACITY_ISOLATION)
    blocked = False
    try:
        SBOX.run_sandboxed(tmp, ["/bin/sh", "-c", "echo x > /work/ran"])
    except VCS.ExecutionBlocked:
        blocked = True
    check("2. STRICT bloquea run_sandboxed antes de ejecutar", blocked and not os.path.exists(marker),
          "")

    # [3] STRICT no se degrada porque el atacante pase env al hijo (la política es del orquestador).
    blocked3 = False
    try:
        SBOX.run_sandboxed(tmp, ["/bin/sh", "-c", "echo x > /work/ran"],
                           env={"HCMA_VCS_MODE": "COMPATIBLE"})
    except VCS.ExecutionBlocked:
        blocked3 = True
    check("3. STRICT no se degrada por env del hijo", blocked3 and not os.path.exists(marker), "")

    # [4] HCMA_VCS_MODE inválido => ValueError fail-closed (no ejecuta).
    _set_env("BOGUS_MODE")
    mode_err = False
    try:
        SBOX.run_sandboxed(tmp, ["/bin/sh", "-c", "echo x > /work/ran"])
    except ValueError:
        mode_err = True
    check("4. HCMA_VCS_MODE inválido -> ValueError fail-closed",
          mode_err and not os.path.exists(marker), "")

    # [5] HCMA_VCS_REQUIRED con garantía inválida => ValueError fail-closed.
    _set_env("STRICT", "CAPACITY_ISOLATION,NOT_A_GUARANTEE")
    req_err = False
    try:
        VCS.execution_gate()
    except ValueError:
        req_err = True
    check("5. HCMA_VCS_REQUIRED inválido -> ValueError fail-closed", req_err, "")

    # [6] Forja: space MBA con CAPACITY/TIMING marcadas => siguen NO verificadas.
    _set_env("COMPATIBLE")
    forged_space = VCS.CacheSpace("mba_forge", "mba_forge", ["LLC"], "shared",
                                  VCS.BACKEND_MBA, "/nonexistent")
    # (#264) incluso con evidencia sintética VÁLIDA, el forge MBA sigue sin elevar (available=False).
    _synth = {"measurement": {"residual_partitioned": 100.0, "reduction": 2.0},
              "conditions": {}, "masks": ["00ff"], "threshold": 1.5, "ts": 0}
    forged_space.mark_verified(VCS.CAPACITY_ISOLATION, evidence=_synth)
    forged_space.mark_verified(VCS.TIMING_ISOLATION, evidence=_synth)
    rep_forge = VCS.audit(forged_space, requested=(VCS.CAPACITY_ISOLATION, VCS.TIMING_ISOLATION))
    check("6. forja MBA: CAPACITY verified=False",
          rep_forge["guarantees"][VCS.CAPACITY_ISOLATION]["verified"] is False,
          rep_forge["guarantees"][VCS.CAPACITY_ISOLATION])
    check("6b. forja MBA: TIMING verified=False",
          rep_forge["guarantees"][VCS.TIMING_ISOLATION]["verified"] is False,
          rep_forge["guarantees"][VCS.TIMING_ISOLATION])
    d_forge = VCS.enforce_execution_policy(VCS.ExecutionPolicy(), rep_forge)
    check("6c. forja MBA: declara NOT_ISOLATED (no CAPACITY_ISOLATION)",
          d_forge["declaration"] == VCS.NOT_ISOLATED and d_forge["timing_isolated"] is False, d_forge)

    # [7] Forja: reporte con verified=True + available=False => NO cuenta como verificado.
    rep_fake = {"overall_status": VCS.ISOLATED,
                "guarantees": {
                    VCS.CAPACITY_ISOLATION: {"required": True, "available": False, "verified": True},
                    VCS.TIMING_ISOLATION: {"requested": True, "available": False, "verified": True},
                }}
    d_fake_c = VCS.enforce_execution_policy(VCS.ExecutionPolicy(), rep_fake)
    d_fake_s = VCS.enforce_execution_policy(
        VCS.ExecutionPolicy(mode=VCS.MODE_STRICT, required_guarantees=(VCS.CAPACITY_ISOLATION,)),
        rep_fake)
    check("7. reporte forjado (available=False): declara NOT_ISOLATED",
          d_fake_c["declaration"] == VCS.NOT_ISOLATED and d_fake_c["timing_isolated"] is False,
          d_fake_c)
    check("7b. reporte forjado (available=False): STRICT rechaza",
          d_fake_s["decision"] == VCS.DECISION_REJECT, d_fake_s)

    # [8] STRICT bloquea el camino gVisor/runsc antes de tocar GVISOR_WORK.
    _set_env("STRICT", VCS.CAPACITY_ISOLATION)
    runsc_blocked = False
    try:
        LV._execute_runsc(tmp)
    except VCS.ExecutionBlocked:
        runsc_blocked = True
    check("8. STRICT bloquea gVisor/runsc (_execute_runsc)", runsc_blocked, "")

    # [9] STRICT bloquea la microVM (ToolSupervisor.run_task) sin spawnear.
    try:
        from tool_supervisor import ToolSupervisor
        spawned = []

        def _spawn(*_a, **_k):
            spawned.append(True)
            raise AssertionError("spawn no debe llamarse")

        sv = ToolSupervisor(
            firecracker="/nonexistent/firecracker", kernel="/nonexistent/vmlinux",
            image="/nonexistent/img.ext4",
            vsock_base=os.path.join(tmp, "vsock", "tool"),
            api_base=os.path.join(tmp, "api"),
            log_path=os.path.join(tmp, "ledger.jsonl"),
            boot_timeout=1.0, spawn=_spawn, hash_file=lambda _p: "0" * 64)
        res = sv.run_task("0" * 32, "lean",
                          {"contenido": "theorem t : True := by trivial\n"},
                          "sha256:" + "ab" * 32, 5000)
        check("9. STRICT bloquea microVM sin spawnear",
              res["estado"] == "error" and not spawned
              and "vcs" in (res.get("motivo") or "").lower(), res)
    except ImportError as e:
        check("9. STRICT bloquea microVM sin spawnear", False, "import: %s" % e)

    # [10] COMPATIBLE: run_sandboxed ejecuta y adjunta la decisión VCS al resultado.
    _set_env("COMPATIBLE")
    if not SBOX.sandbox_available():
        print("SKIP: bwrap ausente (dependencia del sandbox)")
        sys.exit(0)
    r = SBOX.run_sandboxed(tmp, ["/bin/sh", "-c", "echo ok"])
    dec = getattr(r, "vcs_decision", None)
    check("10. COMPATIBLE ejecuta y adjunta vcs_decision (NOT_ISOLATED)",
          r.returncode == 0 and isinstance(dec, dict)
          and dec.get("declaration") == VCS.NOT_ISOLATED, dec)

    _restore_env(_orig_env)
    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
