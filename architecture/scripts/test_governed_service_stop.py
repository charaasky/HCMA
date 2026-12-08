#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de la acción gobernada `detener_servicio` (cierra H4 / #129).

H4: un solo admin (o XSS/RCE en el dashboard) podía `stop` de servicios de DETECCIÓN
(`hcma-monitor`, `hcma-px-watcher`, `hcma-audit-watcher`) vía `sudo -n hcma-ctl`. Ahora el `stop`
de esos servicios exige quórum firmado: el dashboard (gobernado=False) lo rechaza y solo el
ejecutor de la ACCIÓN GOBERNADA `detener_servicio` (que ya alcanzó quorum) dispara el stop.

La frontera REAL es `hcma-ctl` (root) + sudoers (el dashboard no tiene sudo para `stop` de
detección); este módulo es defensa en profundidad y la capa de gobernanza.
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_services  # noqa: E402
import monitor_facade as MF  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_dashboard_cannot_directly_stop_detection():
    # El stop de DETECCIÓN se rechaza ANTES de tocar sudo/hcma-ctl; mockeamos subprocess para que
    # los casos que SÍ pasan el chequeo (no-detección / gobernado) no ejecuten systemctl real.
    import subprocess as _sp
    class _CP:
        returncode = 0
        stdout = "ok"
        stderr = ""
    _orig_run = _sp.run
    _orig_exists = os.path.exists
    def _fake_run(cmd, **kw):
        assert cmd[0] == "sudo", cmd  # solo se llega acá tras pasar el chequeo de detección
        return _CP()
    _sp.run = _fake_run
    os.path.exists = lambda path: True if path == "/usr/local/sbin/hcma-ctl" else _orig_exists(path)
    try:
        # dashboard (gobernado=False): el stop de DETECCIÓN se rechaza
        r = hcma_services.service_action("hcma-monitor", "stop", gobernado=False)
        check("dashboard no detiene hcma-monitor", r["ok"] is False and "quórum" in r.get("error", ""), str(r))
        r2 = hcma_services.service_action("hcma-px-watcher", "stop", gobernado=False)
        check("dashboard no detiene hcma-px-watcher", r2["ok"] is False and "quórum" in r2.get("error", ""), str(r2))
        r3 = hcma_services.service_action("hcma-audit-watcher", "stop", gobernado=False)
        check("dashboard no detiene hcma-audit-watcher", r3["ok"] is False and "quórum" in r3.get("error", ""), str(r3))
        # no-detección NO se rechaza en el chequeo (pasa al helper, mockeado)
        r4 = hcma_services.service_action("hcma-firecracker", "stop", gobernado=False)
        check("stop de no-detección no exige quórum", r4.get("ok") is True, str(r4))
        # camino gobernado (gobernado=True) pasa el chequeo de detección
        r5 = hcma_services.service_action("hcma-monitor", "stop", gobernado=True)
        check("camino gobernado no se bloquea", r5.get("ok") is True, str(r5))
        os.path.exists = lambda path: False if path == "/usr/local/sbin/hcma-ctl" else _orig_exists(path)
        missing = hcma_services.service_action("hcma-monitor", "stop", gobernado=True)
        check("sin helper se rechaza incluso el camino gobernado", missing.get("ok") is False and "no instalado" in missing.get("error", ""), str(missing))
    finally:
        _sp.run = _orig_run
        os.path.exists = _orig_exists
    print("  ✔ dashboard no puede detener servicios de detección sin quórum")


def test_detener_servicio_governed_executes_stop():
    calls = []
    orig = hcma_services.service_action
    hcma_services.service_action = (lambda svc, act, gobernado=False:
                                    (calls.append((svc, act, gobernado))
                                     or {"ok": True, "detalle": "mocked"}))
    try:
        m = HCMAMemorySQLite(_tmp())
        f = MF.MonitorFacade(m)
        r = f._execute_action_governed("detener_servicio", "hcma-monitor", "monitor", {})
        check("detener_servicio ejecuta stop gobernado", r.get("ok") is True, str(r))
        check("llamada con gobernado=True", calls == [("hcma-monitor", "stop", True)], str(calls))
        r2 = f._execute_action_governed("detener_servicio", "hcma-dashboard", "monitor", {})
        check("servicio no-detección rechazado",
              r2.get("ok") is False and "no es un servicio de detección" in r2.get("detalle", ""), str(r2))
        m.close()
    finally:
        hcma_services.service_action = orig
    print("  ✔ detener_servicio gobernado dispara stop (solo servicios de detección)")


def test_hcma_ctl_stop_detection_gate():
    """hcma-ctl (root) niega el stop de detección salvo que el sudo-invoker sea el MONITOR."""
    import types
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "deploy", "hcma-ctl")).read()
    head = src.split('if __name__ == "__main__":')[0]
    mod = types.ModuleType("hcma_ctl")
    exec(compile(head, "hcma-ctl", "exec"), mod.__dict__)
    f = mod._stop_detection_allowed
    os.environ.pop("SUDO_UID", None)
    check("sin sudo, detección denegada", f("hcma-monitor") is False)
    os.environ["SUDO_UID"] = "1000"
    check("dashboard UID denegado", f("hcma-monitor") is False)
    os.environ["SUDO_UID"] = str(mod.MONITOR_UID)
    check("monitor UID permitido", f("hcma-monitor") is True)
    os.environ.pop("SUDO_UID", None)
    check("no-detección siempre permitido", f("hcma-firecracker") is True)
    print("  ✔ hcma-ctl niega stop de detección salvo al monitor (SUDO_UID)")


if __name__ == "__main__":
    test_dashboard_cannot_directly_stop_detection()
    test_detener_servicio_governed_executes_stop()
    test_hcma_ctl_stop_detection_gate()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
