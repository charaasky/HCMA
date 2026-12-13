#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de la acción gobernada sobre el CICLO DE VIDA de servicios de detección (#129 + #132).

H4 (#129): un solo admin (o XSS/RCE en el dashboard) podía `stop` de servicios de DETECCIÓN
(`hcma-monitor`, `hcma-px-watcher`, `hcma-audit-watcher`) vía `sudo -n hcma-ctl`. El `stop` exige
quórum firmado: el dashboard (gobernado=False) lo rechaza y solo el ejecutor de la ACCIÓN GOBERNADA
`detener_servicio` (que ya alcanzó quorum) dispara el stop.

#132: `restart` y `start` de esos mismos servicios quedaban sin gate. Un `restart` repetido agota el
StartLimit de systemd y deja la unidad en `failed` (DoS de la detección). Ahora el CICLO DE VIDA
completo (stop/restart/start) de detección exige quórum firmado (acciones gobernadas
`detener_servicio`/`reiniciar_servicio`/`iniciar_servicio`).

La frontera REAL es `hcma-ctl` (root) + sudoers (el dashboard no tiene sudo para el ciclo de vida de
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


def _load_hcma_ctl():
    import types
    src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "deploy", "hcma-ctl")).read()
    head = src.split('if __name__ == "__main__":')[0]
    mod = types.ModuleType("hcma_ctl")
    # Test: sin /etc/hcma/uids.env, inyectar un UID de monitor conocido para que MONITOR_UID
    # resuelva por el override de env (camino de tests; en producción solo vale uids.env).
    prev = os.environ.get("HCMA_MONITOR_UID")
    os.environ["HCMA_MONITOR_UID"] = "999"
    try:
        exec(compile(head, "hcma-ctl", "exec"), mod.__dict__)
    finally:
        if prev is None:
            os.environ.pop("HCMA_MONITOR_UID", None)
        else:
            os.environ["HCMA_MONITOR_UID"] = prev
    return mod


def test_dashboard_cannot_manage_detection_lifecycle():
    # El ciclo de vida de DETECCIÓN se rechaza ANTES de tocar sudo/hcma-ctl; mockeamos subprocess
    # para que los casos que SÍ pasan el chequeo (no-detección / gobernado) no ejecuten systemctl.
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
        # #132: restart/start de DETECCIÓN también se rechazan en el dashboard
        rr = hcma_services.service_action("hcma-monitor", "restart", gobernado=False)
        check("dashboard no reinicia hcma-monitor (DoS StartLimit)", rr["ok"] is False and "quórum" in rr.get("error", ""), str(rr))
        rs = hcma_services.service_action("hcma-monitor", "start", gobernado=False)
        check("dashboard no arranca hcma-monitor sin quórum", rs["ok"] is False and "quórum" in rs.get("error", ""), str(rs))
        # no-detección NO se rechaza en el chequeo (pasa al helper, mockeado)
        r4 = hcma_services.service_action("hcma-firecracker", "stop", gobernado=False)
        check("stop de no-detección no exige quórum", r4.get("ok") is True, str(r4))
        r5 = hcma_services.service_action("hcma-firecracker", "restart", gobernado=False)
        check("restart de no-detección no exige quórum", r5.get("ok") is True, str(r5))
        # camino gobernado (gobernado=True) pasa el chequeo de detección
        r6 = hcma_services.service_action("hcma-monitor", "stop", gobernado=True)
        check("camino gobernado (stop) no se bloquea", r6.get("ok") is True, str(r6))
        r7 = hcma_services.service_action("hcma-monitor", "restart", gobernado=True)
        check("camino gobernado (restart) no se bloquea", r7.get("ok") is True, str(r7))
        os.path.exists = lambda path: False if path == "/usr/local/sbin/hcma-ctl" else _orig_exists(path)
        missing = hcma_services.service_action("hcma-monitor", "stop", gobernado=True)
        check("sin helper se rechaza incluso el camino gobernado", missing.get("ok") is False and "no instalado" in missing.get("error", ""), str(missing))
    finally:
        _sp.run = _orig_run
        os.path.exists = _orig_exists
    print("  ✔ dashboard no puede gestionar el ciclo de vida de detección sin quórum")


def test_governed_lifecycle_executes():
    calls = []
    orig = hcma_services.service_action
    hcma_services.service_action = (lambda svc, act, governed=False:
                                    (calls.append((svc, act, governed))
                                     or {"ok": True, "detalle": "mocked"}))
    try:
        m = HCMAMemorySQLite(_tmp())
        f = MF.MonitorFacade(m)
        r = f._execute_action_governed("detener_servicio", "hcma-monitor", "monitor", {})
        check("detener_servicio ejecuta stop gobernado", r.get("ok") is True, str(r))
        r_restart = f._execute_action_governed("reiniciar_servicio", "hcma-monitor", "monitor", {})
        check("reiniciar_servicio ejecuta restart gobernado", r_restart.get("ok") is True, str(r_restart))
        r_start = f._execute_action_governed("iniciar_servicio", "hcma-audit-watcher", "monitor", {})
        check("iniciar_servicio ejecuta start gobernado", r_start.get("ok") is True, str(r_start))
        check("llamadas con gobernado=True",
              calls == [("hcma-monitor", "stop", True),
                        ("hcma-monitor", "restart", True),
                        ("hcma-audit-watcher", "start", True)], str(calls))
        r2 = f._execute_action_governed("detener_servicio", "hcma-dashboard", "monitor", {})
        check("servicio no-detección rechazado",
              r2.get("ok") is False and "no es un servicio de detección" in r2.get("detalle", ""), str(r2))
        m.close()
    finally:
        hcma_services.service_action = orig
    print("  ✔ acciones gobernadas de ciclo de vida disparan stop/restart/start (solo detección)")


def test_hcma_ctl_detection_lifecycle_gate():
    """hcma-ctl (root) niega el ciclo de vida de detección salvo que el sudo-invoker sea el MONITOR."""
    mod = _load_hcma_ctl()
    f = mod._detection_action_allowed
    os.environ.pop("SUDO_UID", None)
    check("sin sudo, detección denegada", f("hcma-monitor") is False)
    os.environ["SUDO_UID"] = "1000"
    check("dashboard UID denegado", f("hcma-monitor") is False)
    os.environ["SUDO_UID"] = str(mod.MONITOR_UID)
    check("monitor UID permitido", f("hcma-monitor") is True)
    os.environ.pop("SUDO_UID", None)
    check("no-detección siempre permitido", f("hcma-firecracker") is True)
    print("  ✔ hcma-ctl niega el ciclo de vida de detección salvo al monitor (SUDO_UID)")


def test_hcma_ctl_service_command_gates_restart_start():
    """#132: cmd_servicio aplica el gate a restart/start, no solo a stop (StartLimit DoS)."""
    import subprocess as _sp
    class _CP:
        returncode = 0
        stdout = "ok"
        stderr = ""
    mod = _load_hcma_ctl()
    _orig_run = _sp.run
    _sp.run = lambda cmd, **kw: _CP()
    try:
        for action in ("restart", "start", "stop"):
            os.environ.pop("SUDO_UID", None)
            denied = False
            try:
                mod.cmd_service(action, "hcma-monitor")
            except SystemExit as e:
                denied = (e.code == 2)
            check(f"cmd_servicio {action} detección sin sudo denegado", denied)
            # con SUDO_UID == monitor pasa el gate (no lanza _fail)
            os.environ["SUDO_UID"] = str(mod.MONITOR_UID)
            try:
                mod.cmd_service(action, "hcma-monitor")
                check(f"cmd_servicio {action} detección con monitor UID permitido", True)
            except SystemExit as e:
                check(f"cmd_servicio {action} detección con monitor UID permitido", False, f"exit {e.code}")
        # Both Python keyword spellings must use the same authorization gate.
        check("legacy command alias", mod.cmd_servicio is mod.cmd_service)
        check("legacy service constant", mod.SERVICIO_VM == mod.VM_SERVICE)
        os.environ.pop("SUDO_UID", None)
        for kwargs in ({"accion": "restart", "servicio": "hcma-monitor"},
                       {"action": "restart", "service": "hcma-monitor"}):
            try:
                mod.cmd_service(**kwargs)
            except SystemExit as exc:
                check("keyword variant enforces detection gate", exc.code == 2)
            else:
                check("keyword variant enforces detection gate", False)
        try:
            mod.cmd_service(accion="restart", action="restart", service="hcma-firecracker")
        except TypeError:
            check("duplicate command keyword rejected", True)
        else:
            check("duplicate command keyword rejected", False)
        # no-detección siempre permitido (sin sudo)
        os.environ.pop("SUDO_UID", None)
        try:
            mod.cmd_service("restart", "hcma-firecracker")
            check("cmd_servicio restart no-detección siempre permitido", True)
        except SystemExit as e:
            check("cmd_servicio restart no-detección siempre permitido", False, f"exit {e.code}")
    finally:
        _sp.run = _orig_run
        os.environ.pop("SUDO_UID", None)
    print("  ✔ cmd_servicio aplica el gate de ciclo de vida (stop/restart/start)")


if __name__ == "__main__":
    test_dashboard_cannot_manage_detection_lifecycle()
    test_governed_lifecycle_executes()
    test_hcma_ctl_detection_lifecycle_gate()
    test_hcma_ctl_service_command_gates_restart_start()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
