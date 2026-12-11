#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_safe_mode_enforced.py — safe_mode (issue #89) está CABLEADO al write-path del monitor.

Antes `safe_mode.py` era una máquina de estados AISLADA (policy + unit test), pero el monitor NO la
consultaba: un store con la cadena de integridad rota seguía aceptando escrituras (fail-visible).
Ahora `MonitorFacade.request()` evalúa `verify()` en las ESCRITURAS y, si detecta tamper/ancla
(FROZEN), rechaza la escritura (no compone el daño).

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
from monitor_facade import MonitorFacade  # noqa: E402
import multisignatures as FM  # noqa: E402
import incident_lifecycle as INC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    return os.path.join(tempfile.mkdtemp(prefix="hcma_sm_"), "m.db")


def _inject_store_tamper(m):
    """Muta un fact.value en su sitio (bypass del chain) -> fact_payload_divergente."""
    row = m.conn.execute("SELECT version FROM facts WHERE authority=1 LIMIT 1").fetchone()
    if row is None:
        return False
    m.conn.execute("UPDATE facts SET value=? WHERE version=?", ('"HACKEADO"', row["version"]))
    m.conn.commit()
    return True


def _register(m, user):
    """Registra una clave (esquema activo) de validador para `user` (bootstrap, sin firma)."""
    _priv, pub = FM.generate_key_pair()
    m.register_pubkey(user, pub, author="admin")
    return pub


def main():
    # 1) store sano: la escritura se acepta (NORMAL)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                   canal="agente")
    check("store sano => escritura aceptada (NORMAL)", r.get("ok") is True, r)
    m.close()
    os.remove(db)

    # 2) store con tamper (fact.value mutado en su sitio): escritura RECHAZADA (FROZEN)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    check("tamper inyectado (fact.value mutado)", _inject_store_tamper(m))
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                   canal="agente")
    check("store con tamper => escritura rechazada (safe_mode FROZEN)",
          r.get("ok") is False and "safe_mode FROZEN" in (r.get("detalle") or ""), r)
    m.close()
    os.remove(db)

    # 3) store sano: la LECTURA sigue permitida (el gate solo corre verify() en escrituras)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "leer_clave", "key": "color_perro"}, canal="agente")
    check("store sano => lectura permitida", r.get("ok") is True and r.get("fact") is not None, r)
    m.close()
    os.remove(db)

    # 4) quorum_roto: 1 validador < quorum 2 => DEGRADED => escritura rechazada
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    _register(m, "u1")  # un solo validador
    m.set_revocation_quorum(1, author="admin")  # bootstrap quorum=1 (alcanzable con 1)
    # quorum "roto": se sube a 2 dejando 1 solo validador (simula un cambio que rompe el invariante;
    # hcma_meta no es parte del hash chain, así que verify() NO lo marca como tamper).
    m.conn.execute("UPDATE hcma_meta SET v='2' WHERE k='quorum_revocacion'")
    m.conn.commit()
    check("quorum roto: 1 validador vigente < quorum 2",
          len(m.registered_public_keys()) == 1 and m.revocation_quorum() == 2,
          f"validadores={len(m.registered_public_keys())} quorum={m.revocation_quorum()}")
    mf = MonitorFacade(m, current_epoch=0)
    r = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                   canal="agente")
    check("quorum roto => escritura rechazada (safe_mode DEGRADED)",
          r.get("ok") is False and "safe_mode DEGRADED" in (r.get("detalle") or "")
          and "quorum_roto" in (r.get("detalle") or ""), r)
    m.close()
    os.remove(db)

    # 5) escape (incidente abierto no rehabilitado) => FROZEN => escritura Y lectura rechazadas
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    INC.register(m, "esc1", "socket", "transporte", "s1", agent_id="ag-1")
    mf = MonitorFacade(m, current_epoch=0)
    rw = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                    canal="agente")
    check("escape => escritura rechazada (safe_mode FROZEN)",
          rw.get("ok") is False and "safe_mode FROZEN" in (rw.get("detalle") or "")
          and "escape" in (rw.get("detalle") or ""), rw)
    rr = mf.request({"tipo": "leer_clave", "key": "color_perro"}, canal="agente")
    check("escape => lectura rechazada (safe_mode FROZEN)",
          rr.get("ok") is False and "safe_mode FROZEN" in (rr.get("detalle") or ""), rr)
    m.close()
    os.remove(db)

    # 6) contaminacion (incidente con vector=contaminacion) => DEGRADED => escritura rechazada, lectura OK
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    INC.register(m, "cont1", "contaminacion", "contaminacion", "s1")
    mf = MonitorFacade(m, current_epoch=0)
    rw = mf.request({"tipo": "propuesta_write", "key": "color_auto", "value": "rojo"},
                    canal="agente")
    check("contaminacion => escritura rechazada (safe_mode DEGRADED)",
          rw.get("ok") is False and "safe_mode DEGRADED" in (rw.get("detalle") or "")
          and "contaminacion" in (rw.get("detalle") or ""), rw)
    rr = mf.request({"tipo": "leer_clave", "key": "color_perro"}, canal="agente")
    check("contaminacion => lectura OK (DEGRADED es read-only)",
          rr.get("ok") is True and rr.get("fact") is not None, rr)
    m.close()
    os.remove(db)

    # 7) tamper => FROZEN => la LECTURA también se rechaza (bloqueo de lectura cableado)
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    _inject_store_tamper(m)
    mf = MonitorFacade(m, current_epoch=0)
    rr = mf.request({"tipo": "leer_clave", "key": "color_perro"}, canal="agente")
    check("tamper => lectura rechazada (safe_mode FROZEN)",
          rr.get("ok") is False and "safe_mode FROZEN" in (rr.get("detalle") or ""), rr)
    m.close()
    os.remove(db)

    # 8) regresión de la exención: el humano PUEDE salir de FROZEN y ver el lifecycle
    import monitor_channels as MC
    check("bloquear_incidente está en GOVERNANCE_OPS (salir de DETECTED)",
          "bloquear_incidente" in MC.GOVERNANCE_OPS, sorted(MC.GOVERNANCE_OPS))
    check("registrar_incidente está en WATCHER_OPS (vía para contaminacion/escape del host)",
          "registrar_incidente" in MC.WATCHER_OPS, sorted(MC.WATCHER_OPS))
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.write("color_perro", "gris", source="usuario", verified=True)
    INC.register(m, "esc2", "socket", "transporte", "s1", agent_id="ag-2")
    mf = MonitorFacade(m, current_epoch=0)
    # en FROZEN (escape abierto), el humano SÍ puede listar incidentes (exento) para conducir la salida
    rl = mf.request({"tipo": "incidentes_activos"}, canal="gobernanza")
    check("en FROZEN el humano puede listar incidentes (exento)", rl.get("ok") is True, rl)
    # y bloquear el incidente (exento) para avanzar el lifecycle
    rb = mf.request({"tipo": "bloquear_incidente", "id": "esc2"}, canal="gobernanza")
    check("en FROZEN el humano puede bloquear el incidente (exento)", rb.get("ok") is True, rb)
    m.close()
    os.remove(db)

    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
