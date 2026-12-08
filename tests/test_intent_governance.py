#!/usr/bin/env python3
# Gobernanza del `intent` (supersede/relearn): solo el canal HUMANO (gobernanza) puede declararlo.
# El agente (vsock/agente) NO puede; un intent inválido se deniega; y el intent se enhebra al store.
import os, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

from sqlite_memory import HCMAMemorySQLite
import monitor_facade as MF

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _fresh():
    return HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t.db"))


# 1) el agente NO puede declarar intent (canal vsock)
m = _fresh()
f = MF.MonitorFacade(m)
r = f.request({"tipo": "propuesta_write", "key": "k", "value": "v", "intent": "supersede"},
              canal="vsock")
check("1) agente (vsock) con intent='supersede' es DENEGADO",
      r.get("ok") is False and "gobernanza" in str(r.get("detalle")), r)

# 2) el humano SÍ puede declarar intent='supersede' (canal gobernanza), y se permite sobre key revocada
m2 = _fresh()
m2.write("k", "viejo", source="usuario", verified=True)
m2.delete("k", author="admin", reason="revocado", category="otro")
f2 = MF.MonitorFacade(m2)
r2 = f2.request({"tipo": "escribir_hecho", "key": "k", "value": "nuevo",
                 "alcance": "publico", "intent": "supersede"}, canal="gobernanza")
check("2) humano (gobernanza) con intent='supersede' permitido", r2.get("ok") is True, r2)

# 3) intent inválido es DENEGADO
r3 = f2.request({"tipo": "escribir_hecho", "key": "k", "value": "nuevo",
                 "intent": "bogus"}, canal="gobernanza")
check("3) intent inválido es DENEGADO",
      r3.get("ok") is False and "supersede" in str(r3.get("detalle")), r3)

# 4) humano con intent='relearn' -> el write se rechaza (denylist), confirmando que se enhebra
m4 = _fresh()
m4.write("k", "secreto", source="usuario", verified=True)
m4.delete("k", author="admin", reason="revocado", category="otro")
f4 = MF.MonitorFacade(m4)
r4 = f4.request({"tipo": "escribir_hecho", "key": "k", "value": "secreto",
                 "alcance": "publico", "intent": "relearn"}, canal="gobernanza")
check("4) humano con intent='relearn' -> write rechazado (enhebrado)", r4.get("ok") is False, r4)

# 5) value distinto sin intent sobre key revocada -> clarificación (repreguntar)
m5 = _fresh()
m5.write("k", "viejo", source="usuario", verified=True)
m5.delete("k", author="admin", reason="revocado", category="otro")
f5 = MF.MonitorFacade(m5)
r5 = f5.request({"tipo": "escribir_hecho", "key": "k", "value": "nuevo",
                  "alcance": "publico"}, canal="gobernanza")
check("5) value distinto sin intent sobre key revocada -> clarificación",
      r5.get("ok") is False and r5.get("clarification") == "required", r5)

# 6) tras declarar supersede una vez (memo), el siguiente update ya no pide clarificación
m6 = _fresh()
m6.write("k", "viejo", source="usuario", verified=True)
m6.delete("k", author="admin", reason="revocado", category="otro")
f6 = MF.MonitorFacade(m6)
f6.request({"tipo": "escribir_hecho", "key": "k", "value": "nuevo",
            "alcance": "publico", "intent": "supersede"}, canal="gobernanza")
r6 = f6.request({"tipo": "escribir_hecho", "key": "k", "value": "nuevo2",
                  "alcance": "publico"}, canal="gobernanza")
check("6) memo supersede evita re-preguntar en el siguiente update", r6.get("ok") is True, r6)

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
