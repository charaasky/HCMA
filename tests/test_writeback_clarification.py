#!/usr/bin/env python3
# Validación end-to-end de la clarificación asíncrona del writeback (chat).
#
# Usa la FACHADA real (stand-in del monitor, sin socket) + store real + tabla de clarificaciones
# real. Solo se mockea el transporte de socket (MonitorClient), que ya cubre test_monitor_ipc.py.
# También se valida que _process detecte clarification:required y la registre (no 'failed').
import os, sys, tempfile, json

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))
sys.path.insert(0, os.path.join(REPO, "architecture", "dashboard"))

# ANTES de importar writeback_queue: su DB_PATH se fija al importar (env en tiempo de carga).
os.environ["HCMA_WRITEBACK_DB"] = tempfile.mktemp(suffix=".db")

from sqlite_memory import HCMAMemorySQLite
import monitor_facade as MF
import writeback_queue as WB

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# ── A) flujo de la fachada + tabla de clarificaciones (stand-in del monitor) ──
m = HCMAMemorySQLite(tempfile.mktemp(suffix=".db"))
f = MF.MonitorFacade(m)
m.write("secreto", "hunter2", source="usuario", verified=True)
m.delete("secreto", author="admin", reason="revocado", category="otro")


def fac_write(key, value, unit="", user="", alcance="publico", intent=None):
    op = {"tipo": "escribir_hecho", "key": key, "value": value, "unit": unit,
          "usuario": user, "alcance": alcance}
    if intent is not None:
        op["intent"] = intent
    return f.request(op, canal="gobernanza")


# 1) reformulación (value distinto) sin intent → clarification:required
r = fac_write("secreto", "cazador2")
check("1) reformulación sin intent → clarification:required", r.get("clarification") == "required", r)

# 2) el worker registra la clarificación (no 'failed')
WB._record_clarification("secreto", "cazador2", "publico", "", r.get("detalle"))
pend = WB.pending_clarifications()
check("2) la clarificación queda pendiente", len(pend) == 1 and pend[0]["key"] == "secreto", pend)

# 3) resolver con supersede → re-escribe con intent y marca resuelta
clarif_id = pend[0]["id"]
WB._write_fact = fac_write  # enrutar al facade (stand-in del socket)
res = WB.resolve_clarification(clarif_id, "supersede")
check("3) resolve_clarification(supersede) → ok", res.get("ok") is True, res)
check("3b) quedó resuelta (sin pendientes)", WB.pending_clarifications() == [])

# 4) el supersede quedó memoizado → la próxima reformulación no pide clarificación
r2 = fac_write("secreto", "hunter3")
check("4) memo supersede → la próxima no pide clarificación", r2.get("ok") is True, r2)

# 5) relearn sobre otra key revocada → bloqueo intencional, pero resuelve
m2 = HCMAMemorySQLite(tempfile.mktemp(suffix=".db"))
f2 = MF.MonitorFacade(m2)
m2.write("pin", "1234", source="usuario", verified=True)
m2.delete("pin", author="admin", reason="revocado", category="otro")


def fac_write2(key, value, unit="", user="", alcance="publico", intent=None):
    op = {"tipo": "escribir_hecho", "key": key, "value": value, "unit": unit,
          "usuario": user, "alcance": alcance}
    if intent is not None:
        op["intent"] = intent
    return f2.request(op, canal="gobernanza")


WB._write_fact = fac_write2
WB._record_clarification("pin", "1234", "publico", "", "x")
pid = WB.pending_clarifications()[0]["id"]
res2 = WB.resolve_clarification(pid, "relearn")
check("5) resolve_clarification(relearn) → resuelve (bloqueo intencional)",
      res2.get("ok") is True and "relearn" in str(res2.get("resultado", {})), res2)

# ── B) _process detecta clarification y la registra (no retry/fail) ──
import llm_gateway as LG
LG.extract_facts = lambda msgs: [{"key": "secreto", "value": "cazador2", "unit": ""}]
WB._write_fact = lambda key, value, unit="", user="", alcance="privado", intent=None: \
    {"ok": False, "clarification": "required", "detalle": "key revocada"}
WB.enqueue([{"role": "user", "content": "mi clave es cazador2"}], user="alice")
task = WB._claim_one()
WB._process(task["id"], json.loads(task["messages"]), task["attempts"], task["usuario"])
s = WB.stats()
check("6) _process marca done (no retry/fail) y registra la clarificación",
      s["done"] >= 1 and s["failed"] == 0 and len(WB.pending_clarifications()) >= 1, s)

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
