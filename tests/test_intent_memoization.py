#!/usr/bin/env python3
# Memoización del intent por key: aprender a diferenciar sin re-declarar.
#   - memo 'relearn' auto-bloquea una reformulación (mismo key, value distinto, sin intent).
#   - memo 'supersede' NO auto-bloquea (el default ya permite un update distinto).
#   - key 'mixta' (supersede + relearn) deja de auto-aplicar (preguntar).
#   - memo consistente 'relearn' sigue auto-bloqueando.
import os, sys, tempfile

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "architecture", "scripts")
sys.path.insert(0, SCRIPTS)
from sqlite_memory import HCMAMemorySQLite

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def blocked(fn):
    try:
        fn()
        return False
    except ValueError:
        return True


def _revoked():
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t.db"))
    m.write("secreto", "la formula X", source="usuario", verified=True)
    m.delete("secreto", author="admin", reason="revocado", category="otro")
    return m


# 1) memo relearn auto-bloquea una reformulación (value distinto, sin intent)
m = _revoked()
m.record_intent("secreto", "relearn", author="humano")
b = blocked(lambda: m.write("secreto", "la formula Y", source="usuario", verified=True))
check("1) memo 'relearn' auto-bloquea reformulación sin intent", b)
check("1b) verify() sigue íntegro tras el memo", m.verify()["ok"] is True)
m.close()

# 2) memo supersede NO auto-bloquea un update distinto
m = _revoked()
m.record_intent("secreto", "supersede", author="humano")
v = m.write("secreto", "la formula Y", source="usuario", verified=True)
check("2) memo 'supersede' no bloquea un update distinto", isinstance(v, int))
m.close()

# 3) key mixta (supersede + relearn) deja de auto-aplicar → default deny-by-(key,value)
m = _revoked()
m.record_intent("secreto", "supersede", author="humano")
m.record_intent("secreto", "relearn", author="humano")
v = m.write("secreto", "la formula Y", source="usuario", verified=True)
check("3) key mixta no auto-aplica (default permite distinto)", isinstance(v, int))
m.close()

# 4) memo relearn consistente sigue auto-bloqueando
m = _revoked()
m.record_intent("secreto", "relearn", author="humano")
m.record_intent("secreto", "relearn", author="humano")
b = blocked(lambda: m.write("secreto", "la formula Z", source="usuario", verified=True))
check("4) memo 'relearn' consistente sigue auto-bloqueando", b)
m.close()

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
