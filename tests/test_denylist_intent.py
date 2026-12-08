#!/usr/bin/env python3
# Gate de aceptación del campo `intent` en la denylist por revocación (deny-by-(key,value)).
# 4 criterios: (1) supersede no bloquea, (2) relearn bloquea, (3) cross-key no se mezcla,
# (4) delete(A) invalida solo el árbol de linaje de A (no toca hechos no relacionados).
import os, sys, tempfile

SCRIPTS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "architecture", "scripts")
sys.path.insert(0, SCRIPTS)
from sqlite_memory import HCMAMemorySQLite


def _fresh():
    return HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(), "t.db"))


def blocked(fn):
    try:
        fn()
        return False
    except ValueError:
        return True


FAIL = []


def check(name, cond):
    print(("  ✅ " if cond else "  ❌ ") + name)
    if not cond:
        FAIL.append(name)


# 1) supersede no bloquea
m = _fresh()
m.write("k", "viejo", source="usuario", verified=True)
m.delete("k", author="admin", reason="revocado", category="otro")
v = m.write("k", "nuevo", source="usuario", verified=True, intent="supersede")
check("1) intent='supersede' de una key revocada NO bloquea", isinstance(v, int))
m.close()

# 2) relearn (mismo value) bloquea
m = _fresh()
m.write("k", "secreto", source="usuario", verified=True)
m.delete("k", author="admin", reason="revocado", category="otro")
b = blocked(lambda: m.write("k", "secreto", source="usuario", verified=True, intent="relearn"))
check("2) intent='relearn' (mismo value) de una key revocada SÍ bloquea", b)
m.close()

# 3) cross-key no se mezcla
m = _fresh()
m.write("a", "gris", source="usuario", verified=True)
m.delete("a", author="admin", reason="revocado", category="otro")
v = m.write("b", "gris", source="usuario", verified=True)
check("3) dos keys distintas con mismo value NO se bloquean entre sí", isinstance(v, int))
m.close()

# 4) delete(A) invalida solo el árbol de A
m = _fresh()
va = m.write("a", "1", source="usuario", verified=True)
m.write("b", "2", source="usuario", verified=True, derived_from={"a": va})
m.write("c", "3", source="usuario", verified=True)
m.delete("a", author="admin", reason="revocado", category="otro")
b_gone = m.current("b") is None
c_ok = m.current("c") is not None and m.current("c")["authority"] is True
check("4) delete(A) invalida el derivado B y NO toca el no-relacionado C", b_gone and c_ok)
m.close()

print(f"\nRESULTADO: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
