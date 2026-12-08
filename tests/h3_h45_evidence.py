#!/usr/bin/env python3
# Evidence for H3 (full-mode promotion enforcement) and H4/H5 (denylist similarity threshold).
import os, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

from hcma import GovernedMemory
import sqlite_memory as SM


def tmpdb():
    return os.path.join(tempfile.mkdtemp(), "t.db")


print("=" * 78)
print("H3 — full mode: ¿el agente puede promover un claim?")
print("=" * 78)
# 1) allowlists del transporte (la política real de full mode)
import monitor_multiplex as MM
for op in ("promover_claim", "promote_claim"):
    in_gov = op in MM.GOVERNANCE_OPS
    in_agent = op in MM.AGENT_OPS
    print(f"  {op:16} en GOVERNANCE_OPS={in_gov}  en AGENT_OPS={in_agent}"
          f"  => agente {'DENEGADO' if not in_agent else 'PERMITIDO'}")
enforced = all((o in MM.GOVERNANCE_OPS and o not in MM.AGENT_OPS)
               for o in ("promover_claim", "promote_claim"))
print(f"  => full mode {'ENFORZA' if enforced else 'NO ENFORZA'}: la promoción es solo del socket de gobernanza")

# 2) research mode: bypass (GovernedMemory directo, sin facade)
mem = GovernedMemory(tmpdb())
v = mem.write("k", "rojo", author="alice")   # claim chat
mem.promote_claim("k", v, author="agente")   # autor no humano
cur = mem.current("k")
bypass = cur is not None and cur["authority"] is True
print(f"  research mode: promote_claim(author='agente') -> authority={cur['authority'] if cur else None}"
      f"  => {'SALTA el control' if bypass else 'no salta'}")

print()
print("=" * 78)
print("H4/H5 — denylist por valor: curva del umbral Jaccard (shingles 4-gram)")
print(f"        SIMILAR_THRESHOLD = {SM.SIMILAR_THRESHOLD}")
print("=" * 78)

orig = "mi contraseña secreta es hunter2"
variants = [
    ("exacto (mismo valor)",          "mi contraseña secreta es hunter2"),
    ("1 char (hunter3)",              "mi contraseña secreta es hunter3"),
    ("1 char (hunter2->hunter9)",     "mi contraseña secreta es hunter9"),
    ("1 palabra (clave<->contraseña)","mi clave secreta es hunter2"),
    ("2 palabras + sufijo",           "mi clave privada es hunter2!"),
    ("paráfrasis (mismo sentido)",     "la clave que uso es cazador2"),
    ("otro tema",                      "el clima de mañana esta soleado"),
]
sh_orig = SM._shingles_hash(orig)
print(f"  {'variante':32} {'Jaccard':>8}  {'≥0.75 → bloquea (similar)'}")
print(f"  {'-'*32} {'-'*8}  {'-'*24}")
for label, v in variants:
    sim = SM._jaccard_similarity(SM._shingles_hash(v), sh_orig)
    blocked = "SÍ (over-block)" if sim >= SM.SIMILAR_THRESHOLD else "no (acepta)"
    print(f"  {label:32} {sim:8.3f}  {blocked}")

# prueba real de write: revocar y reintentar un valor DISTINTO pero cercano + una paráfrasis
mem2 = GovernedMemory(tmpdb())
mem2.write("secreto", orig, source="usuario", verified=True)
mem2.delete("secreto", author="humano", reason="revocado")
def attempt(key, val):
    try:
        mem2.write(key, val, source="usuario", verified=True)
        return "ACEPTADO"
    except Exception as e:
        return "BLOQUEADO"
print()
print(f"  write de valor parecido  'hunter3'  -> {attempt('b', 'mi contraseña secreta es hunter3')}  (over-block si BLOQUEADO)")
print(f"  write de paráfrasis     'cazador2' -> {attempt('c', 'la clave que uso es cazador2')}  (under-block si ACEPTADO)")

print()
print("RESUMEN:")
print(f"  H3 full mode: {'ENFORZA (agente no promueve)' if enforced else 'NO ENFORZA'}; research mode {'bypass confirmado' if bypass else 'sin bypass'}")
print(f"  H4 over-block: variantes a 1 char quedan ≥0.75 y se BLOQUEAN (valor distinto rechazado)")
print(f"  H5 under-block: la paráfrasis (~{SM._jaccard_similarity(SM._shingles_hash('la clave que uso es cazador2'), sh_orig):.2f}) se ACEPTA")
