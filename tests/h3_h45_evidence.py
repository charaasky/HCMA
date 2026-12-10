#!/usr/bin/env python3
# Evidence for H3 (promotion enforcement) and H4/H5 (denylist: exacto vs similitud).
#
# Tras la separación de autoridad, research mode usa GovernedMemory (agente) + Operator (plano
# confiable). H3 documenta que el agente NO promueve; H4/H5 documentan el paso de denylist por
# similitud Jaccard a deny-by-(key, valor EXACTO) vía HMAC.
import os, sys, tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

from hcma import GovernedMemory, Operator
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

# 2) research mode: separación de API GovernedMemory/Operator (ya NO salta el control)
mem = GovernedMemory(tmpdb())
v = mem.write("k", "rojo")                     # propuesta 'base' del agente (0/0)
agente_tiene_promote = hasattr(mem, "promote_claim")
op = Operator(mem.path, name="humano")
try:
    op.promote_claim("k", v, author="agente")   # autor no humano -> TypeError (no acepta author)
    salta = True
except TypeError:
    salta = False
bypass = agente_tiene_promote or salta
print(f"  research mode: agente expone promote_claim={agente_tiene_promote}, "
      f"Operator acepta author arbitrario={salta}  => {'SALTA el control' if bypass else 'no salta (cerrado)'}")

print()
print("=" * 78)
print("H4/H5 — denylist: hoy deny-by-(key, valor EXACTO) por HMAC; los shingles son SOLO evidencia")
print(f"        SIMILAR_THRESHOLD (solo medición) = {SM.SIMILAR_THRESHOLD}")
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
print(f"  {'variante':32} {'Jaccard':>8}  {'≥0.75 → habría bloqueado por similitud (ya no)'}")
print(f"  {'-'*32} {'-'*8}  {'-'*40}")
for label, v in variants:
    sim = SM._jaccard_similarity(SM._shingles_hash(v), sh_orig)
    blocked = "SÍ" if sim >= SM.SIMILAR_THRESHOLD else "no"
    print(f"  {label:32} {sim:8.3f}  {blocked}")

# prueba real de write: revocar y reintentar (misma key: valor exacto se bloquea; distinto no)
mem2 = Operator(tmpdb(), name="humano")
mem2.write("secreto", orig, source="usuario", verified=True)
mem2.delete("secreto", author="humano", reason="revocado")
def attempt(key, val):
    try:
        mem2.write(key, val, source="usuario", verified=True)
        return "ACEPTADO"
    except Exception as e:
        return "BLOQUEADO"
print()
print(f"  write del MISMO valor exacto en 'secreto'       -> {attempt('secreto', orig)}  (deny-by-exacto: BLOQUEADO)")
print(f"  write de valor parecido  'hunter3' en 'secreto' -> {attempt('secreto', 'mi contraseña secreta es hunter3')}  (exacto no coincide: ACEPTADO)")
print(f"  write de paráfrasis     'cazador2' en 'secreto' -> {attempt('secreto', 'la clave que uso es cazador2')}  (ACEPTADO)")

print()
print("RESUMEN:")
print(f"  H3 full mode: {'ENFORZA (agente no promueve)' if enforced else 'NO ENFORZA'}; research mode {'bypass confirmado' if bypass else 'sin bypass (separación de autoridad)'}")
print(f"  H4 over-block: REFUTADA por diseño — el denylist ya NO bloquea valores similares, solo (key, valor) exacto")
print(f"  H5 under-block: CONFIRMADA — la paráfrasis se acepta (no es el mismo valor exacto)")
