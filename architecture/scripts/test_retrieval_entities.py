#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_retrieval_entities.py — desambiguación de entidades (query -> entidad).

Regresión del dictamen de recuperación (RAG): con keys ENTITY-SCOPED, el gate determinista y un
fallback de cosine char n-gram (SIN entrenar) desambiguan al 100%. Un ML entrenado con poca data
sobre un set cerrado chico NO aporta (overfit). Guarda contra dos regresiones:
  (a) volver a keys planas (`caballo:color`) que colisionan entre entidades, y
  (b) meter un modelo entrenado cuando un cosine determinista ya alcanza.

Stdlib para gate/fts/cosine; numpy solo para el chequeo ilustrativo del softmax (si no está, se
salta ese chequeo sin fallar el resto). Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import re
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as HR  # noqa: E402

FAIL = []


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + str(detalle)) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


# ── entidades (caballos de figuras históricas, nombres multi-palabra) ──
ENTIDADES = {
    "caballo_san_martin": {"surfaces": ["caballo_san_martin", "san martin", "jose de san martin"]},
    "caballo_washington": {"surfaces": ["caballo_washington", "george washington", "washington"]},
    "caballo_bolivar":   {"surfaces": ["caballo_bolivar", "simon bolivar", "bolivar"]},
    "caballo_napoleon":  {"surfaces": ["caballo_napoleon", "napoleon", "napoleon bonaparte"]},
    "caballo_alejandro": {"surfaces": ["caballo_alejandro", "alejandro magno", "alejandro"]},
}
ENT = list(ENTIDADES)

TEST = [
    ("color del caballo de san martin", "caballo_san_martin"),
    ("color del caballo de george washington", "caballo_washington"),
    ("de que color era el caballo de simon bolivar", "caballo_bolivar"),
    ("el caballo de napoleon de que color era", "caballo_napoleon"),
    ("raza del caballo de alejandro magno", "caballo_alejandro"),
    ("que color tenia el caballo de washington", "caballo_washington"),
    ("equino de bolivar", "caballo_bolivar"),
    ("caballo de napoleon", "caballo_napoleon"),
    ("color del caballo de jose de san martin", "caballo_san_martin"),
    ("el corcel de alejandro", "caballo_alejandro"),
]
AMBIGUOS = ["color del caballo del libertador", "caballo"]

TRAIN = [
    ("el caballo de san martin es blanco criollo", "caballo_san_martin"),
    ("san martin tenia un caballo criollo", "caballo_san_martin"),
    ("el caballo de washington era marron pura sangre", "caballo_washington"),
    ("george washington y su caballo pura sangre", "caballo_washington"),
    ("el caballo de bolivar era negro criollo", "caballo_bolivar"),
    ("simon bolivar montaba un criollo", "caballo_bolivar"),
    ("el caballo de napoleon era gris arabe", "caballo_napoleon"),
    ("napoleon tenia un caballo arabe", "caballo_napoleon"),
    ("el caballo de alejandro magno era negro tesalio", "caballo_alejandro"),
    ("alejandro tenia un caballo tesalio", "caballo_alejandro"),
    ("equino del libertador san martin", "caballo_san_martin"),
    ("corcel de napoleon bonaparte", "caballo_napoleon"),
]


def _norm(s):
    s = unicodedata.normalize("NFKD", s.lower())
    return "".join(c for c in s if not unicodedata.combining(c))


def _char_ngrams(s, n=(3, 4)):
    """Char n-gramas (3 y 4) por token, acotados con # (determinista, sin hash)."""
    s = re.sub(r"[^a-z0-9]+", " ", _norm(s)).strip()
    out = set()
    for t in s.split():
        t = "#" + t + "#"
        for k in n:
            for i in range(len(t) - k + 1):
                out.add(t[i:i + k])
    return out


def _cosine(a, b):
    """Coseno binario de conjuntos de n-gramas (stdlib)."""
    if not a or not b:
        return 0.0
    return len(a & b) / (len(a) ** 0.5 * len(b) ** 0.5)


def _ent_surface_text(e):
    return " ".join(ENTIDADES[e]["surfaces"])


def _make_store():
    m = HCMAMemorySQLite(os.path.join(__import__("tempfile").mkdtemp(), "h.db"))
    for e, d in ENTIDADES.items():
        m.write(f"{e}:color", e.split("_")[1], source="usuario", verified=True)
        m.write(f"{e}:raza", "x", source="usuario", verified=True)
        for s in d["surfaces"]:
            if s != e:
                m.create_alias(s, e, source="usuario", verified=True)
    return m


def _ent_of(m, key):
    """key -> entidad, resolviendo alias:surface -> target (el value del alias)."""
    if key.startswith("alias:"):
        f = m.current(key)
        return f["value"] if f else "alias"
    return key.split(":", 1)[0]


def _rank_gate(m, q):
    d = HR.resolve(q, m, top_k=5, usuario=None)
    ents = []
    for f in (d.get("hechos") or []):
        e = _ent_of(m, f["key"])
        if e != "alias" and e not in ents:
            ents.append(e)
    return ents, d.get("tipo")


def _rank_fts(m, q):
    ents = []
    for r in m.search(q, top_k=5):
        e = _ent_of(m, r["key"])
        if e != "alias" and e not in ents:
            ents.append(e)
    return ents


def _rank_cosine(q):
    qng = _char_ngrams(q)
    scored = [(e, _cosine(qng, _char_ngrams(_ent_surface_text(e)))) for e in ENT]
    scored.sort(key=lambda x: -x[1])
    return [e for e, _ in scored]


def _softmax_rank():
    """Regresión logística (softmax) sobre char n-gramas hasheados. Devuelve la fn de rank o None
    si numpy no está. Solo ilustrativo: se espera que NO supere al cosine determinista."""
    try:
        import numpy as np
    except ImportError:
        return None
    import zlib

    DIM = 4096

    def vec(q):
        v = np.zeros(DIM, dtype=np.float32)
        for g in _char_ngrams(q):
            v[zlib.crc32(g.encode()) % DIM] += 1.0
        n = v.sum()
        return v / n if n else v

    K = len(ENT)
    W = np.zeros((DIM, K), dtype=np.float32)
    b = np.zeros(K, dtype=np.float32)
    X = [vec(q) for q, _ in TRAIN]
    y = [ENT.index(e) for _, e in TRAIN]
    for _ in range(200):
        gW = np.zeros_like(W)
        gb = np.zeros_like(b)
        for xi, yi in zip(X, y):
            z = xi @ W + b
            z -= z.max()
            e = np.exp(z)
            p = e / e.sum()
            p[yi] -= 1.0
            gW += np.outer(xi, p)
            gb += p
        W -= 0.5 * (gW / len(X) + 1e-3 * W)
        b -= 0.5 * (gb / len(X))

    def rank(q):
        z = vec(q) @ W + b
        return [ENT[i] for i in np.argsort(-z)]

    return rank


def main():
    m = _make_store()

    gate_ok = sum(1 for q, g in TEST if _rank_gate(m, q)[0][:1] == [g])
    check("gate desambigua keys entity-scoped (10/10)", gate_ok == len(TEST), f"{gate_ok}/{len(TEST)}")

    fts_ok = sum(1 for q, g in TEST if _rank_fts(m, q)[:1] == [g])
    check("FTS bm25 + alias (10/10)", fts_ok == len(TEST), f"{fts_ok}/{len(TEST)}")

    cos_ok = sum(1 for q, g in TEST if _rank_cosine(q)[:1] == [g])
    check("cosine char-ngram SIN entrenar (10/10)", cos_ok == len(TEST), f"{cos_ok}/{len(TEST)}")

    lr = _softmax_rank()
    if lr is not None:
        lr_ok = sum(1 for q, g in TEST if lr(q)[:1] == [g])
        check("ML entrenado NO supera al cosine (overfit con poca data)",
              lr_ok < cos_ok, f"{lr_ok}/{len(TEST)} vs cosine {cos_ok}/{len(TEST)}")

    # ambigüedad: "caballo" no debe decidir; "libertador" debe marcar san_martin Y bolivar
    ents, tipo = _rank_gate(m, "caballo")
    check("gate abstiene en 'caballo' (NO_HIT)", tipo == "NO_HIT", tipo)
    top2 = _rank_cosine("color del caballo del libertador")[:2]
    check("cosine marca 'libertador' ambiguo (san_martin + bolivar)",
          set(top2) == {"caballo_san_martin", "caballo_bolivar"}, str(top2))

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
