#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hcma_recall.py — deterministic memory-first (hippocampus recall gate).

Decides whether a query is answered ONLY from HCMA memory (verified/canonical facts) without
calling the LLM. It is the defense against the "inject memory into the prompt and delegate to the
LLM" regression.

The LLM NEVER decides whether memory is used: the gate is deterministic and does not depend on the
corpus size nor the model.

Decision:
  - RECALL_PURO      -> the key covers the query and nothing is left over: answer by template,
                        without LLM.
  - HIT_CONTEXTUAL   -> the key matches but the query asks something more: render the fact and the
                        LLM answers below (advisory).
  - NO_HIT           -> continue the pipeline (cortex / LLM).

Rule (sets, independent of corpus size):
  Q = norm(query)   K = norm(key tokens)   V = norm(value)
  m         = |Q ∩ K|
  cob_key   = m / |K|
  residuo   = Q − (K ∪ V)
  HIT           ⇔ Q ≠ ∅ ∧ (cob_key = 1 if |K| ≤ 2 ; cob_key ≥ 2/3 if |K| ≥ 3)
  RECALL_PURO   ⇔ HIT ∧ residuo = ∅
  HIT_CONTEXTUAL⇔ HIT ∧ residuo ≠ ∅

The KEY qualifies; the VALUE does not (in recall the user asks about the key and does not know the
value). V only reduces the residue. The residue is the defense against weak overlap ("opinás", "el
perro de Juan" stay in the residue and do not cut).

Stdlib only. Does not import prototype.py (so as not to drag in skills/pint).
"""
import os
import sys
import unicodedata

_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)
from sqlite_memory import stem_token as _stem_token, word_tokens as _word_tokens  # noqa: E402  (función única gate/FTS + tokenización unicode)

# Stopwords ES+EN: articles/prepositions, interrogatives, possessives and ser/estar/tener/haber.
# Without accents (compared after _strip_accents).
_STOP = set("""
a an and at by for from in into is it of on or that the this to with two
de del la el los las un una unos unas y o en por para con al se es son como entre sobre su sus lo
que cual cuales quien quienes cuando donde cuanto cuanta cuantos cuantas
mi tu mis tus nuestro nuestra nuestros nuestras me te le les nos os
ser estar tener haber era fue fueron son esta estaba estan estas estaban tiene tienen hay habia
""".split())


<<<<<<< HEAD
def _strip_accents(s):
=======
def _quitar_acentos(s):
    """NFKD + quitar SOLO las marcas combinantes LATINAS (U+0300–U+036F). Preserva los scripts
    no-latinos: sus marcas (nukta/virama devanagari, harakat árabe, etc.) son fonéticamente
    relevantes y no deben destruirse."""
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    s = unicodedata.normalize("NFKD", str(s))
    return "".join(c for c in s if not (0x0300 <= ord(c) <= 0x036F))


def _stem(tok):
    """Light stem (ES/EN gender/plural). Delegates to sqlite_memory.stem_token: the gate and the
    FTS candidate generation MUST share one function (candidates ⊇ gate)."""
    return _stem_token(tok)


def _norm_tokens(text):
    """Normalized content tokens (lowercase, no accents, stemmed, no stopwords)."""
<<<<<<< HEAD
    t = _strip_accents(text).lower()
    return [_stem(x) for x in re.findall(r"[a-z0-9]+", t) if x not in _STOP]
=======
    t = _quitar_acentos(text).lower()
    return [_stem(x) for x in _word_tokens(t) if x not in _STOP]
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d


def _plain(v):
    if isinstance(v, (dict, list)):
        return " ".join(_flatten(v))
    return "" if v is None else str(v)


def _flatten(v):
    if isinstance(v, dict):
        for k, val in v.items():
            yield str(k)
            yield from _flatten(val)
    elif isinstance(v, list):
        for x in v:
            yield from _flatten(x)
    else:
        yield "" if v is None else str(v)


<<<<<<< HEAD
def _evaluate(cands, Q):
=======
def _sin_prefijo(key):
    """`u:<dueño>:perra:color` -> `perra:color` (misma regla que sqlite_memory.sin_prefijo)."""
    if isinstance(key, str) and key.startswith("u:"):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return partes[2]
    return key


def _buscar(memoria, metodo, q, top_k, usuario):
    """Llama memoria.buscar / buscar_claimed con ALCANCE. Si hay usuario y el backend no acepta
    `usuario` (p.ej. el prototipo en RAM), devuelve [] (fail-closed: sin alcance no se busca)."""
    fn = getattr(memoria, metodo, None)
    if fn is None:
        return []
    if usuario is None:
        return fn(q, top_k=top_k) or []
    try:
        return fn(q, top_k=top_k, usuario=usuario) or []
    except TypeError:
        return []


def _evaluar(cands, Q):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    """Applies the recall rule to a list of candidates. Returns (hits, relevant).

    The KEY qualifies; the VALUE does not (it only reduces residue and adds context in short
    queries). `hits` are solid key coverage (deterministic); `relevant` are facts that share
    content (context, not deterministic)."""
    hits = []
    relevant = []
    for c in cands:
        key = c.get("key") or ""
        # el prefijo de dueño (u:<dueño>:) no es contenido: no debe bajar la cobertura de la key
        K = set(_norm_tokens(_sin_prefijo(key)))
        V = set(_norm_tokens(_plain(c.get("value"))))
        if not K:
            continue
        m_key = len(Q & K)
        m_val = len(Q & V)
        cob_key = m_key / len(K) if K else 0.0
        # Relevance for context INJECTION (not for deterministic response):
        #   - KEY coverage >= 0.5 (half the concept), OR
        #   - VALUE match only in SHORT queries (|Q|<=2, specific lookup like a name).
        #     In long queries a loose token from the value is noise and is NOT injected.
        value_relevante = (len(Q) <= 2) and (m_val >= 1)
        if not (cob_key >= 0.5 or value_relevante):
            continue
        # DETERMINISTIC response: ONLY by KEY coverage. A VALUE match never answers
        # deterministically (it only adds context).
        es_hit = (cob_key >= 1.0) if len(K) <= 2 else (cob_key >= (2.0 / 3.0))
        residuo = Q - (K | V)
        entry = {"fact": c, "m": m_key, "m_val": m_val, "cob_key": cob_key,
                 "residuo": sorted(residuo), "K": sorted(K), "version": c.get("version", 0)}
        relevant.append(entry)
        if es_hit:
            hits.append(entry)
    return hits, relevant


def _desempate(items):
    items.sort(key=lambda h: (-h["m"], -h["cob_key"], -h["version"], h["fact"]["key"]))
    return items[0]


<<<<<<< HEAD
def resolve(query, memory, top_k=5):
=======
def resolver(query, memoria, top_k=5, usuario=None):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    """Returns a Decision {tipo, hechos, evidencia, tier} for `query` against memory.

    `tier` ∈ {"verified", "claimed", None}: verified answers deterministically/canonical context;
    claimed answers ATTRIBUTED (not deterministic, without feeding calculator/skills).
    `memoria` must expose `.search(query, top_k=...)` and, optionally, `.search_claimed(...)`."""
    q = (query or "").strip()
    Q = set(_norm_tokens(q))
    if not q or not Q:
        return {"tipo": "NO_HIT", "hechos": [], "tier": None,
                "evidencia": {"Q": sorted(Q), "nota": "query vacía o solo stopwords"}}
    try:
<<<<<<< HEAD
        cands = memory.search(q, top_k=top_k) or []
=======
        cands = _buscar(memoria, "buscar", q, top_k, usuario)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    except Exception:
        cands = []

    hits, relevant = _evaluate(cands, Q)

    # 1) verified HIT wins over everything (verified > claimed).
    if hits:
        best = _desempate(hits)
        kind = "RECALL_PURO" if not best["residuo"] else "HIT_CONTEXTUAL"
        return {"tipo": kind, "hechos": [best["fact"]], "tier": "verified",
                "evidencia": {"Q": sorted(Q), "K": best["K"], "m": best["m"],
                              "cob_key": round(best["cob_key"], 4), "residuo": best["residuo"]}}

    # 2) claimed HIT (attributed, not deterministic): a claim with solid key coverage beats a
    #    verified that is only weak noise (e.g. 'color de mi auto' must not fall into
    #    'perra:color').
    try:
<<<<<<< HEAD
        cands_c = memory.search_claimed(q, top_k=top_k) or []
=======
        cands_c = _buscar(memoria, "buscar_claimed", q, top_k, usuario)
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    except Exception:
        cands_c = []
    hits_c, relevant_c = _evaluate(cands_c, Q)

    if hits_c:
        best = _desempate(hits_c)
        kind = "HIT_CLAIMED" if not best["residuo"] else "HIT_CONTEXTUAL"
        return {"tipo": kind, "hechos": [best["fact"]], "tier": "claimed",
                "evidencia": {"Q": sorted(Q), "K": best["K"], "m": best["m"],
                              "cob_key": round(best["cob_key"], 4), "residuo": best["residuo"]}}

    # 3) context: verified first, then claimed.
    if relevant:
        relevant.sort(key=lambda h: (-(h["m"] + h["m_val"]), -h["cob_key"], -h["version"], h["fact"]["key"]))
        return {"tipo": "NO_HIT", "hechos": [h["fact"] for h in relevant], "tier": "verified",
                "evidencia": {"Q": sorted(Q), "relevantes": len(relevant)}}

    if relevant_c:
        relevant_c.sort(key=lambda h: (-(h["m"] + h["m_val"]), -h["cob_key"], -h["version"], h["fact"]["key"]))
        return {"tipo": "NO_HIT", "hechos": [h["fact"] for h in relevant_c], "tier": "claimed",
                "evidencia": {"Q": sorted(Q), "relevantes": len(relevant_c)}}

    return {"tipo": "NO_HIT", "hechos": [], "tier": None,
            "evidencia": {"Q": sorted(Q), "candidatos": [c["key"] for c in cands]}}


def render_recall(decision):
    """Template response for RECALL_PURO (deterministic, with provenance)."""
    parts = []
    for f in decision.get("hechos", []):
        val = _plain(f.get("value"))
        unit = f.get("unit") or ""
<<<<<<< HEAD
        parts.append(f"{f['key']} = {val}" + (f" {unit}" if unit else ""))
    base = "According to your memory (hippocampus, verified): " + "; ".join(parts)
    sources = sorted({f.get("fuente") for f in decision.get("hechos", []) if f.get("fuente")})
    if sources:
        base += " [source: " + ", ".join(sources) + "]"
=======
        partes.append(f"{_sin_prefijo(f['key'])} = {val}" + (f" {unit}" if unit else ""))
    base = "Según tu memoria (hipocampo, verificado): " + "; ".join(partes)
    fuentes = sorted({f.get("fuente") for f in decision.get("hechos", []) if f.get("fuente")})
    if fuentes:
        base += " [fuente: " + ", ".join(fuentes) + "]"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    return base


def autor_de(fact):
    """Autor de un claim: meta.usuario (o None)."""
    meta = fact.get("meta") or {}
    return meta.get("usuario") if isinstance(meta, dict) else None


def es_propio(fact, usuario):
    """¿El hecho es del usuario actual? Privado => siempre propio (el alcance ya lo filtró).

    Un claim SIN autor (meta.usuario ausente) NO es propio de nadie: no se rinde "Me dijiste" a
    cualquiera."""
    if _sin_prefijo(fact.get("key") or "") != (fact.get("key") or ""):
        return True
    a = autor_de(fact)
    return a is not None and usuario is not None and a == usuario


def render_claimed(decision, usuario=None):
    """Template response for HIT_CLAIMED (ATTRIBUTED, not deterministic): the fact comes from the
<<<<<<< HEAD
    chat unverified and remains pending human validation (promotion)."""
    parts = []
    for f in decision.get("hechos", []):
        val = _plain(f.get("value"))
        unit = f.get("unit") or ""
        parts.append(f"{f['key']} = {val}" + (f" {unit}" if unit else ""))
    base = "You told me (not yet verified): " + "; ".join(parts)
    sources = sorted({f.get("fuente") for f in decision.get("hechos", []) if f.get("fuente")})
    if sources:
        base += " [source: " + ", ".join(sources) + "]"
    base += " (claim: human validation is pending)"
=======
    chat unverified and remains pending human validation (promotion).

    Atribución: 'Me dijiste' SOLO para lo propio; lo público de otro usuario se cita 'Según <autor>'."""
    propios, ajenos = [], {}
    for f in decision.get("hechos", []):
        val = _plain(f.get("value"))
        unit = f.get("unit") or ""
        txt = f"{_sin_prefijo(f['key'])} = {val}" + (f" {unit}" if unit else "")
        if es_propio(f, usuario):
            propios.append(txt)
        else:
            ajenos.setdefault(autor_de(f), []).append(txt)
    trozos = []
    if propios:
        trozos.append("Me dijiste (aún sin verificar): " + "; ".join(propios))
    for autor, items in ajenos.items():
        label = autor if autor else "un usuario"
        trozos.append("Según %s (aún sin verificar): %s" % (label, "; ".join(items)))
    base = " · ".join(trozos)
    fuentes = sorted({f.get("fuente") for f in decision.get("hechos", []) if f.get("fuente")})
    if fuentes:
        base += " [fuente: " + ", ".join(fuentes) + "]"
    base += " (claim: queda pendiente de validación humana)"
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    return base


if __name__ == "__main__":
    # offline smoke test (no DB)
    print(_norm_tokens("de qué color era mi perra"))
    print(_norm_tokens("color_perro"))
    print(_norm_tokens("gris"))
    print("module OK")
