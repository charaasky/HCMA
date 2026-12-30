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
  - HIT_CLAIMED      -> a claim with solid key coverage: ATTRIBUTED answer, not deterministic.
  - STORE_UNAVAILABLE-> the store read failed (MemoryReadError): fail-closed, the caller MUST NOT
                        answer (neither by template nor by LLM). Named distinctly from safe-mode's
                        DEGRADED (NORMAL/DEGRADED/FROZEN), which is an unrelated readiness state.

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
import unicodedata

from .sqlite_memory import stem_token as _stem_token, word_tokens as _word_tokens  # noqa: E402  (función única gate/FTS + tokenización unicode)
from .sqlite_memory import MemoryReadError  # noqa: E402  (fail-closed del gate: store roto != NO_HIT)

# Stopwords ES+EN: articles/prepositions, interrogatives, possessives and ser/estar/tener/haber.
# Without accents (compared after _strip_accents).
_STOP = set("""
a an and at by for from in into is it of on or that the this to with two
de del la el los las un una unos unas y o en por para con al se es son como entre sobre su sus lo
que cual cuales quien quienes cuando donde cuanto cuanta cuantos cuantas
mi tu mis tus nuestro nuestra nuestros nuestras me te le les nos os
ser estar tener haber era fue fueron son esta estaba estan estas estaban tiene tienen hay habia
""".split())


def _strip_accents(s):
    s = unicodedata.normalize("NFKD", str(s))
    return "".join(c for c in s if not (0x0300 <= ord(c) <= 0x036F))


def _stem(tok):
    """Light stem (ES/EN gender/plural). Delegates to sqlite_memory.stem_token: the gate and the
    FTS candidate generation MUST share one function (candidates ⊇ gate)."""
    return _stem_token(tok)


def _norm_tokens(text):
    """Normalized content tokens (lowercase, no accents, stemmed, no stopwords)."""
    t = _strip_accents(text).lower()
    return [_stem(x) for x in _word_tokens(t) if x not in _STOP]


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


def _strip_private_prefix(key):
    """`u:<dueño>:perra:color` -> `perra:color` (misma regla que sqlite_memory.sin_prefijo)."""
    if isinstance(key, str) and key.startswith("u:"):
        partes = key.split(":", 2)
        if len(partes) == 3:
            return partes[2]
    return key


def _search(memory, method, q, top_k, user, strict=False):
    """Calls memory.search / search_claimed with SCOPE. If there is a `usuario` and the backend
    does not accept `usuario` (e.g. the RAM prototype), returns [] (fail-closed: no scope, no
    search).

    `strict=True` => a store READ failure raises `MemoryReadError` (fail-closed for the gate); a
    backend that lacks `usuario`/`strict` also raises (no scope => no search). `strict=False` keeps
    the advisory fail-open behavior."""
    fn = getattr(memory, method, None)
    if fn is None:
        # `search_claimed` es OPCIONAL (backend RAM no lo implementa): no es corrupción de store,
        # solo no hay candidatos claimed. `strict` no cambia esto.
        return []
    kwargs = {"top_k": top_k}
    if user is not None:
        kwargs["usuario"] = user
    if strict:
        kwargs["strict"] = True
    try:
        return fn(q, **kwargs) or []
    except MemoryReadError:
        raise
    except TypeError as e:
        # (#229) solo el TypeError de "unexpected keyword argument" es un fallo de FIRMA de kwarg
        # (backend RAM sin usuario/strict). Un TypeError interno del store (p.ej. SQLite) se propaga:
        # no debe degradar en silencio a [] (NO_HIT).
        if "unexpected keyword" not in str(e):
            raise
        # Backend que no acepta `usuario`/`strict` (RAM prototype): no es un store corrupto, solo
        # no tiene ese kwarg. Sin `usuario` no hay scope => no search (fail-closed, como antes).
        # Si solo falta `strict`, reintenta sin él (el backend simple no tiene store persistente).
        if strict and "usuario" not in kwargs:
            try:
                return fn(q, top_k=top_k) or []
            except MemoryReadError:
                raise
        return []


def _evaluate(cands, Q):
    """Applies the recall rule to a list of candidates. Returns (hits, relevant).

    The KEY qualifies; the VALUE does not (it only reduces residue and adds context in short
    queries). `hits` are solid key coverage (deterministic); `relevant` are facts that share
    content (context, not deterministic)."""
    hits = []
    relevant = []
    for c in cands:
        key = c.get("key") or ""
        # el prefijo de dueño (u:<dueño>:) no es contenido: no debe bajar la cobertura de la key
        K = set(_norm_tokens(_strip_private_prefix(key)))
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


def _rank(items):
    """Ordena determinista de hits de cobertura plena. NO elige uno solo: el llamador decide
    si devuelve todos (anti-ambigüedad H3) o un subconjunto (RECALL_PURO vs HIT_CONTEXTUAL)."""
    items.sort(key=lambda h: (-h["m"], -h["cob_key"], -h["version"], h["fact"]["key"]))
    return items


import functools as _user_compat_functools


def _accept_legacy_user_keyword(function):
    """Keep accepting the historical usuario keyword at the Python boundary."""
    @_user_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "usuario" in kwargs:
            if "user" in kwargs:
                raise TypeError(f"{function.__name__} received both usuario and user")
            kwargs["user"] = kwargs.pop("usuario")
        return function(*args, **kwargs)
    return wrapper


def _is_priv_key(key):
    return _strip_private_prefix(key or "") != (key or "")


def _fact_sig(f):
    return (_strip_private_prefix(f.get("key") or ""), _plain(f.get("value")), f.get("unit") or "")


def _dedupe_scoped_items(items, get_fact=lambda x: x):
    """Collapse redundant public duplicates when a private fact for the same visible key has the
    exact same rendered value and unit (#294). Distinct keys (e.g. `perra:color` vs `color:perra`)
    and private-vs-public value conflicts are preserved."""
    if not items:
        return []
    priv_sigs = {_fact_sig(get_fact(it)) for it in items if _is_priv_key(get_fact(it).get("key"))}
    if not priv_sigs:
        return list(items)
    out = []
    seen_priv = set()
    for it in items:
        f = get_fact(it)
        sig = _fact_sig(f)
        if _is_priv_key(f.get("key")):
            if sig in seen_priv:
                continue
            seen_priv.add(sig)
            out.append(it)
        elif sig in priv_sigs:
            continue
        else:
            out.append(it)
    return out


def _colliding_visible_keys(facts):
    by_vk = {}
    for f in facts or []:
        vk, val, unit = _fact_sig(f)
        by_vk.setdefault(vk, set()).add((val, unit))
    return {vk for vk, vals in by_vk.items() if len(vals) > 1}


def _display_key(f, colliding):
    vk = _strip_private_prefix(f.get("key") or "")
    if vk in colliding:
        scope = "private" if _is_priv_key(f.get("key")) else "public"
        return f"{vk} [scope: {scope}]"
    return vk


@_accept_legacy_user_keyword
def resolve(query, memory, top_k=5, user=None):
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
        cands = _search(memory, "search", q, top_k, user, strict=True)
    except MemoryReadError as e:
        return {"tipo": "STORE_UNAVAILABLE", "hechos": [], "tier": None,
                "evidencia": {"Q": sorted(Q), "error": str(e)}}

    hits, relevant = _evaluate(cands, Q)

    # 1) verified HIT wins over everything (verified > claimed).
    if hits:
        # H3 (anti-ambigüedad): varios hechos con cobertura plena de la key NO se resuelven
        # eligiendo uno en silencio; se devuelven TODOS (orden determinista). RECALL_PURO sólo si
        # TODOS los hits (hechos, no alias) no dejan residuo; si ALGUNO deja residuo, es
        # HIT_CONTEXTUAL (el LLM responde, advisory). Las aristas alias:* son metadata de
        # indirección, no hechos que respondan: no participan de la decisión.
        facts = [h for h in hits
                 if not _strip_private_prefix(h["fact"].get("key") or "").startswith("alias:")]
        base = facts or hits
        puros = [h for h in base if not h["residuo"]]
        all_puros = len(puros) == len(base)
        chosen = _dedupe_scoped_items(_rank(base), get_fact=lambda h: h["fact"])
        kind = "RECALL_PURO" if all_puros else "HIT_CONTEXTUAL"
        ev = {"Q": sorted(Q), "K": chosen[0]["K"], "m": chosen[0]["m"],
              "cob_key": round(chosen[0]["cob_key"], 4), "residuo": chosen[0]["residuo"],
              "hits": len(chosen), "ambiguo": len(chosen) > 1}
        if len(chosen) > 1:
            ev["hechos_plenos"] = [h["fact"]["key"] for h in chosen]
        return {"tipo": kind, "hechos": [h["fact"] for h in chosen], "tier": "verified",
                "evidencia": ev}

    # 2) claimed HIT (attributed, not deterministic): a claim with solid key coverage beats a
    #    verified that is only weak noise (e.g. 'color de mi auto' must not fall into
    #    'perra:color').
    try:
        cands_c = _search(memory, "search_claimed", q, top_k, user, strict=True)
    except MemoryReadError as e:
        return {"tipo": "STORE_UNAVAILABLE", "hechos": [], "tier": None,
                "evidencia": {"Q": sorted(Q), "error": str(e)}}
    hits_c, relevant_c = _evaluate(cands_c, Q)

    if hits_c:
        facts_c = [h for h in hits_c
                   if not _strip_private_prefix(h["fact"].get("key") or "").startswith("alias:")]
        base_c = facts_c or hits_c
        puros_c = [h for h in base_c if not h["residuo"]]
        all_puros_c = len(puros_c) == len(base_c)
        chosen_c = _dedupe_scoped_items(_rank(base_c), get_fact=lambda h: h["fact"])
        kind = "HIT_CLAIMED" if all_puros_c else "HIT_CONTEXTUAL"
        ev = {"Q": sorted(Q), "K": chosen_c[0]["K"], "m": chosen_c[0]["m"],
              "cob_key": round(chosen_c[0]["cob_key"], 4), "residuo": chosen_c[0]["residuo"],
              "hits": len(chosen_c), "ambiguo": len(chosen_c) > 1}
        if len(chosen_c) > 1:
            ev["hechos_plenos"] = [h["fact"]["key"] for h in chosen_c]
        return {"tipo": kind, "hechos": [h["fact"] for h in chosen_c], "tier": "claimed",
                "evidencia": ev}

    # 3) context: verified first, then claimed.
    if relevant:
        relevant.sort(key=lambda h: (-(h["m"] + h["m_val"]), -h["cob_key"], -h["version"], h["fact"]["key"]))
        dedup_rel = _dedupe_scoped_items([h["fact"] for h in relevant])
        return {"tipo": "NO_HIT", "hechos": dedup_rel, "tier": "verified",
                "evidencia": {"Q": sorted(Q), "relevantes": len(dedup_rel)}}

    if relevant_c:
        relevant_c.sort(key=lambda h: (-(h["m"] + h["m_val"]), -h["cob_key"], -h["version"], h["fact"]["key"]))
        dedup_rel_c = _dedupe_scoped_items([h["fact"] for h in relevant_c])
        return {"tipo": "NO_HIT", "hechos": dedup_rel_c, "tier": "claimed",
                "evidencia": {"Q": sorted(Q), "relevantes": len(dedup_rel_c)}}

    return {"tipo": "NO_HIT", "hechos": [], "tier": None,
            "evidencia": {"Q": sorted(Q), "candidatos": [c["key"] for c in cands]}}


def render_recall(decision):
    """Template response for RECALL_PURO (deterministic, with provenance)."""
    hechos = _dedupe_scoped_items(decision.get("hechos", []))
    colliding = _colliding_visible_keys(hechos)
    parts = []
    for f in hechos:
        val = _plain(f.get("value"))
        unit = f.get("unit") or ""
        parts.append(f"{_display_key(f, colliding)} = {val}" + (f" {unit}" if unit else ""))
    base = "According to your memory (hippocampus, verified): " + "; ".join(parts)
    sources = sorted({f.get("fuente") for f in hechos if f.get("fuente")})
    if sources:
        base += " [source: " + ", ".join(sources) + "]"
    return base


def author_of(fact):
    """Autor de un claim: meta.usuario (o None)."""
    meta = fact.get("meta") or {}
    return meta.get("usuario") if isinstance(meta, dict) else None


@_accept_legacy_user_keyword
def is_own_fact(fact, user):
    """¿El hecho es del usuario actual? Privado => siempre propio (el alcance ya lo filtró).

    Un claim SIN autor (meta.usuario ausente) NO es propio de nadie: no se rinde "Me dijiste" a
    cualquiera."""
    if _strip_private_prefix(fact.get("key") or "") != (fact.get("key") or ""):
        return True
    a = author_of(fact)
    return a is not None and user is not None and a == user


@_accept_legacy_user_keyword
def render_claimed(decision, user=None):
    """Template response for HIT_CLAIMED (ATTRIBUTED, not deterministic): the fact comes from the
    chat unverified and remains pending human validation (promotion).

    Atribución: 'Me dijiste' SOLO para lo propio; lo público de otro usuario se cita 'Según <autor>'."""
    hechos = _dedupe_scoped_items(decision.get("hechos", []))
    colliding = _colliding_visible_keys(hechos)
    propios, ajenos = [], {}
    for f in hechos:
        val = _plain(f.get("value"))
        unit = f.get("unit") or ""
        txt = f"{_display_key(f, colliding)} = {val}" + (f" {unit}" if unit else "")
        if is_own_fact(f, user):
            propios.append(txt)
        else:
            ajenos.setdefault(author_of(f), []).append(txt)
    trozos = []
    if propios:
        trozos.append("You told me (not yet verified): " + "; ".join(propios))
    for author, items in ajenos.items():
        label = author if author else "a user"
        trozos.append("According to %s (not yet verified): %s" % (label, "; ".join(items)))
    base = " · ".join(trozos)
    sources = sorted({f.get("fuente") for f in hechos if f.get("fuente")})
    if sources:
        base += " [source: " + ", ".join(sources) + "]"
    base += " (claim: human validation is pending)"
    return base


# Historical helper names remain available.
_sin_prefijo = _strip_private_prefix
_legacy_sin_prefijo = _sin_prefijo
autor_de = author_of
legacy_autor_de = autor_de
es_propio = is_own_fact
legacy_es_propio = es_propio


if __name__ == "__main__":
    # offline smoke test (no DB)
    print(_norm_tokens("de qué color era mi perra"))
    print(_norm_tokens("color_perro"))
    print(_norm_tokens("gris"))
    print("module OK")
