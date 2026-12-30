#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""memory_context.py — retrieves CURRENT facts from HCMA memory to inject them into the chat.

READ-ONLY retrieval (FTS5, only `authority=1` = current/canonical version) and formatting with
PROVENANCE (source) so the user sees where each datum came from, not an opaque answer.

Does NOT write the store (opens with read_only=True; the monitor is the single writer).
"""
import json
import os
import re
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

MEMORY_DB = os.environ.get("HCMA_DASH_MEMORY_DB", "")

# ── Prefijo estable (KV-cache / prompt caching) ───────────────────────────────
# La cabeza del system[0] debe ser BYTE-ESTABLE entre turnos: reglas fijas que no varían por
# turno (privacy guard + regla de conocimiento general + reglas de grounding/formato). Todo lo
# volátil (attachment, mcp, chunks, semantic, skill) va SIEMPRE al final, y los hechos de memoria
# se ordenan determinísticamente (sort_facts), para que el prefijo de KV-cache se reutilice.
STABLE_HEAD = (
    "You are HCMA's assistant with read access to the user's private HCMA memory. Relevant "
    "facts (with provenance) are provided below when available.\n"
    "\n"
    "Anti-hallucination rules (fixed):\n"
    "(1) Use the EXACT terms in the facts, including names, nicknames and values; do not "
    "correct, translate or change their spelling.\n"
    "(2) Do not add personal information absent from the provided facts.\n"
    "(3) If the request asks for something not listed, say you do not know rather than "
    "inventing it.\n"
    "\n"
    "For personal information about the user (such as family or pets) that is not in the "
    "provided facts, say you do not know; do not guess or mention other personal information "
    "from the conversation. For general-knowledge questions or questions about yourself, answer "
    "normally and clarify at the end that the answer is general knowledge not verified against "
    "the user's HCMA memory."
)

# Separador fijo entre la cabeza estable y el bloque de memoria/contexto (se une con \n\n).
MEMORY_SEPARATOR = "--- CONTEXT ---"


def stable_head():
    """Byte-stable head of the injected system message (constant, no per-turn variation)."""
    return STABLE_HEAD


def sort_facts(facts):
    """Deterministic ordering of facts by (key, version).

    FTS5 returns facts ordered by bm25 score, which is NOT stable across turns (and can change
    with corpus size). Sorting by (key, version) makes the injected memory block byte-stable when
    the underlying facts do not change, so the KV-cache prefix is reusable.
    """
    if not facts:
        return []
    return sorted(facts, key=lambda f: (str(f.get("key") or ""), f.get("version") or 0))


def _mem_error(exc):
    """Log a memory access failure (open/search) so it is NOT silently confused with
    "no relevant facts in memory". Always prints to stderr (journal); also registers in the
    error ledger if configured. Fail-open: observing must never break the observed.
    """
    try:
        import traceback
        print("[memory_context] ERROR: memory-first STORE_UNAVAILABLE (open/search failed): %r\n%s"
              % (exc, traceback.format_exc()), file=sys.stderr)
    except Exception:
        pass
    try:
        import observabilidad
        observabilidad.register_error("memory_context", exc, "memory-first degraded (open/search)")
    except Exception:
        pass


def retrieve(query, top_k=5):
    """Returns [{key, value, unit, fuente, score}] of current facts that match `query`.

    If no memory is configured or there is no match, returns []."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not query:
        return []
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return []
    try:
        return m.search(query, top_k=top_k)
    except Exception as e:
        _mem_error(e)
        return []
    finally:
        m.close()


def _val(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


def _alcance(f):
    k = f.get("key") or ""
    return "privado" if k.casefold().startswith("u:") else "publico"


def _fact_author(f):
    meta = f.get("meta") or {}
    return meta.get("usuario") if isinstance(meta, dict) else None


def _visible_key(k):
    import sqlite_memory as SM
    return SM.strip_private_prefix(k or "")


def _fact_sig(f):
    return (_visible_key(f.get("key") or ""), _val(f.get("value")), f.get("unit") or "")


def dedupe_scoped_facts(facts):
    """Collapse redundant public duplicates when a private fact (`u:<owner>:<key>`) with the exact
    same visible key, value, and unit is present (#294). Value conflicts between private and public
    scopes are preserved so they are never hidden silently."""
    if not facts:
        return []
    priv_sigs = {_fact_sig(f) for f in facts if _alcance(f) == "privado"}
    if not priv_sigs:
        return list(facts)
    out = []
    seen_priv = set()
    for f in facts:
        sig = _fact_sig(f)
        if _alcance(f) == "privado":
            if sig in seen_priv:
                continue
            seen_priv.add(sig)
            out.append(f)
        elif sig in priv_sigs:
            continue
        else:
            out.append(f)
    return out


def _colliding_vkeys(facts):
    by_vk = {}
    for f in facts or []:
        vk, val, unit = _fact_sig(f)
        by_vk.setdefault(vk, set()).add((val, unit))
    return {vk for vk, vals in by_vk.items() if len(vals) > 1}


def _scoped_key_label(f, colliding):
    vk = _visible_key(f.get("key") or "")
    if vk in colliding:
        scope = "private" if _alcance(f) == "privado" else "public"
        return "%s [scope: %s]" % (vk, scope)
    return vk


def _is_secret_fact(f):
    return str(((f or {}).get("meta") or {}).get("sens") or "").lower() == "secret"


def facts_payload(facts, redact_secret=False):
    """Shape for showing provenance to the user: {key, value, unit, fuente, score, alcance, autor}.
    La key se muestra SIN el prefijo de dueño (u:<dueño>:); el alcance va aparte."""
    clean = dedupe_scoped_facts(facts)
    return [{"key": _visible_key(f["key"]),
             "value": "[REDACTED]" if (redact_secret and _is_secret_fact(f)) else _val(f.get("value")),
             "unit": f.get("unit") or "",
             "fuente": f.get("fuente") or "", "score": f.get("score"),
             "alcance": _alcance(f), "autor": _fact_author(f)} for f in clean]


def context_block(facts):
    """Text block to inject into the LLM (with provenance).

    Goes as a SYSTEM message. The header is deliberately DIRECT: without it, aligned models respond
    "I don't have access to personal information" and ignore the facts, even though they are in the
    prompt. It clarifies these are the user's own data (not third parties') to avoid triggering
    refusals."""
    clean = dedupe_scoped_facts(sort_facts(facts))
    if not clean:
        return ""
    colliding = _colliding_vkeys(clean)
    lines = [
        "These are VERIFIED facts the user already shared and stored in their HCMA memory. "
        "They are the user's own data, not private information about third parties. "
        "Use them to answer directly.",
        "",
        "Current facts (with provenance):",
    ]
    for f in clean:
        unit = (" " + f["unit"]) if f.get("unit") else ""
        lines.append("- %s = %s%s [source: %s]" % (
            _scoped_key_label(f, colliding), _val(f.get("value")),
            unit if colliding else "", f.get("fuente") or "?"))
    return "\n".join(lines)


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


@_accept_legacy_user_keyword
def claimed_block(facts, user=None):
    """Context block to inject CLAIMED (unverified) facts into the advisory LLM.

    Unlike `context_block`, it makes clear these are the user's unvalidated CLAIMS (tier=claimed), so
    the model does not treat them as canon nor propagate them as verified."""
    clean = dedupe_scoped_facts(sort_facts(facts))
    if not clean:
        return ""
    colliding = _colliding_vkeys(clean)
    lines = [
        "The user shared the following facts, but they are NOT YET verified in HCMA memory. "
        "They are claims pending human validation, not canonical data. You may use them as "
        "context while making their unverified status clear.",
        "",
        "User claims (unverified):",
    ]
    for f in clean:
        author = _fact_author(f)
        ajeno = (_alcance(f) == "publico" and user and author and author != user)
        lines.append("- %s = %s [source: %s%s]" % (
            _scoped_key_label(f, colliding), _val(f.get("value")), f.get("fuente") or "?",
            (" · said by %s, NOT the current user" % author) if ajeno else ""))
    return "\n".join(lines)


def no_memory_block():
    """System message for when there are NO relevant facts in memory (general question).

    The privacy guard + general-knowledge rule now live in `STABLE_HEAD` (byte-stable), so this
    block is only the 'no facts' marker; it must not repeat the full rules (avoid duplicated,
    drifting guidance)."""
    return "No personal facts about the user are available in memory for this request."


# ── Recuperación semántica OPCIONAL para NO_HIT (módulo B) ───────────────────
# Off por defecto. Solo se activa cuando el gate léxico no encontró nada (NO_HIT sin hechos);
# ofrece hechos authority=1 semánticamente cercanos como contexto ADVISORY (nunca RECALL_PURO).
_DENSE_SOCK = os.environ.get("HCMA_DENSE_SOCK", "/run/hcma-dense/dense.sock")


def semantic_block(facts):
    """Context block for SEMANTIC retrieval (NO_HIT): facts selected by embedding similarity, NOT
    by lexical coverage. Advisory, attributed, explicitly not a guaranteed answer."""
    clean = dedupe_scoped_facts(sort_facts(facts))
    if not clean:
        return ""
    colliding = _colliding_vkeys(clean)
    lines = [
        "The request did not lexically match any stored fact, but the following facts are "
        "SEMANTICALLY similar. They may or may not be what the user asked. Use them only if "
        "clearly relevant; otherwise say you do not know. They are verified user data (with "
        "provenance), not a guaranteed answer.",
        "",
        "Semantically-close facts (advisory, not a lexical match):",
    ]
    for f in clean:
        lines.append("- %s = %s [source: %s]" % (_scoped_key_label(f, colliding), _val(f.get("value")),
                                                 f.get("fuente") or "?"))
    return "\n".join(lines)


def _dense_remote(query, top_k, user):
    """Llama al servicio dense (proceso aparte, en .venv-semantic) por Unix socket + SO_PEERCRED.
    Devuelve hechos o [] si el servicio no responde (el gateway degrada a sparse). El `usuario` ya
    viene autenticado por el dashboard; el servicio solo lo acepta del UID del gateway."""
    import socket
    try:
        import monitor_ipc as IPC
    except Exception:
        return []
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5.0)
    try:
        s.connect(_DENSE_SOCK)
        IPC.send_frame(s, {"query": query, "top_k": top_k, "usuario": user})
        resp = IPC.receive_frame(s)
        return resp.get("facts", []) if isinstance(resp, dict) else []
    except Exception:
        return []
    finally:
        s.close()


def _dense_rerank(query, candidates, top_k, user):
    """Pide el RERANK cross-encoder al servicio dense sobre `candidates` (unión). Degrada a [] si
    el servicio no responde o el reranker no está disponible (el caller cae a hybrid/sparse)."""
    import socket
    try:
        import monitor_ipc as IPC
    except Exception:
        return []
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(_DENSE_SOCK)
        IPC.send_frame(s, {"op": "rerank", "query": query, "candidates": candidates,
                           "top_k": top_k})
        resp = IPC.receive_frame(s)
        return resp.get("facts", []) if isinstance(resp, dict) else []
    except Exception:
        return []
    finally:
        s.close()


def _union_facts(rankings):
    """Unión de listas de hechos (dedup por key, preservando orden de aparición)."""
    out = []
    seen = set()
    for ranking in (rankings or []):
        for f in (ranking or []):
            key = f.get("key") if isinstance(f, dict) else None
            if key is None or key in seen:
                continue
            seen.add(key)
            out.append(f)
    return out


def _rrf_facts(rankings, top_k, k=60):
    """Reciprocal-rank fusion de listas de hechos (sparse + dense)."""
    scores = {}
    by_key = {}
    for ranking in rankings:
        for rank, f in enumerate(ranking):
            key = f["key"]
            by_key.setdefault(key, f)
            scores[key] = scores.get(key, 0.0) + 1.0 / (k + rank + 1)
    order = sorted(scores, key=lambda kk: -scores[kk])
    return [by_key[kk] for kk in order[:top_k]]


def _char_ngrams(s, ns=(2, 3, 4)):
    """n-gramas de CARACTERES Unicode (por code points).

    A diferencia de un n-grama ASCII (que borra lo no-latino con encode('ascii','ignore')), esto
    cubre scripts no-latinos (cirílico, árabe, CJK, devanagari, griego) y NO necesita segmentación
    de palabras: los n-gramas de caracteres funcionan sobre la cadena cruda."""
    s = str(s or "")
    out = set()
    for k in ns:
        for i in range(len(s) - k + 1):
            out.add(s[i:i + k])
    return out


def _cosine(a, b):
    if not a or not b:
        return 0.0
    return len(a & b) / ((len(a) ** 0.5) * (len(b) ** 0.5))


_char_lock = threading.Lock()
_char_cache = {}       # user -> {"db": str, "seq": int, "entries": [(ngrams, fact), ...]}
_char_order = []       # LRU de usuarios (acotado)
_MAX_CHAR_CACHE = 16


def _char_key(db_path):
    """Clave normalizada del store para el cache (None si no es cacheable: sin ruta o :memory:)."""
    if not db_path or db_path == ":memory:":
        return None
    return os.path.abspath(db_path)


def _char_seq(m):
    """Firma barata del store (MAX(seq) de facts_log) para invalidar el cache del modo 'char'.
    Devuelve None si no se puede leer (no cachear ante un fallo de lectura)."""
    try:
        return m.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
    except Exception:
        return None


def _char_touch(user):
    """Marca `user` como recién usado (LRU) y acota el cache. Se llama bajo `_char_lock`."""
    if user in _char_order:
        _char_order.remove(user)
    _char_order.append(user)
    while len(_char_order) > _MAX_CHAR_CACHE:
        old = _char_order.pop(0)
        _char_cache.pop(old, None)


@_accept_legacy_user_keyword
def _char_rank(m, query, top_k, user):
    """Ranking por n-gramas de caracteres sobre los hechos VIGENTES con scope (cero dependencias).

    O(N) por llamada: cachea los n-gramas PRECOMPUTADOS `(ngrams, fact)` por
    (db normalizada, MAX(seq) de facts_log, user), de modo que una query no re-escanea el store
    ni recomputa `_char_ngrams()` si no hubo escrituras (mismo watermark que `_memory_soc` y el
    servicio dense, #254). No cachea con DB `:memory:` ni si MAX(seq) no se puede leer. Cache
    acotado (LRU) para no crecer con usuarios."""
    db_key = _char_key(MEMORY_DB or "")
    seq = _char_seq(m)
    cacheable = db_key is not None and seq is not None
    entries = None
    if cacheable:
        with _char_lock:
            c = _char_cache.get(user)
            if c is not None and c["db"] == db_key and c["seq"] == seq:
                entries = c["entries"]
                _char_touch(user)
    if entries is None:
        visible = m.all_current_scoped(usuario=user) or []
        built = []
        for f in visible:
            key = f.get("key", "")
            if isinstance(key, str) and key.startswith("u:"):
                key = key.split(":", 2)[-1]
            text = key + " " + str(f.get("value", ""))
            built.append((_char_ngrams(text), f))  # n-gramas PRECOMPUTADOS
        if cacheable:
            with _char_lock:
                # doble chequeo: otra request pudo construir el mismo (db, seq, user) mientras tanto
                c2 = _char_cache.get(user)
                if c2 is not None and c2["db"] == db_key and c2["seq"] == seq:
                    entries = c2["entries"]
                else:
                    entries = built
                    _char_cache[user] = {"db": db_key, "seq": seq, "entries": built}
                _char_touch(user)
        else:
            entries = built
    qg = _char_ngrams(query)
    scored = [(_cosine(qg, ng), f) for ng, f in entries]
    scored.sort(key=lambda x: -x[0])
    return [f for _, f in scored[:top_k]]


@_accept_legacy_user_keyword
def retrieve_semantic(query, top_k=5, user=None, modo="off"):
    """Recuperación semántica opcional para NO_HIT. Devuelve hechos vigentes (authority=1).

    modo: 'off' (default) -> []; 'sparse' -> FTS5 bm25 (cero deps, scope-aware); 'char' ->
    n-gramas de caracteres Unicode (cero deps, robusto a erratas/dislexia y a scripts no-latinos);
    'hybrid' -> sparse (local) + dense (servicio aparte, MiniLM multilingüe, RRF). 'hybrid+rerank' ->
    unión sparse+dense re-ordenada por un cross-encoder (mmarco, opt-in de PRECISIÓN: útil para facts
    CORTOS, ~13 ms/par). Para textos largos (turnos de conversación) el cross-encoder re-ordena mal;
    ahí se recomienda 'hybrid' (RRF). Ambos modos 'hybrid*' degradan a 'sparse' si el servicio dense
    no está disponible."""
    modo = (modo or "off").lower()
    if modo == "off" or not query:
        return []
    if not MEMORY_DB or not os.path.exists(MEMORY_DB):
        return []
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return []
    try:
        if modo == "char":
            return _char_rank(m, query, top_k, user)
        sparse = m.search(query, top_k=top_k, usuario=user) or []
        if modo == "sparse":
            return sparse
        if modo == "hybrid":
            dense = _dense_remote(query, top_k, user)
            if not dense:
                return sparse
            return _rrf_facts([sparse, dense], top_k)
        if modo == "hybrid+rerank":
            dense = _dense_remote(query, top_k, user)
            union = _union_facts([sparse, dense])
            if not union:
                return sparse
            reranked = _dense_rerank(query, union, top_k, user)
            if not reranked:
                # degradación limpia: sin reranker/servicio, caer a hybrid (RRF) o sparse.
                return _rrf_facts([sparse, dense], top_k) if dense else sparse
            return reranked
        return []
    except Exception as e:
        _mem_error(e)
        return []
    finally:
        m.close()


@_accept_legacy_user_keyword
def resolve(query, top_k=5, user=None):
    """Deterministic memory-first (recall gate): Decision {tipo, hechos, evidencia}.

    RECALL_PURO => the hippocampus responds ALONE, without calling the LLM. Opens memory read-only and
    delegates to hcma_recall.resolve. ALIAS resolution is via edges materialized at write time
    (`alias:<surface>`), not by parsing the value at read time. If no memory is configured, returns
    NO_HIT.

    Fail-closed (audit): an OPEN or read failure returns STORE_UNAVAILABLE (NOT NO_HIT), so the
    caller can refuse to answer instead of treating a broken store as "no memory". Only the
    "no memory configured / empty query" case is NO_HIT."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not query:
        return {"tipo": "NO_HIT", "hechos": [], "evidencia": None}
    try:
        from hcma_recall import resolve as _resolve_recall
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return {"tipo": "STORE_UNAVAILABLE", "hechos": [], "evidencia": {"error": str(e)}}
    try:
        return _resolve_recall(query, m, top_k=top_k, usuario=user)
    except Exception as e:
        _mem_error(e)
        return {"tipo": "STORE_UNAVAILABLE", "hechos": [], "evidencia": {"error": str(e)}}
    finally:
        m.close()


def render_recall(decision):
    """Template response for RECALL_PURO (re-exports hcma_recall.render_recall)."""
    from hcma_recall import render_recall as _render
    return _render(decision)


@_accept_legacy_user_keyword
def render_claimed(decision, user=None):
    """Template response for HIT_CLAIMED (re-exports hcma_recall.render_claimed)."""
    from hcma_recall import render_claimed as _render
    return _render(decision, usuario=user)


def render_held(facts):
    """Deterministic response for facts RETRIEVED but held by egress (not sent to the LLM).
    Omit raw held values from the assistant message so they are neither leaked to unauthenticated
    /v1 clients nor echoed back to an external LLM provider on the next turn's chat transcript."""
    clean = dedupe_scoped_facts(facts)
    keys = [_visible_key(f["key"]) for f in clean]
    sources = sorted({f.get("fuente") for f in clean if f.get("fuente")})
    base = ("Your HCMA memory matched protected facts held by egress policy "
            "(not sent to the model; values omitted from chat transcript): "
            + ", ".join(keys))
    if sources:
        base += " [source: " + ", ".join(sources) + "]"
    return base


def _raw_words(text):
    import slug_canon
    return sorted(slug_canon.words(text))


def _candidate_surfaces(query, max_words=4):
    """Surfaces candidatas (slugs) para el hop 1 de alias: palabras sueltas + n-gramas contiguos
    (1..max_words). Cubre aliases multi-palabra ('san martin' -> 'san_martin'), no solo palabras.

    El slug usa sqlite_memory._norm_slug (la MISMA normalización que crear_alias), no
    slug_canon.slug (que difiere en acentos/no-latino)."""
    import slug_canon
    from sqlite_memory import _norm_slug
    toks = slug_canon.canon(query).split()
    out = []
    for i in range(len(toks)):
        for j in range(i + 1, min(i + max_words, len(toks)) + 1):
            s = _norm_slug(" ".join(toks[i:j]))
            if s:
                out.append(s)
    return out


@_accept_legacy_user_keyword
def resolve_alias(query, decision=None, k=8, user=None):
    """ENTITY resolution via alias edges (hop 1) + closed-world block (hop 2).

    Fable 5.2 opinion (fable_propiedad_llm_fable.md): the ENTITY is PRIVATE knowledge and is resolved
    deterministically via `alias:<surface>` edges; the PROPERTY is PUBLIC knowledge (synonyms like
    'llamaba'≈'nombre' in all languages) and is selected by the consuming LLM.

    Hop 1 (deterministic): looks up `alias:<surface>` whose surfaces appear in the query. Verified
    beats claimed; two different targets at the same tier => None (unresolved entity).

    Hop 2 (deterministic evidence + SEMANTIC selection): if the entity resolves, returns a BLOCK with
    ALL current verified facts of the entity (ordered by key, literal hit first, K cap). It does NOT
    abstain for lack of a literal match and does NOT query `prop:*`.

    Returns None (unresolved entity / no memory) or:
      {"tipo": "entity_block", "entidad": target, "surface": surface,
       "facts": [{key, value, unit, fuente, prop, version}...], "complete": bool, "total": int}
    """
    if not MEMORY_DB or not os.path.exists(MEMORY_DB):
        return None
    if decision is not None and decision.get("tipo") not in (
            "HIT_CONTEXTUAL", "NO_HIT", "HIT_CLAIMED"):
        return None
    q_words = sorted(set(_raw_words(query)))
    surfaces = _candidate_surfaces(query)
    if not surfaces:
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        found = []  # (surface, target, tier)
        for s in surfaces:
            t = m.alias_target(s, usuario=user)
            if t is not None:
                found.append((s, t[0], t[1]))
        if not found:
            return None
        # verified beats claimed
        if any(f[2] == "verified" for f in found):
            found = [f for f in found if f[2] == "verified"]
        # tie rule: different targets at the same tier => unresolved entity
        targets = {f[1] for f in found}
        if len(targets) > 1:
            return None
        surface, target, _tier = found[0]
        facts = m.entity_facts(target, usuario=user)
        # The literal ORDERS, it does not decide: literal hit first, then the rest by key.
        q_set = set(q_words)
        hits = [f for f in facts if f.get("prop") in q_set]
        ordered = hits + [f for f in facts if f not in hits]
        top = ordered[:k]
        return {
            "tipo": "entity_block",
            "entidad": target,
            "surface": surface,
            "facts": top,
            "complete": len(facts) <= k,
            "total": len(facts),
        }
    finally:
        m.close()


def entity_block(res, facts=None):
    """CLOSED-WORLD block (alias hop 2, fable_propiedad_llm_fable.md opinion).

    Injects the current verified facts of the ENTITY (with K cap) and declares completeness: the
    property SELECTION is the LLM's (advisory), but the evidence is verified and closed. If `complete`
    is true, the LLM can read absence as 'not registered' instead of filling in.

    The answer is never labeled verified: the mapping (which fact answers the question) is advisory,
    the provenance of the evidence remains verified."""
    entity = res.get("entidad")
    surface = res.get("surface")
    complete = bool(res.get("complete"))
    facts = dedupe_scoped_facts(sort_facts(facts if facts is not None else (res.get("facts") or [])))
    colliding = _colliding_vkeys(facts)
    lines = ["[VERIFIED MEMORY · entity=%s (alias: %s) · complete=%s]"
             % (entity, surface, "true" if complete else "false")]
    for f in facts:
        lines.append("%s = %s" % (_scoped_key_label(f, colliding), _val(f.get("value"))))
    if complete:
        lines.append("[END · These are ALL facts for this entity. If the requested item is absent, "
                     "say it is not registered and cite the key used.]")
    else:
        lines.append("[END · Facts for this entity (TRUNCATED: more exist). Cite the key used; "
                     "if the requested item is absent, say so rather than inventing it.]")
    return "\n".join(lines)


def validate_used_key(used_key, res):
    """P1 Fable (fable_propiedad_llm_fable.md): validates that the key cited by the LLM is in the
    entity block. None, empty, or outside the block => invalid (the answer cannot assert an absent
    property as verified)."""
    if not used_key or not isinstance(used_key, str):
        return False
    used_key = used_key.strip()
    if not used_key:
        return False
    keys = {f["key"] for f in (res.get("facts") or [])}
    keys |= {_visible_key(k) for k in keys}
    return used_key in keys


def legacy_alias_surface(facts):
    """P1.1 Fable: among the retrieved facts, returns the bare KEY (without ':') whose value looks like
    a legacy alias ('apodo/alias/sobrenombre of E') and that did NOT resolve via an edge. If none,
    None. Used to make the alias miss NOISY (not silent)."""
    import alias_backfill as AB
    for f in facts or []:
        key = f.get("key") or ""
        val = f.get("value")
        if ":" not in key and isinstance(val, str):
            if AB.clasificar_alias(key, val) is not None:
                return key
    return None


def resolve_skill(query):
    """Queries the skill router (cascade, metacognition) to decide WHICH tool to use.

    Returns the router output: ("usar", skill_id, nivel) | ("sugerir", skill_id, nivel) |
    ("crear", contexto, razon) | ("abstener", razon[, top]), or None if there is no memory/router.
    Injects the semantic index (skill_index) for top-k retrieval (layer 3)."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not query:
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        import router_skills as RS
        import skill_index as IDX
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        index = IDX.build_index(m)
        return RS.select_skill(m, query, index=index)
    except Exception as e:
        _mem_error(e)
        return None
    finally:
        m.close()


def skill_block(skill_id, level):
    """Context block to inject the selected skill's spec (with lineage)."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB):
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        f = m.current("skill:%s:spec" % skill_id) or m.current("skill:" + skill_id)
        if f is None:
            return None
        desc = _val(f.get("value"))
        return ("The agent will use skill '%s' (selected by %s). Its contract:\n%s\n"
                "Solve using this specification; do not invent a different formula."
                % (skill_id, level, desc))
    finally:
        m.close()


def execute_skill_route(skill_id):
    """P0-C: if the skill has a DECLARATIVE spec {inputs, formulas}, EXECUTES it deterministically
    (llm_gateway.execute_skill) instead of delegating to the LLM. Returns the result of
    execute_skill or None if the skill is not declarative (then the chat falls back to advisory with
    the spec injected)."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB):
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        import llm_gateway as LG
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        f = m.current("skill:%s:spec" % skill_id) or m.current("skill:" + skill_id)
        if f is None:
            return None
        v = f.get("value")
        if not isinstance(v, dict) or "inputs" not in v or "formulas" not in v:
            return None
        return LG.execute_skill(skill_id, v, memory=m)
    finally:
        m.close()


def normalize(query):
    """Re-exports hcma_respcache.normalize (normalized EXACT key of the turn)."""
    import hcma_respcache as RC
    return RC.normalize(query)


def ctx_fp(facts):
    """Re-exports hcma_respcache.ctx_fp (fingerprint of the injected context)."""
    import hcma_respcache as RC
    return RC.ctx_fp(facts)


def model_fp(provider, model):
    """Re-exports hcma_respcache.model_fp (provider|model fingerprint)."""
    import hcma_respcache as RC
    return RC.model_fp(provider, model)


def resolve_response(user, query, ctx_fp_actual, model_fp_actual):
    """Lookup of cached response (previous advisory from the SAME user, context and model).

    READ-ONLY (like retrieve/resolve): opens memory read-only and delegates to hcma_respcache.lookup.
    Returns {key, version, value, modelo, ts, meta} or None."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not user or not query:
        return None
    try:
        import hcma_respcache as RC
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        return RC.lookup(user, RC.normalize(query), m, ctx_fp_actual, model_fp_actual)
    except Exception as e:
        _mem_error(e)
        return None
    finally:
        m.close()


def search_chunks(query, top_k=5):
    """Retrieves cortex CHUNKS (long mapped books/documents) by CONTENT. Read-only."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not query:
        return []
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return []
    try:
        return m.search_chunks(query, top_k=top_k)
    except Exception as e:
        _mem_error(e)
        return []
    finally:
        m.close()


def find_chunk_by_position(page=None, paragraph=None, doc_sha=None):
    """POSITIONAL lookup of a chunk (page/paragraph). Read-only. Returns the chunk or None."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB):
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        return m.find_chunk_by_position(page=page, paragraph=paragraph, doc_sha=doc_sha)
    except Exception as e:
        _mem_error(e)
        return None
    finally:
        m.close()


def find_chunk_by_reference(ref, doc_sha=None):
    """Lookup of a chunk by its REFERENCE ('Juan 3:16'). Read-only. Returns the chunk or None."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not ref:
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        return m.find_chunk_by_reference(ref, doc_sha=doc_sha)
    except Exception as e:
        _mem_error(e)
        return None
    finally:
        m.close()


_CAP_VER_RE = re.compile(r"\b(\d+\s*:\s*\d+)\b")


def chapter_verse_in_query(query):
    """Extracts the 'Cap:Vers' core from a query ('traeme Juan 3:16' -> '3:16'), or None.

    NUMERIC pattern (language-independent), not a lexicon: recognizes the standard reference form
    'book chapter:verse' in any language."""
    m = _CAP_VER_RE.search(str(query or ""))
    if not m:
        return None
    return re.sub(r"\s+", "", m.group(1))


def find_chunk_by_chapter_verse(cap_vers, doc_sha=None):
    """Lookup of a chunk by 'Cap:Vers' (ignoring the book). Read-only."""
    if not MEMORY_DB or not os.path.exists(MEMORY_DB) or not cap_vers:
        return None
    try:
        from sqlite_memory import HCMAMemorySQLite
        m = HCMAMemorySQLite(MEMORY_DB, create_schema=False, read_only=True)
    except Exception as e:
        _mem_error(e)
        return None
    try:
        return m.find_chunk_by_chapter_verse(cap_vers, doc_sha=doc_sha)
    except Exception as e:
        _mem_error(e)
        return None
    finally:
        m.close()


def render_chunk(chunk):
    """Deterministic render of a cortex chunk (verse/section), with its reference."""
    meta = (chunk or {}).get("meta") or {}
    ref = meta.get("ref") or ""
    val = str((chunk or {}).get("value") or "")
    return (f"[{ref}] {val}") if ref else val


def chunks_block(chunks):
    """Context block to inject cortex CHUNKS into the LLM (advisory, external knowledge)."""
    if not chunks:
        return ""
    lines = [
        "Fragmentos del documento/libro (córtex: conocimiento externo, NO es un hecho verificado "
        "del usuario). Usalos para responder citando el fragmento.",
        "",
    ]
    for c in chunks:
        meta = c.get("meta") or {}
        loc = []
        if meta.get("page"):
            loc.append(f"página {meta['page']}")
        if meta.get("para"):
            loc.append(f"párrafo {meta['para']}")
        lines.append(f"--- [{', '.join(loc) or 'córtex'}] ---")
        lines.append(str(c.get("value") or ""))
        lines.append("")
    return "\n".join(lines)


def mcp_block(evidence):
    """Context block to inject governed MCP tool results (external, UNVERIFIED evidence).

    `evidence` = [{server_id, tool, records: [dict]}] — the projected records already produced by
    `mcp_ingestor.ingest` (typed scalars only: bool, finite number, short NFC string). It is NOT
    the user's memory: it is external evidence that grounds the answer but remains unverified
    (provenance `llm_grounded_mcp`). The block must never present MCP output as verified/canonical.

    The caller is responsible for passing projected records (the ingestor's allowlist), not raw MCP
    bytes; this is a prompt-injection surface and is only rendered defensively (cap per tool)."""
    if not evidence:
        return ""
    lines = [
        "Resultados de herramientas MCP externas (egreso gobernado; evidencia NO verificada, "
        "NO es un hecho de la memoria HCMA). Usalos para fundamentar la respuesta y citá el "
        "servidor/herramienta. NO los presentes como verificados ni canónicos.",
        "",
    ]
    for item in evidence:
        if not isinstance(item, dict):
            continue
        sid = str(item.get("server_id") or "?")[:80]
        tool = str(item.get("tool") or "?")[:80]
        records = item.get("records") or []
        lines.append(f"--- [{sid} / {tool}] ---")
        if not isinstance(records, list) or not records:
            lines.append("(sin registros)")
            lines.append("")
            continue
        for rec in records[:20]:  # cap defensivo: no inundar el prompt con un result enorme
            if isinstance(rec, dict):
                parts = [f"{k}={v}" for k, v in rec.items()]
                lines.append(", ".join(parts) if parts else str(rec))
            else:
                lines.append(str(rec))
        lines.append("")
    return "\n".join(lines)


# Historical function names remain available.
_autor = _fact_author
_legacy_autor = _autor
_key_vista = _visible_key
_legacy_key_vista = _key_vista
