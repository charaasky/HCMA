#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Skill router — optimal and cheap cascade selection (with metacognition).

The router decides which skill to use for a context. It prioritizes non-stale usage
and uses a supplied semantic index when available. Without a reliable signal it
abstains; creation is a separate, explicit operation.

Cascade (each level with its cost and its output):

  Level 0 (does it exist?) : if there is no matching skill → abstain
  Level 1 (usage)          : skills with non-stale usage → 1 → use it; n>1 → tie-break by cost
  Level 2 (similarity)     : exists but without usage (cold-start) → high similarity → use it
  Level 3 (abstention)     : no reliable signal → ABSTAIN (metacognition)

The router does not call an LLM. An explicit caller may create an unverified
candidate separately; an abstention never creates one automatically.

Confidence is inherited via lineage: a skill is only canonical if its `derived_from` points to
`verified` facts (mixed validation option). Creation writes an unverified candidate;
the memory layer may promote it when its lineage and source satisfy its rules.
"""
try:
    import skills as _sk
except ImportError:
    _sk = None

# Router outputs (readable tuples, not loose strings)
#   ("usar", skill_id, nivel)      -> level in {"uso","costo","similitud","explicito"}
#   ("sugerir", skill_id, nivel)   -> skill_sugerido: the UI shows a chip; does NOT execute (gray band)
#   ("crear", contexto, razon)     -> ONLY via explicit signal (not auto-reached)
#   ("abstener", razon[, top])     -> no reliable signal

# Semantic similarity thresholds (τ_alto / τ_bajo). Initial; calibrated with the golden set.
# Two modes:
#   - EMBEDDINGS (sentence-transformers en .deps/): semántica real — sinónimos como
#     'lampara'->'luminaria' dan ~0.5-0.7; ruido/irrelevante <0.2. τ_alto = usar; τ_bajo filtra ruido.
#   - TF-IDF (fallback stdlib, word-level): SIN resolución de sinónimos — solo cuentan los tokens
#     compartidos (p. ej. 'lampara' matchea 'luminaria_led' solo por la palabra 'led'). Determinista.
SIMILARITY_THRESHOLD = 0.5   # legacy (cold-start by similarity without index)
HIGH_THRESHOLD = 0.40       # high threshold: use on cold-start
LOW_THRESHOLD = 0.25       # low threshold: suggest (gray band; in P1 the judge decides)


def _non_stale_uses(m):
    """View {skill_id: nº of non-stale uses}, reusing skills.py if available."""
    if _sk is not None:
        return _sk._uses_by_id(m)
    # direct fallback in case skills.py is not importable
    out = {}
    for r in m.conn.execute("SELECT key, value FROM facts WHERE key LIKE ? AND stale=0",
                            ("skill_uso:%",)).fetchall():
        sid = r["key"][len("skill_uso:"):].rpartition(":")[0]
        try:
            out[sid] = out.get(sid, 0) + int(r["value"])
        except (TypeError, ValueError):
            pass
    return out


def _skill_ids(m):
    """List of skill ids (canonical: verified ∧ authority ∧ ¬stale)."""
    c = m.conn
    out = []
    for r in c.execute(
            "SELECT key FROM facts WHERE key LIKE ? AND key NOT LIKE ? "
            "AND authority=1 AND verified=1 AND stale=0",
            ("skill:%", "skill_uso:%")).fetchall():
        sid = r["key"][len("skill:"):]
        # P1 Fable: quarantine of the degenerate 'skill' id (the pre-multi-language collapse mixed
        # different skills under the SAME id). We do not serve it as a canonical skill.
        if sid == "skill":
            continue
        out.append(sid)
    return out


def _match(context, skill_ids):
    """Matches a context to skills by simple textual token overlap.

    Deterministic and cheap (no embeddings). Used for Level 1: filter skills whose id shares tokens
    with the context. Intentionally crude: fine similarity is Level 2.
    """
    ctx = _tokens(context)
    if not ctx:
        return []
    out = []
    for sid in skill_ids:
        st = _tokens(sid)
        if ctx & st:
            out.append(sid)
    return out


def _tokens(s):
    import re
    s = (s or "").lower()
    return set(re.findall(r"[a-z0-9]+", s))


def _similarity(context, skill_id, index):
    """Similarity [0,1] between context and skill.

    `index` can be:
      - an object with .encode(text) and .get(skill_id) -> vector (embeddings or sparse TF-IDF), or
      - a dict {skill_id: description} (crude token proxy).

    Automatically detects whether the vectors are numpy (dense cosine) or dict (sparse cosine).
    """
    if index is None:
        return 0.0
    if hasattr(index, "encode") and hasattr(index, "get"):
        ctx = index.encode(context)
        sk = index.get(skill_id)
        if ctx is None or sk is None:
            return 0.0
        return _cosine(ctx, sk)
    # dict {skill_id: description} → token proxy (Jaccard)
    v = index.get(skill_id)
    if v is None:
        return 0.0
    a, b = _tokens(context), _tokens(str(v))
    if not a or not b:
        return 0.0
    return len(a & b) / max(1, len(a | b))


def _cosine(a, b):
    """Cosine similarity between two vectors: numpy array (dense) or dict (sparse)."""
    import math
    if isinstance(a, dict) or isinstance(b, dict):
        # sparse cosine: sum(a[t]*b[t]) / (||a|| * ||b||)
        if not isinstance(a, dict):
            a = {str(i): float(v) for i, v in enumerate(a)}
        if not isinstance(b, dict):
            b = {str(i): float(v) for i, v in enumerate(b)}
        dot = sum(float(a.get(t, 0.0)) * float(b.get(t, 0.0)) for t in set(a) | set(b))
        na = math.sqrt(sum(float(x) ** 2 for x in a.values())) or 1.0
        nb = math.sqrt(sum(float(x) ** 2 for x in b.values())) or 1.0
        return dot / (na * nb)
    import numpy as _np
    a = _np.asarray(a, dtype=float).reshape(1, -1)
    b = _np.asarray(b, dtype=float).reshape(1, -1)
    na = a / (_np.linalg.norm(a) + 1e-9)
    nb = b / (_np.linalg.norm(b) + 1e-9)
    return float((na @ nb.T)[0, 0])


def select_skill(m, context, index=None, high_threshold=None, low_threshold=None):
    """Cascade router. Returns an output tuple (see above).

    - `m`        : memory object with a SQLite-compatible `conn` attribute.
    - `context`  : textual description of the action the human is asking for.
    - `index`    : SkillIndex (top_k + encode + get) or mapping {skill_id: description}.
    - `high_threshold`/`low_threshold`: optional calibration thresholds.

    Order (Fable 5.2 opinion):
      * with index: top-k cosine; non-stale usage wins (real evidence) -> use;
        cold-start: score >= τ_alto -> use; τ_bajo..τ_alto -> suggest; < τ_bajo -> abstain.
      * without index: usage by token-match only; no signal -> ABSTAIN (never CREATE).
    """
    ta = HIGH_THRESHOLD if high_threshold is None else high_threshold
    tb = LOW_THRESHOLD if low_threshold is None else low_threshold
    skill_ids = set(_skill_ids(m))
    uses = _non_stale_uses(m)

    # ── with semantic index: top-k retrieval (layer 3, deterministic ML) ──
    if index is not None and hasattr(index, "top_k"):
        top = [(sid, s) for sid, s in index.top_k(context, k=5) if sid in skill_ids]
        with_usage = [(sid, s) for sid, s in top if uses.get(sid, 0) > 0]
        if with_usage:
            best = max(with_usage, key=lambda x: x[1])
            return ("usar", best[0], "uso")
        if top:
            sid, s = top[0]
            if s >= ta:
                return ("usar", sid, "similitud")
            if s >= tb:
                return ("sugerir", sid, "similitud")
        return ("abstener", "sin cobertura semántica confiable", [t[0] for t in top[:3]])

    # ── without index: cheap signals only (usage by token-match) ──
    match = [sid for sid in _match(context, skill_ids)]
    if not match:
        return ("abstener", "sin índice semántico ni skill que matchee por tokens")
    with_usage = [sid for sid in match if uses.get(sid, 0) > 0]
    if len(with_usage) == 1:
        return ("usar", with_usage[0], "uso")
    if len(with_usage) > 1:
        return ("usar", min(with_usage, key=lambda sid: _cost(m, sid)), "costo")
    return ("abstener", "sin uso ni índice semántico")


def _cost(m, skill_id):
    if _sk is not None:
        return _sk.skill_cost(m, skill_id)
    return 0


def _deduplicate(m, context, skill_ids, index):
    """Deduplication: given a context that did NOT match by id, looks for an existing skill whose
    DESCRIPTION (not the id) has high semantic similarity to the context. If found, returns its id
    (to reuse it); otherwise returns None (a new one is created).

    `index` must provide the description/embedding of each skill (same object as level 2).
    If there is no index, semantic deduplication is impossible → None.
    """
    if index is None or not skill_ids:
        return None
    best = None
    best_similarity = 0.0
    for sid in skill_ids:
        s = _similarity(context, sid, index)
        if s > best_similarity:
            best_similarity = s
            best = sid
    if best is not None and best_similarity >= SIMILARITY_THRESHOLD:
        return best
    return None


def create_skill(m, context, value=None, source="ingeniero", derived_from=None,
                 cost=0):
    """Creates a candidate (unverified) skill for a context without a skill.

    Drafts the candidate and writes it as `skill:<id>` with `verified=False` (unless `derived_from`
    points to `verified` facts and `source` is trusted → m.write promotes it, mixed option). The id
    is derived from the context (deterministic slug). Returns the version.

    In production, `value` (the description/formula) is produced by the LLM or extracted from the
    cortex; here it is parameterized so the experiment is deterministic."""
    import slug_canon
    sid = _slug(context)
    if not sid:
        raise ValueError("context contains no identifiable content for a skill ID")
    meta = {"tipo": "skill", "costo": cost,
            "slug_algo": slug_canon.SLUG_ALGO,
            "slug_origen": "hash" if sid.startswith("sk_") else "legacy"}
    if _sk is not None:
        return _sk.register_skill(m, sid, value or context, source=source,
                            verified=False, meta=meta,
                            derived_from=derived_from or {})
    # direct fallback
    return m.write("skill:" + sid, value or context, source=source,
                   verified=False, meta=meta, derived_from=derived_from or {})


def _slug(s):
    import slug_canon
    return slug_canon.slug(s)
