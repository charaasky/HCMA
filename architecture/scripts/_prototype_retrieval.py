# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Prototype v3 deterministic local TF/dense/hybrid retrieval and canonical LaTeX deliverable."""
from collections import Counter
import json
import math
import os
import re
import sys
import unicodedata

from _prototype_llm import (
    HERE,
    MODEL,
    call_llm,
    parse_json,
    search_model,
    web_search,
)
from _prototype_memory_verify import _has_conflict

_PROTO_MOD = None


def _bind_proto(mod):
    global _PROTO_MOD
    _PROTO_MOD = mod


def _proto():
    return _PROTO_MOD or sys.modules.get("prototype") or sys.modules[__name__]



# ═══════════════════════════════════════════════════════════════════════════════
# Deterministic local retrieval over ingested knowledge (ingest_books.py). Query it first:
# it is free, deterministic and has provenance. On insufficient matches, fall back to model
# then web. Local facts are OCR-derived and unverified.
# ═══════════════════════════════════════════════════════════════════════════════
CONOCIMIENTO_DIR = os.path.join(HERE, "..", "resultados", "conocimiento")
_stores_cache = {"mtime": None, "data": []}

# Bibliographic and cover keys are not engineering knowledge. Separate them as
# nonsearchable metadata so they do not pollute local retrieval.
METADATA_EXACTAS = {
    "autor", "autores", "author", "authors", "editor", "editores", "editorial",
    "publisher", "publicacion", "publication", "ano", "anio", "año", "year",
    "fecha", "date", "titulo", "title", "volumen", "volume", "vol", "tomo",
    "edicion", "edition", "copyright", "institucion", "institution",
    "universidad", "university", "college", "escuela", "facultad",
    "departamento", "department", "cargo", "position", "profesion", "profession",
    "puesto", "experiencia", "nivel", "isbn", "issn", "doi",
    "tipo", "pagina", "page", "lugar", "ciudad", "pais",
}
METADATA_SUBCADENAS = (
    "publicacion", "publication", "editorial", "institucion", "institution",
    "universidad", "university", "edicion", "edition", "copyright", "autor",
    "author", "año", "anio", "titulo", "title", "nivel",
)


def _strip_accents(s):
    s = unicodedata.normalize("NFKD", str(s))
    return "".join(c for c in s if not unicodedata.combining(c))


def _norm_key(k):
    return re.sub(r"[^a-z0-9]+", "", _strip_accents(k).lower())


def _is_metadata(key):
    # Match exact tokens, not substrings, to prevent false positives such as
    # "medicion"⊂"edicion", "nivelacion"⊂"nivel", "series winding"⊂"series".
    parts = set(re.split(r"[^a-z0-9]+", _strip_accents(key).lower()))
    return bool(parts & METADATA_EXACTAS)


# ES/EN stopwords reduce noise; without them the score saturates.
STOP = set("""a an and at by for from in into is it of on or that the this to with two
de del la el los las un una unos unas y o en por para con al se que es son como entre
sobre su sus lo cuando donde""".split())

# Expand mathematical symbols to words before removing accents. NFKD would attach '²'
# to the preceding token (e.g. 'P1²' → 'p12'); separate it first.
_SIMBOLOS = str.maketrans({
    "√": " sqrt ", "θ": " theta ", "α": " alpha ", "β": " beta ", "π": " pi ",
    "Σ": " sum ", "Φ": " phi ", "φ": " phi ", "ω": " omega ", "μ": " mu ",
    "λ": " lambda ", "°": " deg ", "²": " 2 ", "³": " 3 ", "^": " ", "*": " ",
    "·": " ",
})

# Static extensible ES↔EN glossary of common technical cognates; remains deterministic.
SINONIMOS = {
    "force": ["fuerza"], "fuerza": ["force"], "angle": ["angulo"], "angulo": ["angle"],
    "beam": ["viga"], "viga": ["beam"], "load": ["carga"], "carga": ["load"],
    "stress": ["esfuerzo", "tension"], "esfuerzo": ["stress"], "shear": ["cortante", "cizalla"],
    "work": ["trabajo"], "trabajo": ["work"], "speed": ["velocidad"],
    "velocity": ["velocidad"], "current": ["corriente"], "corriente": ["current"],
    "voltage": ["voltaje", "tension"], "strength": ["resistencia"],
    "weight": ["peso"], "peso": ["weight"],
    "perro": ["dog", "can"], "dog": ["perro", "can"], "can": ["perro", "dog"],
}


def _stem(t):
    if len(t) > 3 and t.endswith("s") and not t.endswith("ss"):
        t = t[:-1]
    return t[:6]  # pseudo-stem por prefijo: resultant/resultante→result, moment/momento→moment


def _tokens(s, quitar_stop=True):
    s = _strip_accents(str(s).translate(_SIMBOLOS)).lower()
    s = re.sub(r"(?<=[a-z])(?=\d)|(?<=\d)(?=[a-z])", " ", s)  # 2p1p2cos → 2 p 1 p 2 cos
    toks = re.findall(r"[a-z]+|\d+", s)
    return [_stem(t) for t in toks if not (quitar_stop and t in STOP)]


def _fields(kind, item):
    """Return (text, weight) pairs, giving high-signal key and context fields more weight."""
    if kind == "hecho":
        return [(item.get("clave", ""), 3), (item.get("valor", ""), 1)]
    v = item.get("variables") or []
    if isinstance(v, dict):
        v = [f"{k} {x}" for k, x in v.items()]
    return [(item.get("contexto", ""), 3), (" ".join(map(str, v)), 2),
            (item.get("expresion", ""), 1)]


def _build_index(stores):
    docs, df = [], Counter()
    for st in stores:
        proc = st.get("procedencia", {})
        for kind, items in (("hecho", st.get("hechos", [])), ("formula", st.get("formulas", []))):
            for item in items:
                if kind == "hecho" and _is_metadata(item.get("clave", "")):
                    continue
                tf = Counter()
                for text, peso in _fields(kind, item):
                    for t in _tokens(text):
                        tf[t] += peso
                if tf:
                    docs.append((kind, item, proc, tf, sum(tf.values())))
                    df.update(tf.keys())
    n = len(docs)
    idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
    return {"docs": docs, "idf": idf, "avgdl": sum(d[4] for d in docs) / max(n, 1),
            "idf_oov": math.log(1 + (n + 0.5) / 0.5)}


def _load_index():
    stores = _load_stores()
    if _stores_cache.get("indice_key") != _stores_cache["mtime"]:
        _stores_cache["indice"] = _build_index(stores) if stores else None
        _stores_cache["indice_key"] = _stores_cache["mtime"]
    return _stores_cache.get("indice")


def _expandir_query(query):
    q = Counter()
    for t in _tokens(query):
        q[t] += 1.0
        for s in SINONIMOS.get(t, ()):
            q[_stem(s)] += 0.7  # sinónimo pesa menos que el término original
    return q


def _load_stores():
    """Load ingested knowledge stores and cache them by modification time."""
    try:
        mtimes = [os.path.getmtime(os.path.join(CONOCIMIENTO_DIR, f))
                  for f in os.listdir(CONOCIMIENTO_DIR)
                  if f.endswith(".json") and not f.endswith(".manifest.json")]
    except Exception:
        return []
    key = tuple(sorted(mtimes))
    if key and key == _stores_cache["mtime"]:
        return _stores_cache["data"]
    data = []
    for f in sorted(os.listdir(CONOCIMIENTO_DIR)):
        if not f.endswith(".json") or f.endswith(".manifest.json"):
            continue
        try:
            data.append(json.load(open(os.path.join(CONOCIMIENTO_DIR, f),
                                       encoding="utf-8")))
        except Exception:
            continue
    _stores_cache["mtime"] = key
    _stores_cache["data"] = data
    return data


def _retrieve_local(query, top_k=40, k1=1.2, b=0.75):
    """Deterministic BM25 with field weights, stopwords and an ES↔EN glossary. Normalize scores to [0,1] for min_score compatibility and return (score, type, item, provenance)."""
    idx = _load_index()
    if not idx:
        return []
    q = _expandir_query(query)
    if not q:
        return []
    idf, avgdl, oov = idx["idf"], idx["avgdl"], idx["idf_oov"]
    norm = sum(w * idf.get(t, oov) * (k1 + 1) for t, w in q.items()) or 1.0
    hits = []
    for i, (kind, item, proc, tf, dl) in enumerate(idx["docs"]):
        s = 0.0
        for t, w in q.items():
            f = tf.get(t)
            if f:
                s += w * idf[t] * f * (k1 + 1) / (f + k1 * (1 - b + b * dl / avgdl))
        if s > 0:
            hits.append((round(s / norm, 6), kind, item, proc, i))
    hits.sort(key=lambda x: (-x[0], x[4]))  # desempate explícito y estable
    return [h[:4] for h in hits[:top_k]]


DENSE_MODEL = os.environ.get("ARQ_DENSE_MODEL", "paraphrase-multilingual-MiniLM-L12-v2")
_dense_cache = {"model": None, "docs": None, "embs": None}


def _text_item(kind, item):
    """Return indexable item text (fact or formula) for dense retrieval."""
    if kind == "hecho":
        return f"{item.get('clave', '')}: {item.get('valor', '')}"
    v = item.get("variables") or []
    if isinstance(v, dict):
        v = " ".join(f"{k} {x}" for k, x in v.items())
    elif isinstance(v, (list, tuple)):
        v = " ".join(map(str, v))
    return f"{item.get('expresion', '')} {item.get('contexto', '')} {v}"


def _build_dense():
    """Index the store once using multilingual embeddings on CPU."""
    idx = _load_index()
    if not idx:
        return None
    import torch
    torch.set_num_threads(1)  # determinismo en CPU
    from sentence_transformers import SentenceTransformer
    model = SentenceTransformer(DENSE_MODEL)
    docs = idx["docs"]
    texts = [_text_item(type, item) for (type, item, proc, tf, dl) in docs]
    embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True,
                        show_progress_bar=False)
    return model, docs, embs


def _retrieve_dense(query, top_k=40):
    """Retrieve with multilingual MiniLM embeddings on CPU and cosine similarity over normalized vectors. Return (score, type, item, provenance)."""
    import numpy as np
    if _dense_cache["model"] is None:
        _dense_cache["model"], _dense_cache["docs"], _dense_cache["embs"] = _build_dense()
    model, docs, embs = _dense_cache["model"], _dense_cache["docs"], _dense_cache["embs"]
    if model is None:
        return []
    q = model.encode([query], normalize_embeddings=True, convert_to_numpy=True)[0]
    sims = embs @ q  # coseno (embeddings normalizados)
    order = np.argsort(-sims, kind="stable")
    hits = []
    for i in order[:top_k]:
        kind, item, proc, tf, dl = docs[i]
        hits.append((round(float(sims[i]), 6), kind, item, proc))
    return hits


def _retrieve_hybrid(query, top_k=40, k=60):
    """Deterministic reciprocal-rank fusion of BM25 and dense retrieval, combining lexical precision with semantic and cross-lingual recall."""
    bm = _retrieve_local(query, top_k=100)
    dn = _retrieve_dense(query, top_k=100)
    if not dn:
        return bm
    if not bm:
        return dn

    def _make_key(h):
        kind, item, proc = h[1], h[2], h[3]
        if kind == "hecho":
            return ("hecho", item.get("clave"), proc.get("id"))
        return ("formula", item.get("expresion"), proc.get("id"))

    rrf = {}
    for rank, h in enumerate(bm, 1):
        rrf.setdefault(_make_key(h), [0.0, h])[0] += 1.0 / (k + rank)
    for rank, h in enumerate(dn, 1):
        rrf.setdefault(_make_key(h), [0.0, h])[0] += 1.0 / (k + rank)
    fused = sorted(rrf.values(), key=lambda x: -x[0])
    return [(round(s, 6), h[1], h[2], h[3]) for s, h in fused[:top_k]]


def _formato_candidatos(hits):
    out = []
    for i, (s, kind, item, proc) in enumerate(hits):
        if kind == "hecho":
            text = f"{item.get('clave')} = {item.get('valor')}"
        else:
            text = (f"fórmula: {item.get('expresion')} "
                     f"(variables: {item.get('variables')}; contexto: {item.get('contexto')})")
        out.append({"id": i, "tipo": kind, "texto": text,
                    "fuente": f"{proc.get('titulo','')} · {proc.get('autor','')} · {proc.get('anio','')}"})
    return out


def search_local(query, top_k=6, min_score=0.35):
    """Deterministic local retrieval without reranking, for direct use or debugging."""
    hits = _retrieve_local(query, top_k=top_k)
    if not hits or hits[0][0] < min_score:
        return None
    facts, provenance = {}, []
    for s, kind, item, proc in hits:
        if kind == "hecho":
            facts[item["clave"]] = item["valor"]
        else:
            facts[f"formula:{item.get('expresion', '')[:40]}"] = {
                "expresion": item.get("expresion"),
                "variables": item.get("variables"),
                "contexto": item.get("contexto")}
        provenance.append({"titulo": proc.get("titulo"), "autor": proc.get("autor"),
                            "anio": proc.get("anio"), "licencia": proc.get("licencia"),
                            "score": round(s, 3)})
    return {"tema": query, "hechos": facts, "via": "local", "vigencia": "estable",
            "procedencia": provenance,
            "nota": "ingested knowledge (OCR, UNVERIFIED) — validate before using as canonical"}


SYS_RERANK = (
    "You are an engineering-knowledge reader/reranker using public-domain books. Given a query "
    "and candidates with provenance, return only JSON (json_object) with:\n"
    '- "relevantes": integer IDs of candidates that actually answer the query\n'
    '- "respuesta": a short answer using only selected candidates\n'
    '- "confianza": number 0–1 representing coverage of the query\n'
    '- "sin_datos": true if no candidate can answer\n'
    '- "nota": a short reliability note\n'
    "Do not invent facts, numbers or formulas outside the candidates. If they are insufficient, "
    "set sin_datos=true and return an empty respuesta. Cite book and year when appropriate."
)

def re_rank_local(query, hits):
    """Rerank local candidates with the model, constrained to those candidates. Return facts and provenance with via='local_rerank', or sin_datos=True if they do not cover the query."""
    if not hits:
        return None
    candidatos = _formato_candidatos(hits)
    prompt = json.dumps({"consulta": query, "candidatos": candidatos}, ensure_ascii=False)
    raw = call_llm(prompt, MODEL, system=SYS_RERANK)
    out = parse_json(raw)
    if not out:
        return None
    if out.get("sin_datos"):
        return {"tema": query, "hechos": {}, "via": "local_rerank", "vigencia": "estable",
                "sin_datos": True, "nota": out.get("nota", "local candidates do not cover the query")}
    relevantes = out.get("relevantes") or []
    facts, provenance = {}, []
    for i in relevantes:
        if isinstance(i, int) and 0 <= i < len(hits):
            s, kind, item, proc = hits[i]
            if kind == "hecho":
                facts[item["clave"]] = item["valor"]
            else:
                facts[f"formula:{item.get('expresion', '')[:40]}"] = {
                    "expresion": item.get("expresion"),
                    "variables": item.get("variables"),
                    "contexto": item.get("contexto")}
            provenance.append({"titulo": proc.get("titulo"), "autor": proc.get("autor"),
                                "anio": proc.get("anio"), "licencia": proc.get("licencia"),
                                "score": round(s, 3)})
    if not facts and out.get("respuesta"):
        facts = {"respuesta": out["respuesta"]}
        provenance = [{"titulo": c["fuente"]} for c in candidatos[:2]]
    return {"tema": query, "hechos": facts, "respuesta": out.get("respuesta", ""),
            "confianza": out.get("confianza"), "via": "local_rerank", "vigencia": "estable",
            "fuente_tipo": "libro", "fuentes": provenance, "procedencia": provenance,
            "nota": "ingested knowledge (OCR, UNVERIFIED) — model-reranked over local candidates"}


def search_en_memory(hcma, query, top_k=5):
    """Retrieve verified canonical HCMA memory facts through hcma_recall.resolve, shared with dashboard chat. RECALL_PURO and HIT_CONTEXTUAL return a fact; NO_HIT returns None for cortex/model fallback."""
    if hcma is None:
        return None
    try:
        from hcma_recall import resolve
        dec = resolve(query, hcma, top_k=top_k)
    except Exception:
        return None
    if dec.get("tipo") == "NO_HIT" or not dec.get("hechos"):
        return None
    return {"tema": query,
            "hechos": {f["key"]: f["value"] for f in dec["hechos"]},
            "via": "memoria", "vigencia": "estable", "verified": True,
            "procedencia": [{"fuente": f.get("fuente"), "unit": f.get("unit"),
                             "score": f.get("score")} for f in dec["hechos"]],
            "decision": dec["tipo"],
            "nota": "retrieved from HCMA memory (verified/canonical)"}


def search_memory(query, current_state, hcma=None):
    """Hybrid search with deterministic mode by default: HCMA verified memory, then local retrieval, then model and web. ARQ_DETERMINISTA=1 uses BM25 only and returns sin_datos on a miss. In advisory mode, optional dense retrieval and LLM reranking precede model/web; all retrieved facts remain unverified."""
    # 1) Verified canonical memory always comes first in both modes.
    mem = search_en_memory(hcma, query)
    if mem:
        return mem
    determinista = os.environ.get("ARQ_DETERMINISTA", "1") == "1"
    if determinista:
        res = search_local(query, top_k=40, min_score=0.2)
        if res:
            res["via"] = "local_determinista"
            return res
        return {"tema": query, "hechos": {}, "via": "local_determinista",
                "vigencia": "estable", "sin_datos": True,
                "nota": "no deterministic match (neither LLM nor web queried)"}
    try:
        hits = (_retrieve_hybrid(query) if os.environ.get("ARQ_DENSE", "0") == "1"
                else _retrieve_local(query))
        if hits:
            rr = re_rank_local(query, hits)
            if rr and not rr.get("sin_datos") and rr.get("hechos"):
                return rr
    except Exception:
        pass  # si el retrieval/re-rank falla (red/modelo), degradar a modelo/web
    r = search_model(query)
    if not isinstance(r.get("hechos"), dict):
        r["hechos"] = {}
    if r.get("vigencia") == "drift_temporal" and getattr(current_state, "web_enabled", True):
        w = web_search(query)
        if not isinstance(w.get("hechos"), dict):
            w["hechos"] = {}
        if w.get("hechos"):
            w["vigencia"] = "drift_temporal"
            w["modelo_dijo"] = r.get("hechos", {})
            w["conflicto"] = _has_conflict(r.get("hechos", {}), w.get("hechos", {}))
            return w
    r["via"] = "modelo"
    r["conflicto"] = False
    return r




# ═══════════════════════════════════════════════════════════════════════════════
# CONTRATO CANÓNICO DE ENTREGABLE (ver INVARIANTES_DOMINIO.md, Invariante 2)
# The deliverable is data from build_deliverable; generic console and PDF renderers
# traverse the same section tuple. There is no domain-specific renderer.
# ═══════════════════════════════════════════════════════════════════════════════
SECCIONES_DELIVERABLE = (
    "especificaciones",   # derivada de dom["inputs"]
    "esquema",            # plano/unifilar: fn(inputs, Q) -> str monoespaciado
    "calculo",            # derivada de dom["dimensiones"]
    "materiales",         # BOM: fn(inputs, Q) -> [(item, cant, unit)]
    "presupuesto",        # derivada: join(materiales, precios) + subtotal
    "exclusiones",        # lista NO vacía de limitaciones/supuestos
)
SECTION_TITLES = {
    "especificaciones": "Specifications",
    "esquema": "Drawing / schematic",
    "calculo": "Calculation",
    "materiales": "Bill of materials",
    "presupuesto": "Approximate budget (time-sensitive)",
    "exclusiones": "Assumptions and exclusions",
}
# Legacy domains without 'entregable' warn without aborting.
DELIVERABLE_DEBT = {"barra_dominadas", "motor_electrico", "motor_bobinado"}

LATEX_PREAMBLE = r"""\documentclass[11pt,a4paper]{article}
\usepackage[utf8]{inputenc}
\usepackage[T1]{fontenc}
\usepackage{geometry}
\geometry{margin=2.2cm}
\setlength{\parindent}{0pt}
\setlength{\parskip}{6pt}
\usepackage{booktabs}
\usepackage{hyperref}
\usepackage{graphicx}
\hypersetup{colorlinks=true,urlcolor=blue}

\title{\vspace{-1.2cm}<<TITULO>>\\[2mm]
\large HCMA — calculation and computation memory (canonical deliverable)}
\author{Mauro Javier Silva}
\date{2026-11-03}

\begin{document}
\maketitle
"""


def escape_latex(s):
    """Escapes LaTeX special characters in a single pass.

    A single pass is required: a chain of str.replace re-escapes the braces introduced by the
    backslash/caret/tilde escapes (the later brace replacements corrupt them). re.sub with a
    function replacement never re-scans its own output.
    """
    bs = chr(92)  # literal backslash (avoids source-level escaping pitfalls)
    escapes = {
        bs: bs + "textbackslash{}",
        "{": bs + "{",
        "}": bs + "}",
        "&": bs + "&",
        "%": bs + "%",
        "#": bs + "#",
        "_": bs + "_",
        "$": bs + "$",
        "^": bs + "^{}",
        "~": bs + "~{}",
    }
    pattern = re.compile("|".join(re.escape(k) for k in escapes))
    return pattern.sub(lambda m: escapes[m.group()], str(s))


def _fmt_unit(u):
    return "—" if u in ("", "1") else u


def _block_text(b):
    t = b.get("tipo")
    if t == "tabla":
        lines = ["   " + "  ".join(str(c) for c in b["columnas"])]
        for f in b["filas"]:
            lines.append("   " + "  ".join(str(x) for x in f))
        if b.get("pie"):
            lines.append("   " + str(b["pie"]))
        return "\n".join(lines)
    if t == "mono":
        return b["texto"]
    if t == "lista":
        return "\n".join("   - " + str(i) for i in b["items"])
    return ""


def _block_latex(b):
    t = b.get("tipo")
    if t == "tabla":
        n = len(b["columnas"])
        spec = "l" + "r" * (n - 1)
        hdr = " & ".join(escape_latex(c) for c in b["columnas"])
        rows = [" & ".join(escape_latex(x) for x in f) for f in b["filas"]]
        body = " \\\\".join(rows) + " \\\\"
        pie = (f"\n\\par\\small {escape_latex(b['pie'])}" if b.get("pie") else "")
        return (f"\\begin{{table}}[h]\n\\centering\n\\small\n"
                f"\\begin{{tabular}}{{{spec}}}\n\\toprule\n{hdr} \\\\\n\\midrule\n"
                f"{body}\n\\bottomrule\n\\end{{tabular}}\n{pie}\n\\end{{table}}")
    if t == "mono":
        return "\\begin{verbatim}\n" + b["texto"] + "\n\\end{verbatim}"
    if t == "lista":
        items = "\n".join("  \\item " + escape_latex(i) for i in b["items"])
        return "\\begin{itemize}\n" + items + "\n\\end{itemize}"
    return ""


def build_deliverable(dom_id, dom, inputs, Q):
    """Build the deliverable (pure data) from the domain specification as the single source."""
    e = dom["entregable"]
    moneda = e.get("moneda", "USD")
    etq = e.get("etiquetas", {})
    mat = e["materiales"](inputs, Q) if e["materiales"] else []
    precios = {p[0]: p for p in e["precios"]}
    rows, total, usados = [], 0.0, []
    for item, cant, _unit in mat:
        # A part without a catalog price is marked pending quotation with cost None rather
        # than raising KeyError and interrupting the bill of materials.
        if item in precios:
            precio = precios[item][2]
            cost = round(cant * precio, 2)
            total += cost
            usados.append(precios[item])
        else:
            precio = "pendiente de cotización"
            cost = None
            usados.append((item, "unidad", None, "sin precio catalogado (drift temporal)"))
        rows.append([item, cant, precio, cost])
    notas = e["notas"](inputs, Q) if e.get("notas") else []
    rows_spec = [[i["question"], inputs[i["name"]], _fmt_unit(i["unit"])]
                   for i in dom["inputs"]]
    rows_calc = [[etq.get(k, k), Q[k], dom["dimensiones"][k]] for k in dom["dimensiones"]]
    # Title: fixed string or callable(inputs) derived from the case (e.g. power/load).
    titulo = e["titulo"]
    if callable(titulo):
        titulo = titulo(inputs)
    return {
        "dominio": dom_id, "titulo": titulo, "inputs": inputs, "Q": Q,
        "presupuesto_total": round(total, 2), "precios_usados": usados,
        "secciones": {
            "especificaciones": {"tipo": "tabla", "columnas": ["Parámetro", "Valor", "Unidad"],
                                 "filas": rows_spec},
            "esquema": {"tipo": "mono", "texto": e["esquema"](inputs, Q)},
            "calculo": {"tipo": "tabla", "columnas": ["Cantidad", "Valor", "Unidad"],
                        "filas": rows_calc},
            "materiales": {"tipo": "tabla", "columnas": ["Item", "Cant.", "Unidad"],
                           "filas": [[m[0], m[1], m[2]] for m in mat]},
            "presupuesto": {"tipo": "tabla", "columnas": ["Item", "Cant.", f"{moneda}/u", moneda],
                            "filas": rows,
                            "pie": f"Materials subtotal: {total:.2f} {moneda} (time-sensitive; validate with supplier)"},
            "exclusiones": {"tipo": "lista", "items": list(e["exclusiones"]) + list(notas)},
        },
    }


def render_console(ent):
    lines = ["=" * 60, ent["titulo"]]
    for s in SECCIONES_DELIVERABLE:
        lines.append(f"\n   {SECTION_TITLES[s]}:")
        lines.append(_block_text(ent["secciones"][s]))
    return "\n".join(lines)


def render_latex(ent):
    body = []
    for i, s in enumerate(SECCIONES_DELIVERABLE, 1):
        body.append(f"\\section*{{{i}. {escape_latex(SECTION_TITLES[s])}}}\n")
        body.append(_block_latex(ent["secciones"][s]))
        body.append("")
    return (LATEX_PREAMBLE.replace("<<TITULO>>", escape_latex(ent["titulo"]))
            + "\n".join(body) + "\n\\end{document}\n")


def register_budget(hcma, ent):
    """Record prices in HCMA as unverified time-sensitive facts, never canonical facts."""
    for item, unit, precio, proveedor in ent["precios_usados"]:
        hcma.write(f"precio_{item}", precio, unit=unit, source="busqueda", verified=False,
                   meta={"vigencia": "drift_temporal", "proveedor": proveedor})
    hcma.write("presupuesto_total_usd", ent["presupuesto_total"], unit="USD",
               source="busqueda", verified=False, meta={"vigencia": "drift_temporal"})


def generic_report(dom_id, dom):
    """Replace hand-written domain reports by building, registering, printing and gating the deliverable."""
    def _report(hcma):
        inputs = {i["name"]: hcma.current(f"in_{i['name']}")["value"] for i in dom["inputs"]}
        Q = {k: hcma.current(k)["value"] for k in dom["dimensiones"]}
        ent = build_deliverable(dom_id, dom, inputs, Q)
        register_budget(hcma, ent)
        print(render_console(ent))
        if dom.get("requerimientos"):
            matrix = _proto()._validate_coverage(dom, inputs, Q, ent)
            print("\n" + "=" * 60)
            print("✔ Acceptance gate — requirement coverage:")
            for m in matrix:
                print(f"   [{m['estado']:>11}] {m['id']}: {m['texto']}")
                for d in m["detalles"]:
                    print(f"              {d}")
        return ent
    return _report


