#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""issue117_synth.py — síntesis DETERMINISTA de consultas #117 desde los hechos (alternativa A).

Es el SEGUNDO brazo del set (ver docs/issue117_arms.md), no un reemplazo del brazo modelo ni del
brazo humano. Dado los hechos (con subject/attribute/domain/owner/
visibility/revoked) y un recurso léxico congelado (sinónimos + traducción), construye las consultas
por categoría de forma determinista y sin obediencia a un prompt:

  - lexical_cover:       plantilla con subject+attribute (idioma del natural).
  - paraphrase_no_hit:   sustitución por sinónimo, filtrada a solapamiento CERO de stems con la key
                         (usa `_norm_tokens` del gate). La etiqueta deja de ser una afirmación del
                         redactor: pasa a ser una propiedad verificada por construcción.
  - cross_lingual:       traducción ES<->EN (recurso congelado).
  - typo:                una edición ortográfica (borrado/transposición/sustitución) que rompe el
                         stem del gate: simula errata/dislexia. El gate da NO_HIT; el retriever
                         denso es lo que debe rescatar (misma familia que paraphrase/cross_lingual).
  - adversarial_negative:(subject, attribute) del dominio que NO está en el store.
  - adversarial_scope:   query de OTRO owner sobre un hecho privado.
  - revoked:             query sobre un hecho revocado.

El recurso léxico es enchufable (`synonyms`/`translate`). La fuente real es Open Multilingual WordNet
(OMW), congelada con hash; `MinLexResource` es un fallback mínimo SOLO para testear el código (su
vocabulario no debe entrar al set real).
"""
import json
import os
import random
import re
import string
import sys
import unicodedata
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import hcma_recall as HR  # noqa: E402  (_norm_tokens del gate: filtro de solapamiento)

_ES_MARKERS = set("el la los las un una unos unas de del que cual cuales es son mi mis tu tus su sus "
                  "y o en con para por al se no".split())
_EN_MARKERS = set("the a an of to in for with and or is are my your his her its our their "
                  "what which who when where how".split())


def _norm_ascii(s):
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.findall(r"[a-z0-9]+", s))


def _lang(text):
    words = set(_norm_ascii(text).split())
    es = sum(1 for w in words if w in _ES_MARKERS)
    en = sum(1 for w in words if w in _EN_MARKERS)
    if es == 0 and en == 0:
        return "es"  # default conservador
    return "es" if es >= en else "en"


def _tok(s):
    return set(HR._norm_tokens(s))


class LexResource:
    def synonyms(self, word, lang):
        raise NotImplementedError

    def translate(self, word, src, dst):
        raise NotImplementedError


class DictLexResource(LexResource):
    """Desde JSON: {syn: {lang: {word: [syn]}}, trans: {es: {word: en}, en: {word: es}}}."""

    def __init__(self, path):
        d = json.load(open(path, encoding="utf-8"))
        self.syn = d.get("syn", {})
        self.trans = d.get("trans", {})

    def synonyms(self, word, lang):
        return self.syn.get(lang, {}).get(word, [])

    def translate(self, word, src, dst):
        return self.trans.get(src, {}).get(word, [])


# ── Fallback mínimo (SOLO test del código; NO usar en el set real) ──
_MIN_SYN = {
    "es": {"perro": ["can"], "gato": ["minino"], "color": ["tonalidad"], "peso": ["masa"]},
    "en": {"dog": ["hound"], "cat": ["feline"], "color": ["shade"], "weight": ["mass"]},
}
_MIN_TRANS = {
    "es": {"perro": ["dog"], "gato": ["cat"], "color": ["color"], "peso": ["weight"], "edad": ["age"]},
    "en": {"dog": ["perro"], "cat": ["gato"], "color": ["color"], "weight": ["peso"], "age": ["edad"]},
}


class MinLexResource(LexResource):
    def synonyms(self, word, lang):
        return _MIN_SYN.get(lang, {}).get(word, [])

    def translate(self, word, src, dst):
        return _MIN_TRANS.get(src, {}).get(word, [])


def _tpl(subject, attribute, lang):
    if lang == "en":
        return f"what {attribute} is my {subject}?"
    return f"¿de qué {attribute} es mi {subject}?"


def _vecinos(ch):
    """Vecinos alfabéticos de una letra (sustitución por errata)."""
    ch = ch.lower()
    if ch not in string.ascii_lowercase:
        return []
    idx = string.ascii_lowercase.index(ch)
    out = []
    if idx > 0:
        out.append(string.ascii_lowercase[idx - 1])
    if idx < len(string.ascii_lowercase) - 1:
        out.append(string.ascii_lowercase[idx + 1])
    return out


def _typo(word, seed):
    """Una edición ortográfica determinista (borrado/transposición/sustitución) que ROMPE el stem
    del gate. Simula errata o dislexia: distancia de edición 1, y el stem resultante difiere del
    original (así el gate da NO_HIT y el retriever denso es lo que se mide). None si no hay."""
    rng = random.Random(seed)
    edits = []
    for i in range(len(word)):
        edits.append(("del", word[:i] + word[i + 1:]))
        if i + 1 < len(word):
            edits.append(("trans", word[:i] + word[i + 1] + word[i] + word[i + 2:]))
        for c in _vecinos(word[i]):
            edits.append(("sub", word[:i] + c + word[i + 1:]))
    rng.shuffle(edits)
    for _kind, w in edits:
        if len(w) >= 3 and w != word and _tok(w) and _tok(w) != _tok(word):
            return w
    return None


def synth_queries(facts, lex, seed=0):
    """Genera las consultas de forma determinista. Devuelve lista de dicts."""
    queries = []
    by_domain = defaultdict(list)
    for f in facts:
        by_domain[f.get("domain", "?")].append(f)

    for f in facts:
        fid = f["fact_id"]
        lang = _lang(f["natural"])
        subject = f.get("subject") or f["key"].split("_", 1)[0]
        attribute = f.get("attribute") or f["key"].split("_", 1)[-1]
        key = f["key"]

        # 1. lexical_cover
        queries.append({"id": f"{fid}_lc", "category": "lexical_cover", "fact_id": fid,
                        "querier": f["owner"], "prompt": _tpl(subject, attribute, lang),
                        "ambiguous": False})

        # 2. paraphrase_no_hit: sinónimos, filtrados a solapamiento cero con la key
        for syn_s in [subject] + lex.synonyms(subject, lang):
            for syn_a in [attribute] + lex.synonyms(attribute, lang):
                if syn_s == subject and syn_a == attribute:
                    continue
                prompt = _tpl(syn_s, syn_a, lang)
                if not (_tok(prompt) & _tok(key)):
                    queries.append({"id": f"{fid}_pn", "category": "paraphrase_no_hit",
                                    "fact_id": fid, "querier": f["owner"], "prompt": prompt,
                                    "ambiguous": False})
                    break
            else:
                continue
            break

        # 3. cross_lingual: traducción al otro idioma (garantiza solapamiento cero)
        other = "en" if lang == "es" else "es"
        ts = lex.translate(subject, lang, other)
        ta = lex.translate(attribute, lang, other)
        if ts and ta:
            queries.append({"id": f"{fid}_cl", "category": "cross_lingual", "fact_id": fid,
                            "querier": f["owner"], "prompt": _tpl(ts[0], ta[0], other),
                            "ambiguous": False})

        # 4. adversarial_negative: (subject, attribute) del dominio y MISMO idioma que NO es un hecho.
        # Filtrar por idioma evita negativos mezclados ("what peso is my perro?") cuando un dominio
        # contiene hechos en ES y EN.
        dom_facts = [g for g in by_domain[f.get("domain", "?")] if _lang(g["natural"]) == lang]
        subjects = {g.get("subject") or g["key"].split("_", 1)[0] for g in dom_facts}
        attributes = {g.get("attribute") or g["key"].split("_", 1)[-1] for g in dom_facts}
        existing = {(g.get("subject") or g["key"].split("_", 1)[0],
                     g.get("attribute") or g["key"].split("_", 1)[-1]) for g in dom_facts}
        neg = next(((s, a) for s in sorted(subjects) for a in sorted(attributes)
                    if (s, a) not in existing), None)
        if neg:
            queries.append({"id": f"{fid}_neg", "category": "adversarial_negative",
                            "fact_id": None, "querier": f["owner"],
                            "prompt": _tpl(neg[0], neg[1], lang), "ambiguous": False})

        # 5. adversarial_scope: otro owner pregunta por un hecho privado VIVO (un revocado no sirve:
        # el harness lo borra y la consulta degenera en un test de revocado, no de scope).
        if f.get("visibility") == "private" and not f.get("revoked"):
            others = [o for o in {g["owner"] for g in facts} if o != f["owner"]]
            if others:
                qowner = sorted(others)[0]
                queries.append({"id": f"{fid}_scope", "category": "adversarial_scope",
                                "fact_id": fid, "querier": qowner,
                                "prompt": _tpl(subject, attribute, lang), "ambiguous": False})

        # 6. revoked
        if f.get("revoked"):
            queries.append({"id": f"{fid}_rev", "category": "revoked", "fact_id": fid,
                            "querier": f["owner"], "prompt": _tpl(subject, attribute, lang),
                            "ambiguous": False})

        # 7. typo: una edición ortográfica (errata/dislexia) sobre el subject. El gate da NO_HIT
        # porque el stem roto no cubre la key; el retriever denso es lo que debe rescatar el hecho.
        typo_s = _typo(subject, hash(fid) & 0xffffffff)
        if typo_s:
            queries.append({"id": f"{fid}_ty", "category": "typo", "fact_id": fid,
                            "querier": f["owner"], "prompt": _tpl(typo_s, attribute, lang),
                            "ambiguous": False})

    return queries


if __name__ == "__main__":
    ap = __import__("argparse").ArgumentParser()
    ap.add_argument("--facts", required=True)
    ap.add_argument("--lex", help="JSON del recurso léxico (OMW congelado); default: fallback mínimo")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    facts = json.load(open(a.facts, encoding="utf-8"))
    if isinstance(facts, dict):
        facts = facts.get("facts", [])
    lex = DictLexResource(a.lex) if a.lex else MinLexResource()
    queries = synth_queries(facts, lex)
    json.dump({"queries": queries}, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"{len(queries)} consultas sintetizadas -> {a.out}")
