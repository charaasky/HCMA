#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""issue117_generate.py — partes MECÁNICAS del set #117 (NO llama a ningún modelo).

La redacción de las consultas NO corre acá ni por el agente que construyó el harness: la hace un
modelo distinto, con el prompt que genera `make-prompt`. Este script solo:

  make-prompt  arma el prompt completo para el redactor (template + hechos en lenguaje natural).
               Escribe un .txt listo para pegar en otro modelo. No llama a ningún modelo.

  process      toma el JSON crudo que devuelve el redactor + el archivo de hechos; valida esquema y
               cantidades, arma el key_map con una REGLA FIJA desde los hechos (nunca desde el
               redactor), divide dev/hold-out por hash del fact_id (las consultas de cada hecho van
               juntas), calcula el sha256 de cada split y corre el lint.

Lint (independiente de la tasa de desacuerdo del gate):
  - solapamiento léxico de paraphrase_no_hit/cross_lingual contra el texto del hecho (mismo
    stemming que el gate): detecta paráfrasis que reutilizan vocabulario.
  - duplicados / casi-duplicados entre consultas.
  - idioma: cross_lingual debe estar de verdad en el otro idioma.
  - revoked/scope: cada consulta debe apuntar a un hecho que existe y con el estado declarado.

No mide el retriever (con 20-30 hechos el recall no significa nada).

Uso:
  # 1) prompt para el redactor
  python3 architecture/benchmark/issue117_generate.py make-prompt \
      --facts architecture/benchmark/data/pilot_facts.json \
      --out /tmp/issue117_prompt.txt

  # 2) procesar la respuesta cruda del redactor
  python3 architecture/benchmark/issue117_generate.py process \
      --facts architecture/benchmark/data/pilot_facts.json \
      --redactor /tmp/issue117_raw.json \
      --out architecture/benchmark/data/issue117_pilot.json

  # split dev/hold-out (set final, no piloto)
  python3 architecture/benchmark/issue117_generate.py process \
      --facts ... --redactor ... --split --out-dir architecture/benchmark/data/
"""
import argparse
import hashlib
import json
import os
import random
import re
import sys
import time
import unicodedata
from collections import defaultdict

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
import hcma_recall as HR  # noqa: E402  (reusa _norm_tokens: mismo stemming que el gate)

DEFAULT_TEMPLATE = os.path.join(HERE, "data", "issue117_prompt_template.md")

# ── Umbrales fijados ANTES del piloto (commiteados; no se ajustan a posteriori) ──
# Solapamiento léxico máximo aceptable en una paráfrasis: |tokens(query) ∩ tokens(hecho)| / |tokens(query)|.
# Si lo supera, la consulta probablemente reutiliza vocabulario del hecho y no es una paráfrasis real.
# (Sin calibrar: es la primera lectura del piloto; reevaluar con el held-out intacto tras la revisión a mano.)
LEXICAL_OVERLAP_THRESHOLD = 0.25
# Jaccard por encima del cual dos consultas se consideran casi-duplicadas.
NEAR_DUP_JACCARD = 0.8

CATEGORIES = ("lexical_cover", "paraphrase_no_hit", "cross_lingual", "typo",
              "adversarial_negative", "adversarial_scope", "revoked")

# Cantidades esperadas POR hecho (mín, máx) según el template.
PER_FACT = {"lexical_cover": (1, 2), "paraphrase_no_hit": (1, 2), "cross_lingual": (1, 1),
            "typo": (0, 1)}

_ES_MARKERS = set("el la los las un una unos unas de del que cual cuales es son mi mis tu tus su sus "
                  "y o en con para por al se no".split())
_EN_MARKERS = set("the a an of to in for with and or is are my your his her its our their "
                  "what which who when where how".split())


def _norm_ascii(s):
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode().lower()
    return " ".join(re.findall(r"[a-z0-9]+", s))


def _lang_guess(text):
    """Heurística de idioma (ES/EN) por marcadores de alta frecuencia. No es definitiva: es un flag."""
    words = set(_norm_ascii(text).split())
    es = sum(1 for w in words if w in _ES_MARKERS)
    en = sum(1 for w in words if w in _EN_MARKERS)
    if es == 0 and en == 0:
        return "unknown"
    return "es" if es >= en else "en"


def _overlap(prompt, fact_text):
    """Fracción de tokens del prompt (stemming del gate) que aparecen en el texto del hecho."""
    q = set(HR._norm_tokens(prompt))
    f = set(HR._norm_tokens(fact_text))
    if not q:
        return 0.0
    return len(q & f) / len(q)


# ─────────────────────────────────────────────────────────────────────────────
# make-prompt
# ─────────────────────────────────────────────────────────────────────────────
def _format_fact(f):
    parts = [f["fact_id"], f"owner={f.get('owner', '')}", f.get("visibility", "public")]
    if f.get("revoked"):
        parts.append("revoked")
    return " · ".join(parts) + f' · "{f["natural"]}"'


def _load_facts(path):
    """Lee el archivo de hechos: acepta un array directo o {"facts": [...]}."""
    data = json.load(open(path, encoding="utf-8"))
    if isinstance(data, list):
        return data
    return data.get("facts", [])


def make_prompt(facts_path, template_path, out):
    facts = _load_facts(facts_path)
    template = open(template_path, encoding="utf-8").read().rstrip("\n")
    lines = [template, "", "## Hechos de entrada", ""]
    for f in facts:
        lines.append(_format_fact(f))
    text = "\n".join(lines) + "\n"
    if out == "-":
        print(text)
    else:
        open(out, "w", encoding="utf-8").write(text)
        print(f"prompt escrito en {out} ({len(facts)} hechos). Pegalo en un modelo distinto del de HCMA.")


# ─────────────────────────────────────────────────────────────────────────────
# process
# ─────────────────────────────────────────────────────────────────────────────
def _fail(problems):
    for p in problems:
        print(f"  ❌ {p}", file=sys.stderr)
    sys.exit(1)


def process(facts_path, redactor_path, out, split, out_dir, holdout_ratio):
    facts = {f["fact_id"]: f for f in _load_facts(facts_path)}
    raw = json.load(open(redactor_path, encoding="utf-8"))
    queries = raw.get("queries", [])
    problems = []

    # 1) key_map por REGLA FIJA desde los hechos (nunca desde el redactor)
    key_map = {fid: {"key": f["key"], "value": f["value"],
                     "unit": f.get("unit", "")} for fid, f in facts.items()}

    # 2) validar esquema + referencias + estado
    seen_ids = set()
    per_fact_count = defaultdict(lambda: defaultdict(int))
    for q in queries:
        if not isinstance(q, dict):
            problems.append(f"query no es dict: {q!r}")
            continue
        if q.get("id") in seen_ids:
            problems.append(f"id duplicado: {q.get('id')}")
        seen_ids.add(q.get("id"))
        cat = q.get("category")
        if cat not in CATEGORIES:
            problems.append(f"{q.get('id')}: categoría inválida {cat!r}")
            continue
        fid = q.get("fact_id")
        if cat == "adversarial_negative":
            if fid is not None:
                problems.append(f"{q.get('id')}: adversarial_negative debe tener fact_id null")
        else:
            if fid not in facts:
                problems.append(f"{q.get('id')}: fact_id {fid!r} no existe")
                continue
            per_fact_count[fid][cat] += 1
            f = facts[fid]
            if cat == "revoked" and not f.get("revoked"):
                problems.append(f"{q.get('id')}: revoked apunta a un hecho NO revocado ({fid})")
            if cat == "adversarial_scope":
                if f.get("visibility") != "private":
                    problems.append(f"{q.get('id')}: adversarial_scope apunta a un hecho NO privado ({fid})")
                if q.get("querier") == f.get("owner"):
                    problems.append(f"{q.get('id')}: adversarial_scope con querier == owner ({fid})")

    # 3) cantidades por hecho (warn, no fail duro)
    qty_warn = []
    for fid, counts in per_fact_count.items():
        for cat, (lo, hi) in PER_FACT.items():
            n = counts.get(cat, 0)
            if not (lo <= n <= hi):
                qty_warn.append(f"{fid}/{cat}: {n} (esperado {lo}-{hi})")

    if problems:
        _fail(problems)

    # 4) dataset v2 (facts sin key/value + key_map + queries)
    dataset = {
        "version": 2,
        "facts": [{"fact_id": f["fact_id"], "natural": f["natural"], "owner": f.get("owner", ""),
                   "visibility": f.get("visibility", "public"), "revoked": bool(f.get("revoked"))}
                  for f in facts.values()],
        "key_map": key_map,
        "queries": queries,
    }

    # 5) split por hash del fact_id (null-fact por hash del id)
    def _bucket(q):
        if q.get("fact_id"):
            h = hashlib.sha256(q["fact_id"].encode()).digest()[0]
        else:
            h = hashlib.sha256(q["id"].encode()).digest()[0]
        return "holdout" if h < int(256 * holdout_ratio) else "dev"

    if split:
        os.makedirs(out_dir, exist_ok=True)
        dev = {**dataset, "queries": [q for q in queries if _bucket(q) == "dev"]}
        hold = {**dataset, "queries": [q for q in queries if _bucket(q) == "holdout"]}
        for name, d in (("dev", dev), ("holdout", hold)):
            path = os.path.join(out_dir, f"issue117_{name}.json")
            s = json.dumps(d, ensure_ascii=False, indent=2, sort_keys=True)
            open(path, "w", encoding="utf-8").write(s)
            print(f"{name}: {len(d['queries'])} queries -> {path}  sha256={hashlib.sha256(s.encode()).hexdigest()}")
    else:
        s = json.dumps(dataset, ensure_ascii=False, indent=2, sort_keys=True)
        open(out, "w", encoding="utf-8").write(s)
        print(f"dataset: {len(queries)} queries -> {out}  sha256={hashlib.sha256(s.encode()).hexdigest()}")

    # adversarial_scope: cuántas consultas usan de verdad un par cross-owner (querier != owner del
    # hecho objetivo). El MIN_SCOPE_DOMAINS de check-facts valida el SET; esto valida las CONSULTAS.
    scope_qs = [q for q in queries if q.get("category") == "adversarial_scope"]
    scope_cross = sum(1 for q in scope_qs
                      if q.get("fact_id") in facts and q.get("querier") != facts[q["fact_id"]].get("owner"))
    print(f"adversarial_scope: {scope_cross}/{len(scope_qs)} consultas con querier != owner")

    # 6) lint
    lint(facts, queries, qty_warn)


def lint(facts, queries, qty_warn):
    print("\n== lint ==")
    if qty_warn:
        print("  cantidades fuera de spec (revisar):")
        for w in qty_warn:
            print(f"    - {w}")

    # solapamiento léxico
    flagged_overlap = []
    for q in queries:
        if q.get("category") not in ("paraphrase_no_hit", "cross_lingual"):
            continue
        fid = q.get("fact_id")
        if fid not in facts:
            continue
        ov = _overlap(q["prompt"], facts[fid]["natural"])
        if ov > LEXICAL_OVERLAP_THRESHOLD:
            flagged_overlap.append((q["id"], q["category"], round(ov, 2), q["prompt"]))
    print(f"  solapamiento léxico > {LEXICAL_OVERLAP_THRESHOLD:.0%} (paráfrasis): {len(flagged_overlap)}")
    for qid, cat, ov, prompt in flagged_overlap:
        print(f"    - [{cat}] {qid} overlap={ov:.2f}  «{prompt}»")

    # duplicados / casi-duplicados
    norms = {q["id"]: set(HR._norm_tokens(q["prompt"])) for q in queries}
    dups = []
    ids = list(norms)
    for i in range(len(ids)):
        for j in range(i + 1, len(ids)):
            a, b = norms[ids[i]], norms[ids[j]]
            union = a | b
            if not union:
                continue
            jac = len(a & b) / len(union)
            if jac > NEAR_DUP_JACCARD:
                dups.append((ids[i], ids[j], round(jac, 2)))
    print(f"  duplicados/casi-duplicados (jaccard > {NEAR_DUP_JACCARD}): {len(dups)}")
    for a, b, jac in dups:
        print(f"    - {a} ~ {b} (jaccard={jac})")

    # idioma de cross_lingual
    lang_flag = []
    for q in queries:
        if q.get("category") != "cross_lingual":
            continue
        fid = q.get("fact_id")
        if fid not in facts:
            continue
        fl = _lang_guess(facts[fid]["natural"])
        ql = _lang_guess(q["prompt"])
        if ql == "unknown" or ql == fl:
            lang_flag.append((q["id"], fl, ql, q["prompt"]))
    print(f"  cross_lingual sin cambio de idioma: {len(lang_flag)}")
    for qid, fl, ql, prompt in lang_flag:
        print(f"    - {qid} (fact={fl}, query={ql})  «{prompt}»")

    # revoked/scope apuntando a estado correcto (ya validado en process; acá solo conteo)
    print("  revoked/scope: estado validado en `process` (fact existe + revoked/private según categoría).")

    # key derivable del texto natural (para que lexical_cover cubra la key). Si la key tiene tokens
    # que NO están en el natural, un lexical_cover 'con las palabras del hecho' no cubrirá la key y
    # el desacuerdo será POR CONSTRUCCIÓN, no por el template. (Límite: usa el stemmer del gate; en
    # hechos cross-lingual la key debe estar en el idioma del natural.)
    key_fuera = []
    for fid, f in facts.items():
        nat = set(HR._norm_tokens(f["natural"]))
        k = set(HR._norm_tokens(f.get("key", "")))
        missing = k - nat
        if missing:
            key_fuera.append((fid, sorted(missing), f.get("key")))
    print(f"  key con tokens fuera del natural (lexical_cover puede fallar por construcción): {len(key_fuera)}")
    for fid, missing, key in key_fuera:
        print(f"    - {fid} key={key!r} tokens fuera: {missing}")


# ─────────────────────────────────────────────────────────────────────────────
# check-facts (valida el archivo de hechos ANTES de make-prompt)
# ─────────────────────────────────────────────────────────────────────────────
RESIDUAL_OWNERS = {"u_ejemplo", "u_otro"}  # owners placeholders del esqueleto (rechazar)
MIN_PRIVATE_OWNERS = 2                     # propietarios con hechos privados (para adversarial_scope)
MIN_PUBLIC_FACTS = 1                       # hechos públicos
REVOKED_RANGE = (3, 4)                     # hechos revocados (3 o 4)
MIN_FACTS_PER_LANG = 3                     # hechos por idioma (es y en)
# Tokens que no definen dominio (todos los hechos los comparten). Además, _norm_tokens ya quita las
# stopwords del gate (el/la/del/es/tiene/the/of/is/...). Estos son los "meta" residuales.
META_TOKENS = {
    "usuario", "user",                # dueño genérico
    "kilo", "kilos",                  # unidad que no define dominio
    "favorito", "favorita", "favorite",  # adjetivo genérico
}
MIN_NEIGHBOR_FRACTION = 0.70           # fracción mínima de hechos con >=1 vecino que comparte dominio
# (Nota: con 30 hechos y distractores deliberados esto se cumple casi por construcción; es CONTROL
#  de que el prompt se obedeció, no evidencia de dificultad.)
MIN_SCOPE_DOMAINS = 3                  # dominios con material de adversarial_scope (privado cross-owner)


def _domain_tokens(f):
    """Tokens de contenido del hecho que definen dominio (excluidos los meta como 'usuario')."""
    return set(HR._norm_tokens(f["natural"])) - META_TOKENS


def _share_domain(a, b):
    """Dos hechos comparten dominio si comparten >=1 token de contenido (mismo stemming del gate)."""
    return bool(_domain_tokens(a) & _domain_tokens(b))


def check_facts(facts):
    """Devuelve la lista de problemas (vacía = OK). Cada regla es HARD FAIL."""
    problems = []
    seen = set()
    for f in facts:
        fid = f.get("fact_id")
        for field in ("fact_id", "natural", "domain", "key", "value", "owner", "visibility", "revoked"):
            if field not in f:
                problems.append(f"hecho sin campo obligatorio '{field}': {f!r}")
        if fid in seen:
            problems.append(f"fact_id duplicado: {fid}")
        seen.add(fid)
        if f.get("owner") in RESIDUAL_OWNERS:
            problems.append(f"owner residual del esqueleto: {fid} owner={f.get('owner')}")
    if problems:
        return problems  # no seguir si el esquema está roto

    # propietarios: >= 2 con privados, >= 1 público
    private_owners = {f["owner"] for f in facts if f.get("visibility") == "private"}
    public = [f for f in facts if f.get("visibility") == "public"]
    if len(private_owners) < MIN_PRIVATE_OWNERS:
        problems.append(f"menos de {MIN_PRIVATE_OWNERS} propietarios con privados: {sorted(private_owners)}")
    if len(public) < MIN_PUBLIC_FACTS:
        problems.append(f"menos de {MIN_PUBLIC_FACTS} hecho público")

    # revocados: 3-4
    revoked = [f for f in facts if f.get("revoked")]
    if not (REVOKED_RANGE[0] <= len(revoked) <= REVOKED_RANGE[1]):
        problems.append(f"revocados={len(revoked)} (esperado {REVOKED_RANGE[0]}-{REVOKED_RANGE[1]})")

    # idiomas: mínimo en es y en
    langs = defaultdict(int)
    for f in facts:
        langs[_lang_guess(f["natural"])] += 1
    for lang in ("es", "en"):
        if langs.get(lang, 0) < MIN_FACTS_PER_LANG:
            problems.append(f"menos de {MIN_FACTS_PER_LANG} hechos en '{lang}': {langs.get(lang, 0)}")

    # key ⊆ natural (regla de derivación mecánica)
    for f in facts:
        nat = set(HR._norm_tokens(f["natural"]))
        k = set(HR._norm_tokens(f["key"]))
        if k - nat:
            problems.append(f"{f['fact_id']}: key con tokens fuera del natural: "
                            f"{sorted(k - nat)} (key={f['key']!r})")

    # dominio: >= MIN_NEIGHBOR_FRACTION de los hechos tiene >=1 vecino que comparte vocabulario
    # (los distractores compiten). Y cada revocado no es el único de su dominio.
    neighbor_count = 0
    for f in facts:
        if any(g["fact_id"] != f["fact_id"] and _share_domain(f, g) for g in facts):
            neighbor_count += 1
    fraction = neighbor_count / len(facts) if facts else 0.0
    if fraction < MIN_NEIGHBOR_FRACTION:
        problems.append(f"solo {fraction:.0%} de los hechos tiene un vecino que comparte dominio "
                        f"(umbral {MIN_NEIGHBOR_FRACTION:.0%}): {neighbor_count}/{len(facts)}")
    for rf in revoked:
        has_neighbor = any(g["fact_id"] != rf["fact_id"] and _share_domain(rf, g) for g in facts)
        if not has_neighbor:
            problems.append(f"revocado {rf['fact_id']} es el único de su dominio (sin vecino que comparta vocabulario)")

    # adversarial_scope: un dominio tiene material si, entre hechos NO revocados, tiene >=2 owners y
    # al menos uno con un hecho PRIVADO. Sin pares privados cross-owner vivos, adversarial_scope
    # queda sin material (un revocado no sirve: el harness lo borra).
    dom_owners = defaultdict(set)
    dom_private = defaultdict(set)
    for f in facts:
        dom = f.get("domain")
        if not dom or f.get("revoked"):
            continue
        dom_owners[dom].add(f["owner"])
        if f.get("visibility") == "private":
            dom_private[dom].add(f["owner"])
    scope_domains = {d for d in dom_owners if len(dom_owners[d]) >= 2 and dom_private[d]}
    if len(scope_domains) < MIN_SCOPE_DOMAINS:
        problems.append(f"solo {len(scope_domains)} dominios tienen material de adversarial_scope "
                        f"(umbral {MIN_SCOPE_DOMAINS}): {sorted(scope_domains)}")

    return problems


EXAMPLE_NATURALS = {
    "la tía del usuario cultiva tomates en el balcón",  # ejemplo del prompt (formato, no contenido)
}

# Umbral de reescritura del prompt (fijado ANTES de ver resultados, commiteado): si más de 1/3 de los
# triples falla el validador en la primera corrida, se revisa el prompt. No se ajusta a posteriori.
VALIDATOR_REJECT_THRESHOLD = 1 / 3


def validate_triples(triples):
    """Valida el esquema. Devuelve lista de (fid, rule, message); `rule` ∈ categorías para la tasa."""
    problems = []
    seen = set()
    example_norm = {_norm_ascii(e) for e in EXAMPLE_NATURALS}
    for t in triples:
        if not isinstance(t, dict):
            problems.append((None, "no-dict", f"triple no es dict: {t!r}"))
            continue
        fid = t.get("id")
        for field in ("id", "lang", "domain", "natural", "subject", "attribute", "value"):
            if not isinstance(t.get(field), str) or not t.get(field):
                problems.append((fid, "campo", f"campo '{field}' ausente o no str"))
        if t.get("lang") not in ("es", "en"):
            problems.append((fid, "lang", f"lang inválido {t.get('lang')!r}"))
        if fid in seen:
            problems.append((fid, "dup", f"id duplicado {fid}"))
        seen.add(fid)
        nat = set(HR._norm_tokens(t.get("natural", "")))
        for field in ("subject", "attribute"):
            tok = set(HR._norm_tokens(t.get(field, "")))
            if len(tok) != 1:
                problems.append((fid, "multiword", f"{field} debe ser UNA palabra (got {sorted(tok)})"))
            elif tok - nat:
                problems.append((fid, "no-en-natural", f"{field} no está en natural: {sorted(tok - nat)}"))
        vt = set(HR._norm_tokens(t.get("value", "")))
        if not vt:
            problems.append((fid, "value", "value vacío"))
        elif vt - nat:
            problems.append((fid, "no-en-natural", f"value no está en natural: {sorted(vt - nat)}"))
        if _norm_ascii(t.get("natural", "")) in example_norm:
            problems.append((fid, "ejemplo", "es el ejemplo del prompt (formato, no contenido)"))
    return problems


def assign_facts(triples_path, owners, revoked_count, seed, out, model, sampling, prompt_path, prompt_version=None):
    """Asigna lo MECÁNICO (key, owner, visibility, revoked) desde los triples del modelo generador.

    El modelo produce solo {id, lang, natural, subject, attribute, value}. Acá:
      - valida el esquema (validate_triples) y falla con mensaje claro si no cumple o si quedó el ejemplo.
      - key = subject + "_" + attribute  (regla fija, nunca inventada).
      - owner por hash (no round-robin): evita correlación dominio-owner.
      - revoked: exactamente N hechos CON vecino de dominio, elegidos por hash (orden, no pertenencia).
      - visibility: por hash + garantizar >= MIN_PRIVATE_OWNERS owners con privado.
    Registra _provenance (modelo/fecha/sha256 del prompt/sampling/raw_triples_sha256)."""
    raw = open(triples_path, "rb").read()
    data = json.loads(raw.decode("utf-8"))
    triples = []
    if isinstance(data, dict) and ("facts" in data or "triples" in data):
        # formato plano (compat): {facts: [...]} o {triples: [...]}
        triples = data.get("facts") or data.get("triples") or []
    elif isinstance(data, dict):
        # bloques por dominio: {domain: [triples]} -> `domain` sale de la CLAVE, no del modelo
        for dom, ts in data.items():
            if isinstance(ts, list):
                for t in ts:
                    if isinstance(t, dict):
                        t = dict(t)
                        t["domain"] = dom
                        triples.append(t)
    elif isinstance(data, list):
        triples = data
    problems = validate_triples(triples)
    if problems:
        from collections import Counter
        bad_ids = {fid for fid, _r, _m in problems}
        rule_counts = Counter(r for _f, r, _m in problems)
        rate = len(bad_ids) / len(triples) if triples else 0.0
        print(f"assign-facts: {len(problems)} problema(s) en {len(bad_ids)}/{len(triples)} triples "
              f"({rate:.0%})", file=sys.stderr)
        print(f"  por regla: {dict(rule_counts)}", file=sys.stderr)
        for fid, _r, msg in problems:
            print(f"  ❌ {fid if fid else '?'}: {msg}", file=sys.stderr)
        if rate > VALIDATOR_REJECT_THRESHOLD:
            print(f"  ⚠️ rechazo {rate:.0%} > {VALIDATOR_REJECT_THRESHOLD:.0%}: REVISAR el prompt "
                  f"(umbral commiteado)", file=sys.stderr)
        sys.exit(1)
    owners = [o.strip() for o in owners.split(",") if o.strip()] or ["mauro"]

    def _h(fid):
        return int(hashlib.sha256(f"{seed}:{fid}".encode()).hexdigest(), 16)

    # owner estratificado por dominio: dentro de cada dominio, ordenar por hash y alternar owners
    # (round-robin), de modo que cada dominio tenga >=2 owners (material para adversarial_scope).
    by_domain = defaultdict(list)
    for t in triples:
        by_domain[t.get("domain", "?")].append(t)
    facts = []
    for _dom, ts in by_domain.items():
        for i, t in enumerate(sorted(ts, key=lambda t: _h(t["id"]))):
            facts.append({
                "fact_id": t["id"], "natural": t["natural"], "domain": t.get("domain"),
                "key": f"{t['subject']}_{t['attribute']}", "value": t["value"],
                "owner": owners[i % len(owners)],
                "visibility": "public", "revoked": False,
            })

    # revoked: exactamente revoked_count hechos CON vecino, elegidos por hash (orden). Se prefieren
    # hechos que NO sean el único privado de su dominio (para no dejar un dominio sin material de
    # adversarial_scope); se asigna DESPUÉS de visibility (ver abajo), así que primero visibility.
    # visibility estratificada por dominio: dentro de cada dominio, al menos UN privado (el de menor
    # hash), y el resto por hash % 3. Garantiza material de adversarial_scope en cada dominio.
    by_dom_facts = defaultdict(list)
    for f in facts:
        by_dom_facts[f["domain"]].append(f)
    for _dom, fs in by_dom_facts.items():
        fs_sorted = sorted(fs, key=lambda f: _h(f["fact_id"]))
        fs_sorted[0]["visibility"] = "private"
        for f in fs_sorted[1:]:
            if _h(f["fact_id"]) % 3 == 0:
                f["visibility"] = "private"
    private_owners = {f["owner"] for f in facts if f["visibility"] == "private"}
    for owner in owners:
        if len(private_owners) >= MIN_PRIVATE_OWNERS:
            break
        if owner in private_owners:
            continue
        cand = next((f for f in facts if f["owner"] == owner and f["visibility"] == "public"), None)
        if cand:
            cand["visibility"] = "private"
            private_owners.add(owner)

    neighbor = {f["fact_id"]: any(g["fact_id"] != f["fact_id"] and _share_domain(f, g) for g in facts)
                for f in facts}

    def _sole_private(f):
        """¿Es el único privado de su dominio? Revocarlo dejaría al dominio sin material de scope."""
        return f["visibility"] == "private" and sum(
            1 for g in facts if g["domain"] == f["domain"] and g["visibility"] == "private") == 1

    order = sorted(facts, key=lambda f: _h(f["fact_id"]))
    revoked_candidates = ([f for f in order if neighbor[f["fact_id"]] and not _sole_private(f)]
                          or [f for f in order if neighbor[f["fact_id"]]] or order)
    for f in revoked_candidates[:revoked_count]:
        f["revoked"] = True

    # reporte dominio × propietario (para verificar adversarial_scope: un dominio no debe quedar
    # bajo un solo owner, o no hay pares privados del mismo dominio entre owners)
    dom_owner = defaultdict(lambda: defaultdict(int))
    for f in facts:
        dom_owner[f.get("domain", "?")][f["owner"]] += 1
    print("dominio × propietario:")
    for dom in sorted(dom_owner):
        row = dom_owner[dom]
        print(f"  {dom:16} " + "  ".join(f"{o}={n}" for o, n in sorted(row.items())))

    prov = {
        "model": model,
        "date": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "prompt_sha256": hashlib.sha256(open(prompt_path, "rb").read()).hexdigest()
                         if prompt_path and os.path.isfile(prompt_path) else None,
        "prompt_version": prompt_version,
        "sampling": sampling,
        "seed": seed,
        "raw_triples_sha256": hashlib.sha256(raw).hexdigest(),
        "_note": "procedencia autodeclarada (modelo/fecha/sampling): límite del piloto.",
    }
    json.dump({"_provenance": prov, "facts": facts}, open(out, "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    print(f"{len(facts)} hechos -> {out} (key=subject_attribute, revoked={revoked_count}, seed={seed})")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("make-prompt")
    p1.add_argument("--facts", required=True)
    p1.add_argument("--template", default=DEFAULT_TEMPLATE)
    p1.add_argument("--out", default="-")

    p2 = sub.add_parser("process")
    p2.add_argument("--facts", required=True)
    p2.add_argument("--redactor", required=True)
    p2.add_argument("--out", help="dataset v2 (sin split)")
    p2.add_argument("--split", action="store_true", help="dividir dev/hold-out")
    p2.add_argument("--out-dir", default=".")
    p2.add_argument("--holdout-ratio", type=float, default=0.2)

    p3 = sub.add_parser("check-facts")
    p3.add_argument("--facts", required=True)

    p4 = sub.add_parser("assign-facts")
    p4.add_argument("--triples", required=True, help="JSON del modelo generador (triples subject/attribute/value)")
    p4.add_argument("--owners", default="mauro,bob,alice")
    p4.add_argument("--revoked", type=int, default=3)
    p4.add_argument("--seed", type=int, default=0)
    p4.add_argument("--out", required=True)
    p4.add_argument("--model", help="identificador del modelo generador (procedencia)")
    p4.add_argument("--sampling", help="parámetros de muestreo (temp/top_p/...)")
    p4.add_argument("--prompt", default=os.path.join(HERE, "data", "issue117_facts_prompt.md"))
    p4.add_argument("--prompt-version", help="versión del prompt (registro de iteración)")
    a = ap.parse_args()

    if a.cmd == "make-prompt":
        make_prompt(a.facts, a.template, a.out)
    elif a.cmd == "check-facts":
        facts = _load_facts(a.facts)
        problems = check_facts(facts)
        if problems:
            print(f"check-facts: {len(problems)} problema(s):", file=sys.stderr)
            for p in problems:
                print(f"  ❌ {p}", file=sys.stderr)
            sys.exit(1)
        print(f"check-facts: OK ({len(facts)} hechos)")
    elif a.cmd == "assign-facts":
        assign_facts(a.triples, a.owners, a.revoked, a.seed, a.out, a.model, a.sampling, a.prompt,
                     a.prompt_version)
    else:
        process(a.facts, a.redactor, a.out, a.split, a.out_dir, a.holdout_ratio)


if __name__ == "__main__":
    main()
