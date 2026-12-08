#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""import_facts.py — hechos #117 desde Wikidata (determinista, NO autoproducidos).

Emite triples `{id, lang, natural, subject, attribute, value}` agrupados por dominio, en el formato
que consume `issue117_generate.py assign-facts` (bloques `{domain: [triples]}`). Después:
  assign-facts  → key/owner/visibility/revoked
  check-facts   → valida el esquema + reglas
  issue117_synth → consultas por categoría

Fuente: Wikidata vía SPARQL (query.wikidata.org), con un conjunto fijo de propiedades. NO redacta
hechos el autor ni un modelo: los datos salen de la base externa y se mapean con plantillas fijas.

Reglas de construcción (para cumplir `validate_triples`):
  - `subject` y `value` son la etiqueta (label) de Wikidata, en UNA palabra.
  - `attribute` es una palabra fija por propiedad (p.ej. `color`, `country`).
  - `natural` se arma con plantilla por idioma, de modo que subject/attribute/value aparezcan
    literalmente: EN "the {attr} of {subject} is {value}" · ES "el {attr} de {subject} es {value}".
  - Cada item emite UNA fact, en ES o EN (alternado por hash del item), para que el set tenga ambos
    idiomas sin duplicar el mismo hecho (así `cross_lingual` mide recuperación entre idiomas y no
    contra un duplicado en el idioma destino).

Límites conocidos (ver docs/issue117_format.md):
  - Hechos enciclopédicos, no "memoria personal": sirven como distractores y material cross-lingual,
    no como réplica exacta del dominio de HCMA.
  - `color` es cognado ES↔EN (`color`/`color`): cross-lingual con esa propiedad es débil. Se
    prefieren atributos no cognados (`country`/`país`).

PersonaChat queda PENDIENTE (fuente no confirmada): su texto libre no se presta al triple
sujeto/atributo/valor de UNA palabra sin un extractor que hoy no está especificado.

Uso:
  python3 architecture/benchmark/import_facts.py \
      --out architecture/benchmark/data/issue117_facts_raw.json \
      --limit 300
"""
import argparse
import hashlib
import json
import os
import sys
import unicodedata

# propiedad -> (attribute_en, attribute_es, domain, template_en, template_es)
# Los atributos no cognados (country/país) dan cross-lingual real; color/material son cognados.
PROPERTIES = {
    "P27": {"attr_en": "country", "attr_es": "país", "domain": "paises"},
    "P462": {"attr_en": "color", "attr_es": "color", "domain": "colores"},
    "P186": {"attr_en": "material", "attr_es": "material", "domain": "materiales"},
}

TEMPLATE_EN = "the {attr} of {subject} is {value}"
TEMPLATE_ES = "el {attr} de {subject} es {value}"

SPARQL_ENDPOINT = "https://query.wikidata.org/sparql"
USER_AGENT = "HCMA/1.0 issue117-facts-import (deterministic facts; contact: repo owner)"


def _single(w):
    w = (w or "").strip()
    if not w:
        return None
    # UNA palabra = corrida máxima de L/N/M (el mismo criterio de `word_tokens` del gate):
    # rechaza espacios, guiones, apóstrofos, etc. ("Boo-chan" -> dos tokens).
    if any(unicodedata.category(c)[0] not in "LNM" for c in w):
        return None
    return w


def _h(s):
    return int.from_bytes(hashlib.sha256(s.encode("utf-8")).digest()[:1], "big")


def build_triples(rows, cfg, seed=0):
    """rows: lista de {qid, item_en, item_es, value_en, value_es}. Devuelve triples (UNA fact por
    item, idioma alternado por hash del item para balancear es/en). Se dedupe por item: un item de
    Wikidata con varios valores de la misma propiedad queda con UN solo hecho."""
    triples = []
    seen = set()
    for row in rows:
        qid = row.get("qid") or (row.get("item_en") or row.get("item_es") or "")
        if not qid or qid in seen:
            continue
        en = _single(row.get("item_en")) and _single(row.get("value_en"))
        es = _single(row.get("item_es")) and _single(row.get("value_es"))
        # elige idioma alternado; si no hay label en ese idioma, usa el otro
        want = "es" if _h(qid) % 2 == 0 else "en"
        if want == "es" and es:
            lang, subject, value = "es", _single(row["item_es"]), _single(row["value_es"])
        elif want == "en" and en:
            lang, subject, value = "en", _single(row["item_en"]), _single(row["value_en"])
        elif es:
            lang, subject, value = "es", _single(row["item_es"]), _single(row["value_es"])
        elif en:
            lang, subject, value = "en", _single(row["item_en"]), _single(row["value_en"])
        else:
            continue
        attr = cfg["attr_es"] if lang == "es" else cfg["attr_en"]
        tpl = TEMPLATE_ES if lang == "es" else TEMPLATE_EN
        natural = tpl.format(attr=attr, subject=subject, value=value)
        fid = "w" + hashlib.sha256((cfg["domain"] + "|" + qid).encode()).hexdigest()[:10]
        seen.add(qid)
        triples.append({"id": fid, "lang": lang, "natural": natural,
                        "subject": subject, "attribute": attr, "value": value})
    return triples


def _sparql(pid, limit):
    import requests
    q = f"""
    SELECT ?item ?item_en ?item_es ?value ?value_en ?value_es WHERE {{
      ?item wdt:{pid} ?value .
      ?item rdfs:label ?item_en . FILTER(lang(?item_en) = "en")
      OPTIONAL {{ ?item rdfs:label ?item_es . FILTER(lang(?item_es) = "es") }}
      ?value rdfs:label ?value_en . FILTER(lang(?value_en) = "en")
      OPTIONAL {{ ?value rdfs:label ?value_es . FILTER(lang(?value_es) = "es") }}
    }}
    LIMIT {int(limit)}
    """
    r = requests.get(SPARQL_ENDPOINT, params={"query": q, "format": "json"},
                     headers={"User-Agent": USER_AGENT, "Accept": "application/sparql-results+json"},
                     timeout=120)
    r.raise_for_status()
    rows = []
    for b in r.json()["results"]["bindings"]:
        item_uri = b.get("item", {}).get("value", "")
        rows.append({"qid": item_uri.rsplit("/", 1)[-1] if item_uri else "",
                     "item_en": b.get("item_en", {}).get("value"),
                     "item_es": b.get("item_es", {}).get("value"),
                     "value_en": b.get("value_en", {}).get("value"),
                     "value_es": b.get("value_es", {}).get("value")})
    return rows


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--limit", type=int, default=300)
    ap.add_argument("--properties", default=",".join(PROPERTIES))
    ap.add_argument("--rows", help="JSON de filas ya descargadas (sin red); para test/repro")
    a = ap.parse_args()

    out = {}
    if a.rows:
        rows_by_pid = json.load(open(a.rows, encoding="utf-8"))
    else:
        rows_by_pid = {}
        for pid in a.properties.split(","):
            pid = pid.strip()
            if pid not in PROPERTIES:
                print(f"❌ propiedad desconocida (agregala a PROPERTIES): {pid}", file=sys.stderr)
                sys.exit(1)
            try:
                rows_by_pid[pid] = _sparql(pid, a.limit)
                print(f"  {pid}: {len(rows_by_pid[pid])} filas")
            except Exception as e:  # noqa: BLE001
                print(f"❌ SPARQL {pid} falló (¿sin red?): {e}", file=sys.stderr)
                print("   Descargá las filas a mano y pasá --rows para reproducir sin red.", file=sys.stderr)
                sys.exit(1)

    for pid, rows in rows_by_pid.items():
        cfg = PROPERTIES[pid]
        triples = build_triples(rows, cfg)
        out[cfg["domain"]] = triples
        print(f"  {cfg['domain']}: {len(triples)} triples")

    total = sum(len(v) for v in out.values())
    if total == 0:
        print("❌ 0 triples emitidos (labels multi-palabra o faltantes).", file=sys.stderr)
        sys.exit(1)
    json.dump(out, open(a.out, "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    print(f"→ {a.out} ({total} triples en {len(out)} dominios)")


if __name__ == "__main__":
    main()
