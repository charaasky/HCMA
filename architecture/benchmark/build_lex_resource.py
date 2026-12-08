#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""build_lex_resource.py — recurso léxico ES↔EN congelado para issue117_synth.py.

Construye el JSON que consume `DictLexResource` de `issue117_synth.py`:

    {syn: {lang: {word: [syn]}}, trans: {es: {word: [en]}, en: {word: [es]}}}

de forma DETERMINISTA desde Open Multilingual WordNet (OMW) + WordNet (Princeton), usando el mapeo
ILI (cada synset español comparte offset-pos con su synset inglés). No llama a ningún modelo: para una
versión fija de OMW/WordNet y una lista fija de lemas, la salida es bit a bit reproducible.

Reglas:
  - `syn[lang][w]` = otros lemas del MISMO synset, en el MISMO idioma (sinónimos).
  - `trans[es][w]` = lemas ingleses del mismo synset (traducción); `trans[en][w]` al revés.
  - Solo lemas de UNA palabra (se descartan compuestos `perro_domestico`), alfabéticos, len>=2.
  - Se normaliza a minúsculas conservando tildes (el gate las quita al matchear).
  - **PRIMER sentido**: se usa `wn.synsets(w, lang)[0]` por palabra (desambiguación por orden de
    synset, no por orden alfabético). Sin esto, mezclar todos los sentidos produce basura
    ("perro"→"bribón"/"cabrón", "gato"→"oruga", "banco"→"sandbank"/"school"). No es perfecto:
    el orden de OMW es por offset de PWN, así que quedan errores ("peso"→"shot", "banco" es
    genuinamente ambiguo). Se asume y se mitiga con revisión humana en docs/issue117_arms.md.
  - Se ordena y deduplica para que la salida sea estable.

NO es un fallback: `MinLexResource` (en issue117_synth.py) es el fallback SOLO para testear el
código; este script produce el recurso REAL. Si no hay datos en español (OMW no descargado), FALLA
CERRADO con el comando para descargarlo.

Uso:
  # descarga OMW/WordNet a un directorio privado y genera el JSON (imprime su sha256)
  python3 architecture/benchmark/build_lex_resource.py \
      --nltk-dir .nltk_data \
      --out architecture/benchmark/data/lex_resource.json

  # si ya descargaste antes, sin reintentar la descarga:
  python3 architecture/benchmark/build_lex_resource.py \
      --nltk-dir .nltk_data --no-download \
      --out architecture/benchmark/data/lex_resource.json

El archivo de salida se PINEA en hcma_attest.py (PINNED) para que un cambio en el recurso congelado
rompa la atestación.
"""
import argparse
import hashlib
import json
import os
import sys

OMW_IDS = ("omw-2.0", "omw-1.4")  # NLTK 3.10 usa omw-2.0; versiones viejas, omw-1.4


def _download(d):
    import nltk
    nltk.data.path.insert(0, os.path.abspath(d))
    for id_ in ("wordnet",) + OMW_IDS:
        try:
            nltk.download(id_, download_dir=os.path.abspath(d), quiet=False)
        except Exception as e:  # noqa: BLE001
            print(f"  ⚠️ descarga de {id_} falló: {e}", file=sys.stderr)


def _clean(w):
    w = w.lower().strip()
    if "_" in w or " " in w:
        return None
    if not w or len(w) < 2:
        return None
    if any(not (c.isalpha() or c in "ñáéíóúü") for c in w):
        return None
    return w


def build():
    from nltk.corpus import wordnet as wn

    syn = {"es": {}, "en": {}}
    trans = {"es": {}, "en": {}}

    def add(dst, key, val):
        if key and val and val != key:
            dst.setdefault(key, set()).add(val)

    # 1. enumerar lemas de una palabra (ES y EN)
    es_words, en_words = set(), set()
    for ss in wn.all_synsets():
        for l in ss.lemmas(lang="spa"):
            w = _clean(l.name())
            if w:
                es_words.add(w)
        for l in ss.lemmas(lang="eng"):
            w = _clean(l.name())
            if w:
                en_words.add(w)

    # 2. PRIMER sentido por palabra (wn.synsets devuelve el synset dominante primero).
    def _first(word, lang):
        ss = wn.synsets(word, lang=lang) if lang == "spa" else wn.synsets(word)
        return ss[0] if ss else None

    for w in es_words:
        ss = _first(w, "spa")
        if not ss:
            continue
        same = [x for x in (_clean(l.name()) for l in ss.lemmas(lang="spa")) if x]
        cross = [x for x in (_clean(l.name()) for l in ss.lemmas(lang="eng")) if x]
        for v in same:
            add(syn["es"], w, v)
        for v in cross:
            add(trans["es"], w, v)
    for w in en_words:
        ss = _first(w, "eng")
        if not ss:
            continue
        same = [x for x in (_clean(l.name()) for l in ss.lemmas(lang="eng")) if x]
        cross = [x for x in (_clean(l.name()) for l in ss.lemmas(lang="spa")) if x]
        for v in same:
            add(syn["en"], w, v)
        for v in cross:
            add(trans["en"], w, v)

    if not trans["es"]:
        print("❌ sin datos en español: OMW no está descargado o no cargó.", file=sys.stderr)
        print("   Corré: python3 -m nltk.downloader omw-2.0 wordnet  (o --nltk-dir DIR)", file=sys.stderr)
        sys.exit(1)

    out = {
        "syn": {lang: {w: sorted(v) for w, v in syn[lang].items()} for lang in ("es", "en")},
        "trans": {lang: {w: sorted(v) for w, v in trans[lang].items()} for lang in ("es", "en")},
    }
    print(f"  lemas es={len(es_words)} en={len(en_words)}  "
          f"(syn es={len(out['syn']['es'])} en={len(out['syn']['en'])}, "
          f"trans es={len(out['trans']['es'])} en={len(out['trans']['en'])}) — PRIMER sentido")
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--nltk-dir", default=".nltk_data")
    ap.add_argument("--no-download", action="store_true")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()

    d = os.path.abspath(a.nltk_dir)
    import nltk
    nltk.data.path.insert(0, d)
    if not a.no_download:
        _download(d)

    out = build()
    s = json.dumps(out, ensure_ascii=False, indent=2, sort_keys=True)
    with open(a.out, "w", encoding="utf-8") as fh:
        fh.write(s)
    print(f"sha256={hashlib.sha256(s.encode('utf-8')).hexdigest()}")
    print(f"→ {a.out} ({len(s)} bytes)")


if __name__ == "__main__":
    main()
