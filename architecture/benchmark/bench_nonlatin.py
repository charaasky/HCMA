#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_nonlatin.py — smoke de cobertura no-latina del retriever (issue #117, dimensión nonlatin).

Verifica, sobre 5 scripts no-latinos (cirílico, árabe, CJK, devanagari, griego), si:
  - el gate léxico da RECALL_PURO con el texto SEGMENTADO (y dónde falla: CJK sin espacios = 1 token);
  - el modo 'char' (n-gramas de caracteres Unicode) recupera una consulta con errata;
  - el modo 'sparse' (FTS5) la recupera (no debería, es léxico por palabra).

No mide el dense acá (requiere .venv-semantic + modelo): el dense es `paraphrase-multilingual-
MiniLM-L12-v2` (XLM-R, ~100 lenguas) y cubre los 5 scripts — ver la corrida ad-hoc en el historial.

Es un SMOKE (5 hechos), no evidencia de utilidad: solo confirma que el retriever no colapsa en
scripts no-latinos. El dato que importa es que `char` cubre todos los scripts porque opera por
code points y no necesita segmentación de palabras.

Uso:
  python3 architecture/benchmark/bench_nonlatin.py
"""
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
DASH = os.path.abspath(os.path.join(HERE, "..", "dashboard"))
for p in (SCRIPTS, DASH):
    if p not in sys.path:
        sys.path.insert(0, p)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as HR  # noqa: E402
import memory_context as MC  # noqa: E402

# (code, script, natural, key(subject_atributo), value, consulta_con_errata)
LANGS = [
    ("ru", "cirílico",    "цвет собаки серый",          "собаки_цвет", "серый", "цвет собки"),
    ("ar", "árabe",       "لون الكلب رمادي",            "الكلب_لون",   "رمادي", "لون الكللب"),
    ("zh", "chino (CJK)", "狗的颜色是灰色",              "狗_颜色",     "灰色",  "狗的颜色是灰巴"),
    ("hi", "devanagari",  "कुत्ते का रंग ग्रे है",      "कुत्ते_रंग",  "ग्रे",  "रंग कुत्त"),
    ("el", "griego",      "το χρώμα του σκύλου είναι γκρι", "σκύλου_χρώμα", "γκρι", "χρώμα σκυλου"),
]


def main():
    fd, db = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    m = HCMAMemorySQLite(db, create_schema=True)
    for code, _script, nat, key, val, _typo in LANGS:
        m.write(key, val, source="usuario", verified=True)
    MC.MEMORY_DB = db

    print("== smoke nonlatin (gate + char + sparse) ==\n")
    print(f"{'lang':6} {'script':14} {'gate(segmentado)':18} {'gate(raw)':12} "
          f"{'char(typo)':12} {'sparse(typo)':14}")
    char_ok = 0
    for code, script, nat, key, val, typo in LANGS:
        subj, attr = key.split("_", 1)
        # gate con texto SEGMENTADO (attr + subj, separados): lo que debería dar RECALL_PURO
        dec_seg = HR.resolve(f"{attr} {subj}", m, top_k=5)
        gate_seg = "RECALL_PURO" if dec_seg["tipo"] == "RECALL_PURO" else dec_seg["tipo"]
        # gate con el natural RAW (sin segmentar): acá CJK colapsa a 1 token
        dec_raw = HR.resolve(nat, m, top_k=5)
        gate_raw = "RECALL_PURO" if dec_raw["tipo"] == "RECALL_PURO" else dec_raw["tipo"]
        # char sobre la errata
        hits = MC.retrieve_semantic(typo, top_k=5, usuario=None, modo="char")
        char_hit = key in [h["key"] for h in hits]
        # sparse sobre la errata
        hits_s = MC.retrieve_semantic(typo, top_k=5, usuario=None, modo="sparse")
        sparse_hit = key in [h["key"] for h in hits_s]
        if char_hit:
            char_ok += 1
        print(f"{code:6} {script:14} {gate_seg:18} {gate_raw:12} "
              f"{'OK' if char_hit else 'FAIL':12} {'OK' if sparse_hit else 'no':14}")

    print(f"\nchar cubre {char_ok}/{len(LANGS)} scripts no-latinos")
    m.close()
    os.remove(db)
    sys.exit(0 if char_ok == len(LANGS) else 1)


if __name__ == "__main__":
    main()
