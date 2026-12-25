#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""import_longmemeval.py — hechos #117 desde LongMemEval (longmemeval-cleaned, MIT).

Convierte el split `longmemeval_s_cleaned` a un set `version: 2` que consume `bench_117.py`, para
medir el hueco NO_HIT del gate léxico y cuánto cierra el retriever (BM25 + MiniLM) sobre memoria
conversacional REAL.

Mapeo (defendible, sin leakage):
  - Hecho = TURNO (no triple sujeto/atributo/valor). `value` = texto crudo del turno (`content`),
    NUNCA el campo `answer` (ground-truth). `key` = id estable del turno (no filtra la respuesta).
  - Se indexan TODOS los turnos: needles (`has_answer=true`) y distractores (`has_answer=false`),
    para que el retriever busque sobre el haystack real (sin recall@k inflado).
  - Consulta = pregunta natural, categoría `paraphrase_no_hit` (el gate léxico debe dar NO_HIT).
  - `fact_id` de la consulta = primer turno needle (`has_answer=true`) de la muestra.

Uso:
  python3 architecture/benchmark/import_longmemeval.py \
      --input /tmp/longmemeval_s_cleaned.json --out /tmp/issue117_lme.json \
      --n 200 --seed 42
"""
import argparse
import hashlib
import json
import random

# Espejo de `hcma._core.sqlite_memory._is_sentinel`: un valor que es solo puntuación/vacío o un
# "no sé" no es un hecho (no se indexa). Los needles (has_answer=true) nunca caen acá.
_SENTINEL_VALUES = {
    "desconocido", "desconocida", "no sé", "no se", "no lo sé", "no lo se",
    "n/a", "na", "none", "null", "sin datos", "sin dato", "no sabe",
    "unknown", "i don't know", "i do not know", "no data", "not available",
}


def _is_sentinel(value):
    if not isinstance(value, str):
        return False
    v = " ".join(value.lower().split()).strip(".?¿!¡ ")
    return (not v) or (v in _SENTINEL_VALUES)


def _sample_stratified(samples, n, seed):
    """Muestreo estratificado por `question_type` (proporcional, semilla fija)."""
    rng = random.Random(seed)
    by_type = {}
    for s in samples:
        by_type.setdefault(s.get("question_type", "?"), []).append(s)
    counts = {k: len(v) for k, v in by_type.items()}
    total = sum(counts.values())
    # cuotas proporcionales (largest remainder)
    quotas = {k: int(v * n / total) for k, v in counts.items()}
    leftover = n - sum(quotas.values())
    order = sorted(counts, key=lambda k: -(counts[k] * n / total - quotas[k]))
    for k in order[:leftover]:
        quotas[k] += 1
    out = []
    for k, pool in sorted(by_type.items()):
        idx = list(range(len(pool)))
        rng.shuffle(idx)
        out.extend(pool[i] for i in idx[:quotas[k]])
    rng.shuffle(out)
    return out


def _turn_id(qid, si, ti):
    return f"{qid}__s{si}_t{ti}"


def build(samples):
    """Devuelve el doc #117 {version, facts, key_map, queries}."""
    facts, key_map, queries = [], {}, []
    n_needles = 0
    n_distractors = 0
    n_abstain = 0
    for q in samples:
        qid = q.get("question_id", "?")
        turns = []  # (fid, content, is_needle)
        for si, sess in enumerate(q.get("haystack_sessions", [])):
            for ti, t in enumerate(sess):
                content = t.get("content") or ""
                if _is_sentinel(content):
                    continue
                turns.append((_turn_id(qid, si, ti), content, bool(t.get("has_answer", False))))
        needles = [fid for fid, _, is_n in turns if is_n]
        if not needles:
            n_abstain += 1
            continue  # abstention (respuesta "no mencionado"): no hay needle que recuperar
        for fid, content, is_needle in turns:
            facts.append({"fact_id": fid, "natural": content, "owner": "user",
                          "visibility": "public", "revoked": False})
            key_map[fid] = {"key": fid, "value": content}
            if is_needle:
                n_needles += 1
            else:
                n_distractors += 1
        queries.append({
            "id": "q_" + qid, "category": "paraphrase_no_hit",
            "fact_id": needles[0], "querier": "user",
            "prompt": q.get("question", ""), "ambiguous": False,
        })
    return {"version": 2, "facts": facts, "key_map": key_map, "queries": queries,
            "_stats": {"n_samples": len(samples), "n_abstain": n_abstain, "n_turns": len(facts),
                       "n_needles": n_needles, "n_distractors": n_distractors}}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--input", required=True, help="JSON de longmemeval_s_cleaned (lista de 500)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--n", type=int, default=200)
    ap.add_argument("--seed", type=int, default=42)
    a = ap.parse_args()

    with open(a.input, encoding="utf-8") as f:
        samples = json.load(f)
    sel = _sample_stratified(samples, a.n, a.seed)
    doc = build(sel)
    stats = doc.pop("_stats")
    with open(a.out, "w", encoding="utf-8") as f:
        json.dump(doc, f, ensure_ascii=False)
    print(f"muestra={stats['n_samples']}  abstention={stats['n_abstain']}  "
          f"turnos={stats['n_turns']}  needles={stats['n_needles']}  "
          f"distractores={stats['n_distractors']}")
    print(f"sha256(doc) = {hashlib.sha256(json.dumps(doc, ensure_ascii=False, sort_keys=True).encode()).hexdigest()}")
    print(f"→ {a.out}")


if __name__ == "__main__":
    main()
