#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_miracl.py — benchmark REAL de recuperación multilingüe (MIRACL dev).

Compara tres recuperadores sobre MIRACL (corpus de pasajes de Wikipedia, 18 idiomas):
  - sparse: BM25 (rank_bm25)
  - dense:  MiniLM multilingüe (coseno)
  - hybrid: reciprocal-rank fusion

Métricas: recall@10, recall@20, MRR@10, nDCG@10.

El corpus por idioma es ~10.5M de pasajes: embeberlo entero en CPU es inviable. Por eso se
construye un POOL subsampleado = TODOS los pasajes relevantes (qrels) + N distractor uniformes.
Esto preserva el orden relativo de los recuperadores pero deja los recall ABSOLUTOS optimistas
(la pool es más chica que el corpus real). Se reporta N y se declara la limitación.

Uso:  .venv-semantic/bin/python architecture/benchmark/bench_miracl.py --lang es --distractors 30000
"""
import argparse
import gzip
import json
import math
import os
import random
import re
import sys
import time
from collections import defaultdict

from huggingface_hub import hf_hub_download, HfApi

DEFAULT_MODEL = "paraphrase-multilingual-MiniLM-L12-v2"
TOP_K = 100  # recuperar top-100 (para RRF); score @10/@20


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def _download(lang):
    _log(f"[1/5] descargando topics+qrels ({lang}) ...")
    topics = hf_hub_download("miracl/miracl",
                             f"miracl-v1.0-{lang}/topics/topics.miracl-v1.0-{lang}-dev.tsv",
                             repo_type="dataset")
    qrels = hf_hub_download("miracl/miracl",
                            f"miracl-v1.0-{lang}/qrels/qrels.miracl-v1.0-{lang}-dev.tsv",
                            repo_type="dataset")
    _log("[2/5] listando shards del corpus ...")
    api = HfApi()
    info = api.dataset_info("miracl/miracl-corpus", files_metadata=True)
    shards = [f.rfilename for f in info.siblings
              if f"miracl-corpus-v1.0-{lang}/" in f.rfilename and f.rfilename.endswith(".jsonl.gz")]
    _log(f"    {len(shards)} shards")
    return topics, qrels, shards


def _load_topics(path):
    q = {}
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if not line:
            continue
        qid, text = line.split("\t", 1)
        q[qid] = text
    return q


def _load_qrels_positives(path):
    pos = defaultdict(set)
    for line in open(path, encoding="utf-8"):
        parts = line.rstrip("\n").split()
        qid, docid, relv = parts[0], parts[2], int(parts[3])
        if relv > 0:
            pos[qid].add(docid)
    return pos


def _tokenize(s):
    return re.findall(r"\w+", s.lower())


def _build_pool(shards, positives, n_distractors, seed):
    """Pool = todos los pasajes positivos + n_distractors uniformes (reservoir)."""
    _log(f"[3/5] construyendo pool (positivos + {n_distractors} distractores) ...")
    all_pos = {d for s in positives.values() for d in s}
    positive_docs = {}
    reservoir = []
    seen = 0
    for i, shard in enumerate(shards):
        path = hf_hub_download("miracl/miracl-corpus", shard, repo_type="dataset")
        with gzip.open(path, "rt", encoding="utf-8") as f:
            for line in f:
                d = json.loads(line)
                docid = d.get("docid", "")
                text = ((d.get("title") or "") + " " + (d.get("text") or "")).strip()
                if docid in all_pos and docid not in positive_docs:
                    positive_docs[docid] = text
                # reservoir sampling de distractores (uniforme, una pasada)
                seen += 1
                if len(reservoir) < n_distractors:
                    reservoir.append((docid, text))
                else:
                    j = random.randrange(seen)
                    if j < n_distractors:
                        reservoir[j] = (docid, text)
        _log(f"    shard {i+1}/{len(shards)} ok")
    # quitar positivos del reservoir (para no duplicar)
    reservoir = [(d, t) for d, t in reservoir if d not in positive_docs]
    docs = [(d, positive_docs[d]) for d in sorted(positive_docs)]
    docs += reservoir
    return docs


def _rrf(rankings, k=60):
    scores = defaultdict(float)
    for ranking in rankings:
        for rank, docid in enumerate(ranking):
            scores[docid] += 1.0 / (k + rank + 1)
    return sorted(scores, key=lambda d: -scores[d])


def _score(retrievals, positives, top_k_eval=(10, 20)):
    """retrievals: {qid: [docid,...]} top-100. Devuelve recall@k, MRR@10, nDCG@10."""
    ks = sorted(top_k_eval)
    recall = {k: [] for k in ks}
    mrr = []
    ndcg = []
    for qid, ranking in retrievals.items():
        rel = positives.get(qid, set())
        for k in ks:
            top = ranking[:k]
            hit = any(d in rel for d in top)
            recall[k].append(hit)
        # MRR@10
        rr = 0.0
        for i, d in enumerate(ranking[:10], 1):
            if d in rel:
                rr = 1.0 / i
                break
        mrr.append(rr)
        # nDCG@10 (binario)
        dcg = 0.0
        for i, d in enumerate(ranking[:10], 1):
            if d in rel:
                dcg += 1.0 / math.log2(i + 1)
        ideal = sum(1.0 / math.log2(i + 1) for i in range(1, min(len(rel), 10) + 1))
        ndcg.append(dcg / ideal if ideal else 0.0)
    n = len(retrievals)
    out = {f"recall@{k}": sum(v) / n for k, v in recall.items()}
    for k in ks:
        lo, hi = _wilson(out[f"recall@{k}"], n)
        out[f"recall@{k}_ci95"] = (lo, hi)
    out["mrr@10"] = sum(mrr) / n
    out["ndcg@10"] = sum(ndcg) / n
    out["n_queries"] = n
    return out


def _wilson(mean, n, z=1.96):
    """Intervalo de confianza 95% (Wilson) para una proporción binomial (recall@k es hit/no-hit)."""
    if n == 0:
        return (0.0, 0.0)
    p = mean
    denom = 1 + z * z / n
    center = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lang", default="es")
    ap.add_argument("--distractors", type=int, default=30000)
    ap.add_argument("--model", default=DEFAULT_MODEL)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--max-shards", type=int, default=None,
                    help="limitar a los primeros N shards del corpus (subset más chico)")
    args = ap.parse_args()
    random.seed(args.seed)

    topics_path, qrels_path, shards = _download(args.lang)
    if args.max_shards:
        shards = shards[:args.max_shards]
        _log(f"    subset: {len(shards)} shards (de {args.max_shards} pedidos)")
    topics = _load_topics(topics_path)
    positives = _load_qrels_positives(qrels_path)
    docs = _build_pool(shards, positives, args.distractors, args.seed)
    pool_docids = {d for d, _ in docs}
    n_pos = sum(1 for qid in topics if positives.get(qid))
    n_covered = sum(1 for qid in topics
                    if positives.get(qid) and (positives[qid] & pool_docids))
    _log(f"    positive coverage: {n_covered}/{n_pos} queries con >=1 relevante en la pool")
    docids = [d for d, _ in docs]
    texts = [t for _, t in docs]
    _log(f"    pool: {len(docs)} pasajes ({len({d for s in positives.values() for d in s})} positivos + {len(docs)-len({d for s in positives.values() for d in s})} distractores)")

    # ── sparse: BM25 ──
    _log("[4/5] indexando BM25 + dense ...")
    from rank_bm25 import BM25Okapi
    corpus_tok = [_tokenize(t) for t in texts]
    bm25 = BM25Okapi(corpus_tok)

    # ── dense: MiniLM ──
    from sentence_transformers import SentenceTransformer
    import numpy as np
    model = SentenceTransformer(args.model)
    embs = model.encode(texts, normalize_embeddings=True, convert_to_numpy=True, show_progress_bar=True)

    # ── recuperación ──
    _log("[5/5] recuperando + evaluando ...")
    sparse_r, dense_r, hybrid_r = {}, {}, {}
    t0 = time.time()
    for qid, query in topics.items():
        qt = _tokenize(query)
        s_scores = bm25.get_scores(qt)
        s_order = np.argsort(-s_scores, kind="stable")[:TOP_K]
        sparse_r[qid] = [docids[i] for i in s_order]

        qemb = model.encode([query], normalize_embeddings=True, convert_to_numpy=True)[0]
        d_scores = embs @ qemb
        d_order = np.argsort(-d_scores, kind="stable")[:TOP_K]
        dense_r[qid] = [docids[i] for i in d_order]

        hybrid_r[qid] = _rrf([sparse_r[qid], dense_r[qid]])[:TOP_K]
    _log(f"    {len(topics)} queries en {time.time()-t0:.1f}s")

    print(f"\n== MIRACL {args.lang} dev — pool subsampleada (distractores={args.distractors}, "
          f"shards={len(shards)}) ==")
    print(f"   positive coverage: {n_covered}/{n_pos} queries con >=1 relevante en la pool")
    import hashlib
    topics_hash = hashlib.sha256(open(topics_path, "rb").read()).hexdigest()
    print(f"   topics sha256 (congelar/atestiguar): {topics_hash}")
    print("   ALCANCE: MIRACL mide recuperación de PASAJES (BM25/dense/hybrid), NO el gate de HCMA")
    print("   (lookup de clave de hechos). El recall es sobre pool subsampleada = techo del benchmark,")
    print("   no mérito del sistema. La métrica HCMA-específica (falsos RECALL_PURO = 0, retriever")
    print("   on/off) se mide aparte sobre el set #117 de hechos reales, no sobre MIRACL.")
    for name, r in (("sparse (BM25)", sparse_r), ("dense (MiniLM)", dense_r), ("hybrid (RRF)", hybrid_r)):
        m = _score(r, positives)
        lo, hi = m["recall@10_ci95"]
        print(f"  {name:16} recall@10={m['recall@10']:.3f} [{lo:.3f},{hi:.3f}]  "
              f"recall@20={m['recall@20']:.3f}  mrr@10={m['mrr@10']:.3f}  "
              f"ndcg@10={m['ndcg@10']:.3f}  (n={m['n_queries']})")


if __name__ == "__main__":
    main()
