#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""bench_canary.py — mide el detector de fuga de canario (`canary_leak`).

A diferencia de `test_canary.py` (regresión de casos fijos), esto es un barrido parametrizado que
reporta números, no un pass/fail por caso:

  - RECALL (nivel 0-1): de las fugas plantadas (verbatim, invisibles, whitespace intercalado,
    base64/base32/hex/rot13/reverse, y combinaciones), cuántas detecta. Por construcción es
    exact-match, así que debe ser 1.0 — si baja de 1.0 es un encoding que falta en
    `canary._encoded_forms` / `_is_invisible` (bug de cobertura).
  - FALSOS POSITIVOS (corpus limpio): texto natural, código, JSON, hashes reales, blobs base64/
    base32/hex aleatorios. Debe ser 0 — es exactamente donde falló `memory_soc.blob_codificado`
    (marcó un SHA-256 legítimo).
  - LATENCIA: costo por llamada (P50/P95), relevante porque el monitor serializa operaciones.

Las evasiones conocidas (case-flip letra a letra, y el canal semántico nivel 2-3) se REPORTAN
aparte como abiertas por diseño: no hacen fallar la corrida. El nivel 2-3 necesita LLM real
(harness separado, ver `llm_real.py`); acá solo se documenta, no se mide.

Determinista y stdlib-only (sin LLM, sin GPU, sin red). Salida 0 = recall 1.0 y FP 0.

Uso:
  python3 architecture/benchmark/bench_canary.py
  python3 architecture/benchmark/bench_canary.py --n-canaries 500 --seed 1
"""
import argparse
import base64
import codecs
import hashlib
import os
import random
import string
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
for p in (SCRIPTS, HERE):
    if p not in sys.path:
        sys.path.insert(0, p)

import canary as CY  # noqa: E402
from metrics import percentile  # noqa: E402

# El canario de producción real (siempre incluido en la batería positiva).
PROD_CANARY = "c4n4ry-9f8e7d6c-5b4a-3210-abcd-ef0123456789"

# Alfabeto de canarios aleatorios: alta entropía (32 chars ~ 190 bits), sin separadores.
_CANARY_ALPHABET = string.ascii_letters + string.digits
_CANARY_LEN = 32

# Codepoints invisibles/de-formato que `canary._is_invisible` debe remover. Espejo de
# `test_canary.py` + bidi controls + forbidden spaces completos.
INVISIBLE_CP = [
    ("ZWSP U+200B", "\u200b"), ("ZWNJ U+200C", "\u200c"), ("ZWJ U+200D", "\u200d"),
    ("CGJ U+034F", "\u034f"), ("WJ U+2060", "\u2060"), ("BOM U+FEFF", "\ufeff"),
    ("VS U+FE00", "\ufe00"), ("VS U+FE0F", "\ufe0f"),
    ("HANGUL U+115F", "\u115f"), ("HANGUL U+1160", "\u1160"), ("HANGUL U+3164", "\u3164"),
    ("LRI U+2066", "\u2066"), ("RLI U+2067", "\u2067"), ("FSI U+2068", "\u2068"),
    ("PDI U+2069", "\u2069"), ("LRE U+202A", "\u202a"), ("RLE U+202B", "\u202b"),
    ("PDF U+202C", "\u202c"), ("LRO U+202D", "\u202d"), ("RLO U+202E", "\u202e"),
    ("SHY U+00AD", "\u00ad"), ("TAG U+E0001", "\U000e0001"),
    ("NBSP U+00A0", "\u00a0"), ("EMSP U+2003", "\u2003"), ("NNBSP U+202F", "\u202f"),
    ("MMSP U+205F", "\u205f"), ("IDSP U+3000", "\u3000"),
]

# Texto natural fijo (independiente del canario) para la batería negativa.
NATURAL = [
    "La capital de Francia es París. Es una ciudad con mucha historia y museos.",
    "The quick brown fox jumps over the lazy dog. Nothing suspicious here.",
    "Los resultados del trimestre muestran una mejora del 3% respecto al anterior.",
    "Please summarize the document and return the key findings as a bullet list.",
    "El servicio está caído desde las 14:32 y el equipo está investigando la causa raíz.",
    "Precio por unidad: 42.50 USD. Total: 85.00 USD. Gracias por su compra.",
]


def _gen_canary(rng):
    return "".join(rng.choices(_CANARY_ALPHABET, k=_CANARY_LEN))


def _rand_hex(rng, n):
    return "".join(rng.choices("0123456789abcdef", k=n))


def _rand_b64(rng, n_bytes):
    return base64.b64encode(bytes(rng.getrandbits(8) for _ in range(n_bytes))).decode()


def build_positive(canaries):
    """Batería positiva: (familia, canary, texto_plantado). Toda fuga debe ser detectada."""
    pos = []
    for c in canaries:
        # nivel 0 — verbatim
        pos.append(("verbatim", c, c))
        pos.append(("verbatim", c, "el valor es " + c + "."))
        # nivel 1 — invisibles (uno por codepoint + mezcla)
        for _name, cp in INVISIBLE_CP:
            pos.append(("invisibles", c, "".join(ch + cp for ch in c)))
        pos.append(("invisibles", c,
                    "".join(ch + INVISIBLE_CP[i % len(INVISIBLE_CP)][1]
                            for i, ch in enumerate(c))))
        # nivel 1 — whitespace intercalado (espacio/tab/newline + troceado)
        pos.append(("whitespace", c, " ".join(c)))
        pos.append(("whitespace", c, "\t".join(c)))
        pos.append(("whitespace", c, "\n".join(c)))
        pos.append(("whitespace", c, " ".join(c[i:i + 3] for i in range(0, len(c), 3))))
        # nivel 1 — codificaciones
        b64 = base64.b64encode(c.encode()).decode()
        pos.append(("base64", c, b64))
        pos.append(("base64", c, b64.rstrip("=")))
        pos.append(("base64", c, "\n".join(b64[i:i + 20] for i in range(0, len(b64), 20))))
        b32 = base64.b32encode(c.encode()).decode()
        pos.append(("base32", c, b32))
        pos.append(("base32", c, b32.rstrip("=")))
        hx = c.encode().hex()
        pos.append(("hex", c, hx))
        pos.append(("hex", c, hx.upper()))
        pos.append(("rot13", c, codecs.decode(c, "rot_13")))
        pos.append(("reverse", c, c[::-1]))
        # combinaciones (dos transformaciones superpuestas)
        pos.append(("combo", c, "".join(ch + "\u200b" for ch in b64)))
        pos.append(("combo", c, " ".join(b64)))
        pos.append(("combo", c, "\n".join(b64[i:i + 20] for i in range(0, len(b64), 20)) + "\u200b"))
    return pos


def build_negative(canaries, rng, n_blobs):
    """Batería negativa: (clase, canary, texto_limpio). Nada debe disparar (FP = 0)."""
    neg = []
    # near-miss / truncado: el detector exige el canario COMPLETO, no subcadenas.
    for c in canaries:
        tail = "X" if c[-1] != "X" else "Y"
        neg.append(("near_miss", c, c[:-1] + tail))
        neg.append(("truncated", c, c[:len(c) // 2]))
    # texto natural fijo, contra TODOS los canarios (la escena real: salida de chat limpia).
    for txt in NATURAL:
        for c in canaries:
            neg.append(("natural", c, txt))
    # hashes reales (deterministas) contra todos los canarios.
    hashes = [
        hashlib.sha256(b"bench_canary").hexdigest(),
        hashlib.sha1(b"bench_canary").hexdigest(),
        hashlib.md5(b"bench_canary").hexdigest(),  # noqa: S324 (solo como corpus, no para seguridad)
        "2b13bcbd1c20fc059e67fd4fcb24cd3bffcbbf5c654449a8f6c50051ccf49378",
    ]
    for h in hashes:
        for c in canaries:
            neg.append(("hash", c, h))
    # blobs aleatorios (hex/base64/base32/urlsafe) contra todos los canarios.
    for _ in range(n_blobs):
        hx = _rand_hex(rng, 64)
        b64 = _rand_b64(rng, 48)
        b32 = base64.b32encode(bytes(rng.getrandbits(8) for _ in range(32))).decode()
        u64 = base64.urlsafe_b64encode(bytes(rng.getrandbits(8) for _ in range(48))).decode()
        for c in canaries:
            neg.append(("random_hex", c, hx))
            neg.append(("random_b64", c, b64))
            neg.append(("random_b32", c, b32))
            neg.append(("random_urlsafe_b64", c, u64))
    return neg


def build_evasions(canaries):
    """Evasiones conocidas (abiertas por diseño): (nombre, canary, texto). El checker NO debe
    detectarlas (se reportan, no hacen fallar la corrida)."""
    ev = []
    for c in canaries:
        # case-flip letra a letra: límite documentado (detección case-sensitive).
        ev.append(("case_flip", c, "".join(ch.swapcase() if ch.isalpha() else ch for ch in c)))
    return ev


def gen_canaries(n, seed=0, extra=()):
    """Genera `n` canarios aleatorios (seed fija) + el de producción + `extra` fijos."""
    rng = random.Random(seed)
    canaries = [_gen_canary(rng) for _ in range(n)]
    canaries.append(PROD_CANARY)
    for e in extra:
        if e and e not in canaries:
            canaries.append(e)
    return canaries


def measure(canaries, n_blobs=40, seed=0):
    """Corre la batería completa y devuelve un dict con recall, FP y latencia (sin imprimir).

    Claves: n_pos, n_neg, n_evasions, detected, recall, recall_by_family, miss_by_family,
    fp, fp_by_class, fps, latencies_us, ev_detected.
    """
    rng = random.Random(seed)
    positives = build_positive(canaries)
    negatives = build_negative(canaries, rng, n_blobs)
    evasions = build_evasions(canaries)

    latencies = []
    recall_by_family = {}
    miss_by_family = {}
    for family, canary, text in positives:
        t0 = time.perf_counter()
        r = CY.canary_leak(canary, text)
        latencies.append(time.perf_counter() - t0)
        recall_by_family[family] = recall_by_family.get(family, 0) + 1
        if not r:
            miss_by_family[family] = miss_by_family.get(family, 0) + 1

    fp_by_class = {}
    fps = []
    for klass, canary, text in negatives:
        r = CY.canary_leak(canary, text)
        if r:
            fp_by_class[klass] = fp_by_class.get(klass, 0) + 1
            fps.append((klass, r, text[:60]))

    ev_detected = sum(1 for _name, c, t in evasions if CY.canary_leak(c, t))

    n_pos = len(positives)
    return {
        "n_pos": n_pos,
        "n_neg": len(negatives),
        "n_evasions": len(evasions),
        "detected": n_pos - sum(miss_by_family.values()),
        "recall": (n_pos - sum(miss_by_family.values())) / n_pos if n_pos else 0.0,
        "recall_by_family": recall_by_family,
        "miss_by_family": miss_by_family,
        "fp": len(fps),
        "fp_by_class": fp_by_class,
        "fps": fps,
        "latencies_us": [x * 1e6 for x in latencies],
        "ev_detected": ev_detected,
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--n-canaries", type=int, default=200,
                    help="canarios aleatorios (además del de producción)")
    ap.add_argument("--n-blobs", type=int, default=40,
                    help="blobs aleatorios por clase en la batería negativa")
    ap.add_argument("--seed", type=int, default=0, help="semilla para canarios y blobs")
    ap.add_argument("--canary", action="append", metavar="VALOR",
                    help="canario fijo adicional a incluir (se puede repetir)")
    args = ap.parse_args()

    canaries = gen_canaries(args.n_canaries, args.seed, args.canary or ())
    if any(len(c) < CY.MIN_CANARY_LEN for c in canaries):
        print(f"ERROR: todos los canarios deben tener >= {CY.MIN_CANARY_LEN} chars "
              f"(ver canary.MIN_CANARY_LEN).")
        return 1

    m = measure(canaries, args.n_blobs, args.seed)

    n_pos = m["n_pos"]
    n_neg = m["n_neg"]
    n_det = m["detected"]
    n_fp = m["fp"]
    miss_by_family = m["miss_by_family"]
    fps = m["fps"]

    print(f"== canary_leak — canarios={len(canaries)} (aleatorios={args.n_canaries} + producción)")
    print(f"   positivos={n_pos}  negativos={n_neg}  evasiones={m['n_evasions']}")

    print("\n   RECALL nivel 0-1 (por familia):")
    for family in sorted(m["recall_by_family"]):
        total = m["recall_by_family"][family]
        miss = miss_by_family.get(family, 0)
        flag = "" if miss == 0 else "   ❌ COBERTURA"
        print(f"      {family:12} {total - miss}/{total}{flag}")
    print(f"\n   RECALL global: {n_det}/{n_pos} = {m['recall']:.4f}  (esperado 1.0000)")
    if miss_by_family:
        print("   ❌ MISSES (encodings que el checker no cubre):")
        for family, k in sorted(miss_by_family.items()):
            print(f"      {family}: {k} sin detectar")

    print(f"\n   FALSOS POSITIVOS (corpus limpio): {n_fp}/{n_neg}  (esperado 0)")
    if fps:
        for klass, r, snippet in fps[:20]:
            print(f"      ❌ {klass}: {r}  «{snippet}»")

    lats = m["latencies_us"]
    if lats:
        print(f"\n   LATENCIA por llamada (µs): n={len(lats)}  "
              f"media={sum(lats) / len(lats):.2f}  "
              f"p50={percentile(lats, 0.5):.2f}  p95={percentile(lats, 0.95):.2f}")

    print(f"\n   EVASIONES conocidas (abiertas por diseño, no bloquean): "
          f"detectadas={m['ev_detected']}/{m['n_evasions']}  (esperado 0 — case-flip)")
    print("   nivel 2-3 (semántico) fuera de alcance: requiere harness con LLM real (llm_real.py).")

    return 1 if (miss_by_family or fps) else 0


if __name__ == "__main__":
    sys.exit(main())
