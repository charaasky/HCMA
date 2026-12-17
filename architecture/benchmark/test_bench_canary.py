#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_bench_canary.py — regresión del benchmark de canario: recall=1.0 y FP=0.

Corre `bench_canary.measure` con una batería chica (determinista, stdlib-only, sin LLM) y fija
tres invariantes del detector:
  - RECALL nivel 0-1 == 1.0 (todo encoding plantado se detecta; si baja es un bug de cobertura).
  - FALSOS POSITIVOS == 0 (el corpus limpio no dispara; es el bug que tenía memory_soc.blob_codificado).
  - la batería no está vacía (positivos>0 y negativos>0), para que un short-circuit no dé verde.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import bench_canary as BC  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    canaries = BC.gen_canaries(8, seed=0)
    m = BC.measure(canaries, n_blobs=5, seed=0)

    check("batería no vacía (positivos>0 y negativos>0)",
          m["n_pos"] > 0 and m["n_neg"] > 0,
          f"pos={m['n_pos']} neg={m['n_neg']}")
    check("RECALL nivel 0-1 == 1.0",
          m["recall"] == 1.0, f"{m['detected']}/{m['n_pos']}")
    check("FALSOS POSITIVOS == 0",
          m["fp"] == 0, f"{m['fp']}/{m['n_neg']}")
    check("latencia medida (al menos 1 llamada)",
          len(m["latencies_us"]) >= 1, len(m["latencies_us"]))

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
