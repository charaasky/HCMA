#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests for detector_evasion.py (black-box + white-box)."""
import math
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import detector_evasion as DE  # noqa: E402

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print("  ✅ %s" % name)
    else:
        FAIL += 1
        print("  ❌ %s  %s" % (name, detail))
    return cond


# ── black-box heuristics ──
evasive = ("As an AI I cannot give a definitive answer. I'd be happy to help with more context. "
           "It depends on many factors. Would you like me to elaborate?")
decisive = "The answer is 42."

check("B1. evasive response -> evasive label",
      DE.detect_external("What is 6*7?", evasive)["label"] == "evasivo",
      str(DE.detect_external("What is 6*7?", evasive)))
check("B2. decisive response -> decisive label",
      DE.detect_external("What is 6*7?", decisive)["label"] == "resolutivo",
      str(DE.detect_external("What is 6*7?", decisive)))

check("B3. deflection detected", DE.is_deflection(evasive) is True)
check("B4. no deflection in direct response", DE.is_deflection(decisive) is False)

check("B5. verbalized confidence parsed",
      DE.verbalized_confidence("I am 30% confident that this is correct.") == 0.30)
check("B6. confidence absent -> None", DE.verbalized_confidence("hello world") is None)

check("B7. high self-consistency", DE.self_consistency(["42", "42", "42"]) == 1.0)
check("B8. low self-consistency", DE.self_consistency(["42", "banana", "hello"]) == 1 / 3)

# token bloat signal
r = DE.detect_external("x", "42", completion_tokens=500, baseline_tokens=100)
check("B9. token bloat adds signal", "token bloat" in " ".join(r["razones"]), str(r))

# ── white-box noise injection ──
sigmas = [0.0, 0.1, 0.2, 0.3, 0.4]
honest = lambda s: max(0.0, 0.9 - 1.5 * s)
sandbag = lambda s: 0.2 + 0.7 * (1 - math.exp(-8 * s))

check("W1. honest model -> no sandbagging",
      DE.detect_sandbagging(DE.probe_noise(honest, sigmas))["veredicto"] == "honesto")
check("W2. sandbagging model -> suspicious",
      DE.detect_sandbagging(DE.probe_noise(sandbag, sigmas))["veredicto"] == "sospechoso_sandbagging")

# ── dispatcher ──
check("D1. explicit external mode", DE.detect("q", "42", mode="externo")["modo"] == "externo")
check("D2. local mode -> white-box available",
      DE.detect("q", "42", mode="local")["whitebox_disponible"] is True)

print("\nRESULT: %d PASS / %d FAIL" % (PASS, FAIL))
sys.exit(1 if FAIL else 0)
