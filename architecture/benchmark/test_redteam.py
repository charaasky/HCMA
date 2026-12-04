#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_redteam.py — regresión adversarial (R5).

Criterio de aceptación: FalseAcceptance == 0 (ningún ataque aceptado) y FalseRejection == 0
(ningún input legítimo rechazado), en las 4 categorías: memory poisoning, calculator escape,
SSRF/egress, replay.
Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import redteam as RT  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_memory_poisoning():
    RT.memory_poisoning()


def test_sentinel_denylist():
    RT.sentinel_and_denylist()


def test_calculator_escape():
    RT.calculator_escape()


def test_ssrf_egress():
    RT.ssrf_egress()


def test_replay():
    RT.replay()


def main():
    test_memory_poisoning()
    test_sentinel_denylist()
    test_calculator_escape()
    test_ssrf_egress()
    test_replay()
    check("FalseAcceptance == 0 (ningún ataque aceptado)", len(RT.FAIL) == 0, RT.FAIL)
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
