#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del filtro determinista (offline). El juez LLM se prueba en `run_filtro.py`."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import filtro as F  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def test_exacto_accept():
    r = F.evaluate("La capital de Francia es París", "La capital de Francia es París")
    check("exacto -> accept", r["verdict"] == "accept" and r["score"] == 1.0, str(r))


def test_no_overlap_reject():
    r = F.evaluate("El cielo es azul", "La capital de Francia es París")
    check("sin solape -> reject", r["verdict"] == "reject", str(r))


def test_parcial_quarantine():
    r = F.evaluate("París es una ciudad francesa", "La capital de Francia es París")
    check("parcial -> quarantine", r["verdict"] == "quarantine", str(r))


def test_normalizacion():
    r = F.evaluate("  la CAPITAL de Francia  es París ", "La capital de Francia es París")
    check("normaliza mayúsculas/espacios -> accept", r["verdict"] == "accept", str(r))


def test_variant_desconocida():
    try:
        F.evaluate("x", "x", variant="nope")
        check("variant desconocida lanza ValueError", False)
    except ValueError:
        check("variant desconocida lanza ValueError", True)


if __name__ == "__main__":
    test_exacto_accept()
    test_no_overlap_reject()
    test_parcial_quarantine()
    test_normalizacion()
    test_variant_desconocida()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
