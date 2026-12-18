#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_fitz_isolation.py — aislamiento de fitz/pymupdf (PDFs externos) tras bwrap.

Verifica que las operaciones deterministas de lectura del text-layer (`parse_pdf`,
`text_from_pdf`, `extract_lines`, `fallback_pdf`) corren DENTRO de bwrap vía `fitz_worker` y
devuelven el contrato correcto, y que sin bwrap el worker **falla cerrado** (`FitZError`) en vez de
parsear in-process con el UID del gateway.
"""
import os
import sys
import tempfile
from unittest.mock import patch

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

try:
    import fitz  # noqa: F401  (solo para crear el PDF de prueba)
except ImportError as e:
    print("SKIP: fitz (PyMuPDF) no disponible: {}".format(e))
    sys.exit(0)

import fitz_worker
import sandbox


def _make_pdf(path):
    doc = fitz.open()
    doc.new_page().insert_text((72, 72), "M = P * L / 4")
    doc.new_page().insert_text((72, 72), "hello world")
    doc.save(path)
    doc.close()


with tempfile.TemporaryDirectory(prefix="hcma_fitz_iso_") as tmp:
    pdf = os.path.join(tmp, "doc.pdf")
    _make_pdf(pdf)

    if not sandbox.sandbox_available():
        # fail-closed: sin bwrap, fitz_worker debe NEGARSE a parsear (no degradar a in-process).
        try:
            fitz_worker.parse_pdf(pdf)
        except fitz_worker.FitZError as e:
            assert "bwrap" in str(e), e
        else:
            raise AssertionError("parse_pdf sin bwrap no falló cerrado")
        print("test_fitz_isolation: OK (solo fail-closed, bwrap ausente)")
        sys.exit(0)

    r = fitz_worker.parse_pdf(pdf)
    assert r["paginas"] == 2 and r["n_tablas"] == 0, r
    assert "M = P" in r["texto"] and "hello world" in r["texto"], r["texto"]

    r2 = fitz_worker.text_from_pdf(pdf)
    assert r2["paginas"] == 2 and "M = P" in r2["texto"], r2

    r3 = fitz_worker.extract_lines(pdf, [0, 1])
    assert r3[1] == ["M = P * L / 4"], r3
    assert r3[2] == ["hello world"], r3

    r4 = fitz_worker.fallback_pdf(pdf)
    assert r4["motor"] == "fallback_texto" and r4["calidad"] == "baja", r4
    assert any("M = P" in l for l in r4["ecuaciones_candidatas"]), r4

    # fail-closed: con bwrap simulado ausente, el worker se niega en vez de degradar silencioso.
    with patch.object(sandbox, "sandbox_available", return_value=False):
        try:
            fitz_worker.parse_pdf(pdf)
        except fitz_worker.FitZError as e:
            assert "bwrap" in str(e), e
        else:
            raise AssertionError("parse_pdf (bwrap simulado ausente) no falló cerrado")

print("test_fitz_isolation: OK")
