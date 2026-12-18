#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_pdf_extract.py — aislamiento de pdftotext en el dashboard (`_extract_pdf_text`).

Verifica que `_extract_pdf_text` (PDFs adjuntos del chat):
  1. rechaza data vacía / base64 inválido,
  2. falla cerrado sin bwrap (no degrada a `subprocess` desnudo en el host),
  3. extrae texto real del PDF vía pdftotext DENTRO de bwrap (happy path).

Exit 0 = OK, 1 = FAIL. Los skips de dependencia matchean la allowlist de `conftest.py`
("fitz"/"pymupdf"/"dependencia").
"""
import base64
import os
import shutil
import sys
import tempfile
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if HERE not in sys.path:
    sys.path.insert(0, HERE)
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import app  # noqa: E402
import sandbox  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _done():
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


def main():
    # 1) data vacía / base64 inválido (determinista, sin dependencias externas).
    text, err = app._extract_pdf_text("")
    check("data vacía => error 'sin datos'", text == "" and "sin datos" in err, (text, err))
    text, err = app._extract_pdf_text("!!!no-es-base64!!!")
    check("base64 inválido => error 'invalid base64'",
          text == "" and "invalid base64" in err, (text, err))

    # 2) fail-closed sin bwrap: el dashboard NO debe degradar a pdftotext desnudo en el host.
    with patch.object(sandbox, "sandbox_available", return_value=False):
        text, err = app._extract_pdf_text(base64.b64encode(b"%PDF-1.4\nfake").decode("ascii"))
        check("sin bwrap => fail-closed ('bwrap no disponible')",
              text == "" and "bwrap no disponible" in err, (text, err))

    # 3) happy path: pdftotext dentro de bwrap extrae texto real. Requiere fitz (para construir el
    #    PDF de prueba), bwrap y pdftotext; si falta una dependencia, skip legítimo.
    try:
        import fitz  # noqa: F401  (solo para construir el PDF de prueba, no parsea input hostil)
    except ImportError as e:
        print("SKIP: fitz (PyMuPDF) no disponible: {}".format(e))
        _done()
    if not sandbox.sandbox_available():
        print("SKIP: dependencia bwrap (bubblewrap) no disponible")
        _done()
    if not shutil.which("pdftotext"):
        print("SKIP: dependencia pdftotext (poppler-utils) no disponible")
        _done()

    with tempfile.TemporaryDirectory(prefix="hcma_pdf_extract_") as tmp:
        pdf = os.path.join(tmp, "doc.pdf")
        doc = fitz.open()
        doc.new_page().insert_text((72, 72), "HOLA MUNDO PDF AISLADO")
        doc.save(pdf)
        doc.close()
        with open(pdf, "rb") as f:
            payload = base64.b64encode(f.read()).decode("ascii")

        text, err = app._extract_pdf_text(payload)
        check("happy path: extrae texto sin error",
              err == "" and "HOLA MUNDO PDF AISLADO" in text, (text[:120], err))

    _done()


if __name__ == "__main__":
    main()
