#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Offline regression tests for equation and solved-example extraction."""
import os
import sys
import tempfile
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
try:
    import fitz
except ImportError as e:
    print("SKIP: fitz (PyMuPDF) no disponible: {}".format(e))
    sys.exit(0)
import extraction

with tempfile.TemporaryDirectory(prefix="hcma_extraction_") as tmp:
    tex = os.path.join(tmp, "example.tex")
    with open(tex, "w", encoding="utf-8") as f:
        f.write(r"""Text $a=b$. % $ignored$
\begin{equation} M = P * L / 4 \end{equation}
\begin{align} y &= x + 1 \end{align}
""")
    equations = extraction.extract_ecuaciones_latex(tex)
    assert {e["tipo"] for e in equations} == {"inline", "equation", "align"}, equations
    assert not any("ignored" in e["latex"] for e in equations)

    expected = {"inputs": {"x": 2}, "resultado": {"y": 4}}
    with patch.object(extraction, "call_llm", return_value='{"inputs":{"x":2},"resultado":{"y":4}}') as call:
        assert extraction.extract_example_resolved("x=2, y=4") == expected
        call.assert_called_once()
    assert extraction.verify_example(lambda values: {"y": values["x"] * 2}, expected)[0]
    assert not extraction.verify_example(lambda values: {"y": 5}, expected)[0]
    assert not extraction.verify_example(lambda values: {}, expected)[0]

    pdf = os.path.join(tmp, "example.pdf")
    doc = fitz.open()
    doc.new_page().insert_text((72, 72), "M = P * L / 4")
    doc.save(pdf)
    doc.close()
    result = extraction.extract_ecuaciones_pdf(pdf, motor="fallback")
    assert result["motor"] == "fallback_texto" and result["calidad"] == "baja", result
    assert any("M = P" in line for line in result["ecuaciones_candidatas"]), result

print("Extraction regression tests: OK")
