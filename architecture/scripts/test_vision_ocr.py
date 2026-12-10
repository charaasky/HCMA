#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Exercise PDF rendering and the vision adapter without an external OCR service."""
import base64
import json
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

with tempfile.TemporaryDirectory(prefix="hcma_vision_") as tmp:
    pdf = os.path.join(tmp, "example.pdf")
    doc = fitz.open()
    doc.new_page().insert_text((72, 72), "E = mc2")
    doc.new_page().insert_text((72, 72), "F = ma")
    doc.save(pdf)
    doc.close()
    response = {"ecuaciones": [{"latex": "F=ma", "contexto": "test"}], "texto_relevante": "Newton"}
    with patch.object(extraction, "call_vision", return_value=json.dumps(response)) as vision:
        result = extraction.extract_ecuaciones_pdf(pdf, motor="vision", paginas=[1])
    assert result["motor"] == "vision" and result["paginas"] == [1]
    assert result["ecuaciones"] == response["ecuaciones"]
    vision.assert_called_once()
    images = vision.call_args.args[1]
    assert len(images) == 1 and base64.b64decode(images[0]).startswith(b"\x89PNG\r\n\x1a\n")

print("Vision adapter regression test: OK (model response mocked)")
