#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""LOCAL formula extractor (deterministic, no LLM).

Reconstructs lines from the positioned words in the PDF text layer
(PyMuPDF) and detects the ones that look like equations. It is the "local/mature" path that aims to
replace the vision LLM, which today is used only as a comparative reference.
"""
import os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fitz_worker  # extract_lines aislado en bwrap (PDFs externos)

MATEMATICA = re.compile(
    r"[=×÷√∑∫±·∈≤≥]|[α-ωΑ-Ω]|\b(MPa|kN|mm|cm|m²|mm²|kPa)\b|\$|\\frac|\\sum"
)


def extract_lines(pdf, paginas):
    """Reconstructs lines (sorted by x) grouping words by (block, line), aislado en bwrap."""
    return fitz_worker.extract_lines(pdf, paginas)


def extract_ecuaciones_local(pdf, paginas):
    """Returns the candidate equation lines (deterministic, no LLM)."""
    by_page = extract_lines(pdf, paginas)
    result = []
    for pag, lines in by_page.items():
        for line in lines:
            if not line:
                continue
            if len(MATEMATICA.findall(line)) >= 1:
                result.append({"pagina": pag, "linea": line})
    return result


if __name__ == "__main__":
    import json, os
    HERE = os.path.dirname(os.path.abspath(__file__))
    pdf = os.path.join(HERE, "documento_ingenieria.pdf")
    paginas = [78, 249, 232]  # the candidates detected before
    r = extract_ecuaciones_local(pdf, paginas)
    print(f"=== extractor LOCAL (determinista) — {len(r)} líneas candidatas ===\n")
    for e in r:
        print(f"  [pág {e['pagina']}] {e['linea'][:120]}")
