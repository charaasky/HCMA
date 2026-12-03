#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""GENERIC PDF generator for any deliverable-contract domain.

Usage:  python3 generate_pdf.py --dominio habitacion [--salida ../resultados/xxx.tex]

The PDF comes out of the SAME `build_deliverable` + `render_latex` used by the console report,
so console and PDF are identical by construction (Invariant 2, INVARIANTES_DOMINIO.md).
There is no per-domain render.
"""
import argparse, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from prototype import DOMAINS, build_deliverable, render_latex  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dominio", dest="domain", required=True, choices=sorted(DOMAINS))
    ap.add_argument("--salida", dest="output", default=None)
    args = ap.parse_args()

    dom = DOMAINS[args.domain]
    inputs = dom["demo_inputs"]
    Q = {o["name"]: o["value"] for o in dom["calcular"](inputs)}
    ent = build_deliverable(args.domain, dom, inputs, Q)

    output = args.output or os.path.join(HERE, "..", "resultados", f"{args.domain}_diseno.tex")
    output = os.path.abspath(output)
    os.makedirs(os.path.dirname(output), exist_ok=True)
    open(output, "w", encoding="utf-8").write(render_latex(ent))

    for _ in range(2):
        subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error",
                        output], cwd=os.path.dirname(output), check=False)
    pdf = output.replace(".tex", ".pdf")
    print("PDF generado:", pdf, "->", os.path.exists(pdf))


if __name__ == "__main__":
    main()
