#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Formula extractor from PDF without having the source LaTeX.

Pipeline:
  1. detect  → ranks pages by density of math symbols in the text layer (cheap).
  2. regions → locates the BOXES where there is math (deterministic, by glyph geometry) and crops
               only those zones instead of sending the whole page.
  3. render  → PyMuPDF renders each region (or full page as fallback) to PNG.
  4. OCR     → a multimodal LLM (vision) transcribes the equations to LaTeX (the oracle).
  5. validate → deduplicates and filters empty/invalid equations; returns page + context.

Los pasos 1-3 (fitz/pymupdf: detectar páginas, regiones y render) corren DENTRO de bwrap vía
`fitz_worker` (fail-closed, sin fitz in-process sobre PDFs externos). Acá queda solo la
orquestación, el OCR (`call_vision`) y la validación/dedup.
Usage:
  python3 extract_pdf_formulas.py documento.pdf [--max-paginas N] [--dpi DPI] [--out formulas.json]
  python3 extract_pdf_formulas.py documento.pdf --pagina-completa   # disables the crop
"""
import argparse, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from prototype import call_vision, parse_json, report_cost
import fitz_worker  # detección + render de páginas/regiones aislados en bwrap

SYS_VISION = (
    "Sos un extractor de ECUACIONES de una página de un documento de ingeniería. Devolvé SOLO "
    "JSON (json_object) con:\n"
    '- "ecuaciones": lista de {"latex": "...", "contexto": "..."} (LaTeX, fiel a la imagen)\n'
    '- "nota": string breve\n'
    "Reglas:\n"
    "1. NO inventes ecuaciones que no estén en la imagen.\n"
    "2. SOLO devolvé ecuaciones matemáticas reales: con variables, fracciones, raíces, "
    "desigualdades, sumatorias, funciones o símbolos.\n"
    "3. DESCARTÁ filas de tablas, ítems de listas, números de página, encabezados y asignaciones "
    "triviales tipo 'ℓ = 7', 'x = 5' o '0 + 7 = 13'. Esos NO son ecuaciones.\n"
    "4. Si la página no tiene ecuaciones, devolvé ecuaciones=[]."
)


def _normalize_latex(s):
    return re.sub(r"\s+", " ", str(s).strip())


def _is_equation_valid(latex):
    """Post-hoc filter: discards pure arithmetic ('0+7=13') and trivial assignments
    ('ℓ=7' or '\\ell = 7')."""
    l = _normalize_latex(latex)
    if not l:
        return False
    if not re.search(r"[a-zA-Zα-ωΑ-Ωℓ]", l):
        return False
    if re.fullmatch(r"(?:\\[a-zA-Z]+|[a-zA-Zα-ωΑ-Ωℓ])\s*=\s*-?[0-9]+(?:\.[0-9]+)?", l):
        return False
    return True


def _process_output(out, pagina, region, ecuaciones, vistos):
    """Dumps the equations of an OCR result into the global list, with filter + dedup."""
    filtradas = 0
    ecs = out.get("ecuaciones", [])
    if not isinstance(ecs, list):
        ecs = []
    for e in ecs:
        if not isinstance(e, dict):
            filtradas += 1
            continue
        latex = _normalize_latex(e.get("latex", ""))
        if not _is_equation_valid(latex):
            filtradas += 1
            continue
        if latex in vistos:
            filtradas += 1
            continue
        vistos.add(latex)
        reg = {"latex": latex,
               "contexto": e.get("contexto", ""),
               "pagina": pagina,  # 1-based
               "region": region}
        if region is None:
            reg.pop("region")
        ecuaciones.append(reg)
    return filtradas


def detectar_paginas(pdf, max_paginas=8):
    """Índices (0-based) de las páginas con mayor señal matemática, aislado en bwrap."""
    return fitz_worker.detect_pages(pdf, max_paginas=max_paginas)


def extract_ecuaciones(pdf, paginas=None, max_paginas=8, dpi=150, recortar=True):
    """Extracts equations (LaTeX) from the PDF. Returns a dict with statistics + list.

    La detección de páginas + regiones + render (get_pixmap) corre DENTRO de bwrap; acá solo se
    hace el OCR (call_vision) y la validación/dedup (sin fitz in-process)."""
    data = fitz_worker.render_math(pdf, paginas=paginas, max_paginas=max_paginas,
                                   dpi=dpi, recortar=recortar)
    paginas = data["paginas"]
    areas = data["areas"]
    ecuaciones = []
    vistos = set()
    filtradas = 0
    for img in data["imagenes"]:
        pagina_1b = img["page"] + 1
        out = parse_json(call_vision(SYS_VISION, [img["png_b64"]]))
        filtradas += _process_output(out, pagina_1b, img.get("region"), ecuaciones, vistos)
    return {"documento": os.path.basename(pdf),
            "paginas_analizadas": paginas,
            "total_ecuaciones": len(ecuaciones),
            "falsos_positivos_filtrados": filtradas,
            "recorte": {"paginas_recortadas": areas["paginas_recortadas"],
                        "area_total_recortada": round(areas["recortada"], 1),
                        "area_paginas_completas": round(areas["pagina_completa"], 1)},
            "ecuaciones": ecuaciones}


def main():
    ap = argparse.ArgumentParser(description="Extractor de fórmulas desde PDF (sin LaTeX fuente)")
    ap.add_argument("pdf")
    ap.add_argument("--max-paginas", type=int, default=8)
    ap.add_argument("--dpi", type=int, default=150)
    ap.add_argument("--out", default=None)
    ap.add_argument("--pagina-completa", dest="full_page", action="store_true",
                    help="desactiva el recorte de regiones (manda páginas completas)")
    args = ap.parse_args()

    print(f"Detectando páginas con ecuaciones en {args.pdf} ...")
    paginas = detectar_paginas(args.pdf, args.max_paginas)
    print(f"Páginas candidatas (1-based): {[p + 1 for p in paginas]}")

    r = extract_ecuaciones(args.pdf, paginas=paginas, dpi=args.dpi,
                           recortar=not args.full_page)
    print(f"\n=== {r['total_ecuaciones']} ecuaciones extraídas ===\n")
    for e in r["ecuaciones"]:
        loc = f"[pág {e['pagina']}" + (f", región {e['region']}]" if "region" in e else "]")
        print(f"  {loc} ${e['latex']}$")

    rec = r["recorte"]
    if rec["paginas_recortadas"]:
        print(f"\n[recorte activo: {rec['paginas_recortadas']} página(s) recortada(s)]")

    if args.out:
        with open(args.out, "w", encoding="utf-8") as f:
            json.dump(r, f, ensure_ascii=False, indent=2)
        print(f"\n[guardado en {args.out}]")
    report_cost()


if __name__ == "__main__":
    main()
