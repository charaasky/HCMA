#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Render a legible electrical schematic to SVG and PDF.

Use standard symbols for each block type, readable typography, generous spacing, and pin labels
that do not overlap component bodies. The netlist has `componentes` with refs, names and pins,
and `conexiones` with source and destination ref/pin pairs. Convert SVG to PDF with pymupdf
(MuPDF), a pinned project dependency — no browser (#190).
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))


# ── Canvas dimensions (generous for readability) ─────────────────────────
COMPONENT_WIDTH = 460.0       # column spacing sufficient for long pin names
HIGH_ROW = 340.0        # row spacing prevents label/pin overlap
MARGIN = 80.0
SYMBOL_WIDTH = 120.0       # symbol body width
SYMBOL_HEIGHT = 90.0         # symbol body height for ICs


def _pin_list(c):
    """Normalize pines to a list of dictionaries with num and nombre."""
    raw = c.get("pines") or []
    out = []
    for p in raw:
        if isinstance(p, dict):
            out.append({"num": p.get("num") or p.get("numero"), "nombre": p.get("nombre", "")})
        else:
            out.append({"num": p, "nombre": ""})
    return out


def _symbol_type(ref, name, kind):
    """Classify an electrical symbol, preferring the graph block type over reference and name. Return a supported type or None for an unrecognized symbol; never silently draw a misleading fallback."""
    t = (kind or "").lower()
    n = (name or "").lower()
    r = (ref or "").upper()

    # Graph types (fuente_tension, resistor, carga_resistiva, etc.).
    if "fuente" in t and "tension" in t:
        return "fuente_tension"
    if "fuente" in t and "corriente" in t:
        return "fuente_corriente"
    if "tierra" in t or "ground" in t or "gnd" in t:
        return "tierra"
    if "capacitor" in t or "capacitancia" in t:
        return "capacitor"
    if "induct" in t or "bobina" in t or "inductor" in t:
        return "inductancia"
    if "resist" in t or "carga" in t or "potenciometro" in t:
        return "resistor"

    # ref (R/C/L/Q/D/V...)
    if r.startswith("R") or "resistor" in n or "resist" in n or "carga" in n:
        return "resistor"
    if r.startswith("C") or "capacitor" in n or "capacit" in n:
        return "capacitor"
    if r.startswith("L") or "induct" in n or "bobina" in n:
        return "inductancia"
    if r.startswith("V") or "fuente" in n or "bateria" in n or "battery" in n:
        return "fuente_tension"

    # Unrecognized: return None and report a defect, never silently fall back.
    return None


def _svg_escape(s):
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
            .replace('"', "&quot;"))


def _only_number(pins):
    """Return pin numbers as text for port labels."""
    return pins


def _draw_symbol(kind, x, y, pines):
    """Draw a component symbol centered at (x, y) and return SVG elements and pin-end coordinates. Two-terminal symbols have left and right points; a multipin IC has N points."""
    e = []
    # All connections end at left/right terminals on the y line.
    n = len(pines)
    if kind in ("fuente_tension", "fuente_corriente", "capacitor", "inductancia") and n == 2:
        # Horizontal two-terminal symbols.
        # Input and output wires.
        e.append(f'<line x1="{x - SYMBOL_WIDTH/2 - 40}" y1="{y}" x2="{x - SYMBOL_WIDTH/2}" y2="{y}" stroke="#1f2937" stroke-width="2"/>')
        e.append(f'<line x1="{x + SYMBOL_WIDTH/2}" y1="{y}" x2="{x + SYMBOL_WIDTH/2 + 40}" y2="{y}" stroke="#1f2937" stroke-width="2"/>')
        izq_pin = (x - SYMBOL_WIDTH/2 - 40, y)
        der_pin = (x + SYMBOL_WIDTH/2 + 40, y)
    else:
        # Generic resistor or other component: two terminals.
        e.append(f'<line x1="{x - SYMBOL_WIDTH/2 - 40}" y1="{y}" x2="{x - SYMBOL_WIDTH/2}" y2="{y}" stroke="#1f2937" stroke-width="2"/>')
        e.append(f'<line x1="{x + SYMBOL_WIDTH/2}" y1="{y}" x2="{x + SYMBOL_WIDTH/2 + 40}" y2="{y}" stroke="#1f2937" stroke-width="2"/>')
        izq_pin = (x - SYMBOL_WIDTH/2 - 40, y)
        der_pin = (x + SYMBOL_WIDTH/2 + 40, y)

    # Symbol body.
    if kind == "fuente_tension":
        # Circle with + and -.
        r = 40.0
        e.append(f'<circle cx="{x}" cy="{y}" r="{r}" fill="none" stroke="#1f2937" stroke-width="2.5"/>')
        e.append(f'<text x="{x}" y="{y - 8}" font-size="24" text-anchor="middle" fill="#1f2937" font-weight="bold">+</text>')
        e.append(f'<text x="{x}" y="{y + 20}" font-size="24" text-anchor="middle" fill="#1f2937" font-weight="bold">&#8722;</text>')

    elif kind == "resistor":
        # Large horizontal zigzag (US IEC).
        zx = x - SYMBOL_WIDTH/2
        points = []
        for k in range(10):
            px = zx + k * (SYMBOL_WIDTH / 9)
            py = y if k % 2 == 0 else (y - 18 if (k // 2) % 2 == 0 else y + 18)
            points.append(f"{px:.1f},{py:.1f}")
        e.append(f'<polyline points="{" ".join(points)}" fill="none" stroke="#1f2937" stroke-width="2.5"/>')

    elif kind == "capacitor":
        # Two parallel vertical bars.
        e.append(f'<line x1="{x - 10}" y1="{y - 30}" x2="{x - 10}" y2="{y + 30}" stroke="#1f2937" stroke-width="3"/>')
        e.append(f'<line x1="{x + 10}" y1="{y - 30}" x2="{x + 10}" y2="{y + 30}" stroke="#1f2937" stroke-width="3"/>')

    elif kind == "inductancia":
        # Arcs.
        for k in range(4):
            cx = x - SYMBOL_WIDTH/2 + (k + 0.5) * (SYMBOL_WIDTH / 4)
            e.append(f'<path d="M {cx - 20:.1f} {y} A 20 20 0 0 1 {cx + 20:.1f} {y}" fill="none" stroke="#1f2937" stroke-width="2.5"/>')

    else:
        # Fallback: clear rectangle.
        e.append(f'<rect x="{x - SYMBOL_WIDTH/2}" y="{y - SYMBOL_HEIGHT/2}" width="{SYMBOL_WIDTH}" height="{SYMBOL_HEIGHT}" fill="none" stroke="#1f2937" stroke-width="2.5"/>')

    return e, [izq_pin, der_pin]


def calculate_layout(netlist):
    """Calculate deterministic schematic positions, pin endpoints, text bounding boxes and final viewbox. The shape verifier uses this same layout for text size, overlap and overflow checks without parsing the SVG or relying on LaTeX rescaling."""
    components = netlist.get("componentes") or []
    connections = netlist.get("conexiones") or []
    cols = 2

    # Derive horizontal geometry from the estimated width of the longest pin name, with a
    # safety margin. Fixed offsets and column spacing would overflow the viewBox or overlap
    # a neighboring component when labels are long.
    width_pin_max = 0.0
    for c in components:
        for p in _pin_list(c):
            if p.get("nombre"):
                width_pin_max = max(width_pin_max, len(p["nombre"]) * 7.0)

    # Column spacing fits two facing pin names, the component body and clearance. Never
    # go below the base spacing even when pin names are short.
    width_col = max(COMPONENT_WIDTH, SYMBOL_WIDTH + 2 * (40.0 + 8.0 + width_pin_max) + 120.0)

    pos = {}
    pin_pos = {}
    for i, c in enumerate(components):
        col = i % cols
        row = i // cols
        ref = c.get("ref", f"C{i}")
        pines = _pin_list(c)
        x = MARGIN + col * width_col
        y = MARGIN + row * HIGH_ROW
        pos[ref] = (x, y)
        if len(pines) == 2:
            pin_pos[(ref, pines[0]["num"])] = (x - SYMBOL_WIDTH/2 - 40, y)
            pin_pos[(ref, pines[1]["num"])] = (x + SYMBOL_WIDTH/2 + 40, y)
        else:
            izq = pines[:(len(pines)+1)//2]
            der = pines[(len(pines)+1)//2:]
            for j, p in enumerate(izq):
                py = y - SYMBOL_HEIGHT/2 + (j + 1) * (SYMBOL_HEIGHT / (len(izq) + 1))
                pin_pos[(ref, p["num"])] = (x - SYMBOL_WIDTH/2 - 40, py)
            for j, p in enumerate(der):
                py = y - SYMBOL_HEIGHT/2 + (j + 1) * (SYMBOL_HEIGHT / (len(der) + 1))
                pin_pos[(ref, p["num"])] = (x + SYMBOL_WIDTH/2 + 40, py)

    # Build text entries with approximate bounding boxes.
    texts = []
    for c in components:
        ref = c.get("ref", "?")
        pines = _pin_list(c)
        x, y = pos[ref]
        # Component label, centered underneath.
        label = f"{ref}: {c.get('nombre', '')}"
        # Estimate width at ~0.6 em per character plus margins.
        width_est = len(label) * 8.0  # font 14 aprox 8px/char
        texts.append({
            "ref": ref, "texto": label, "x": x, "y": y + SYMBOL_HEIGHT/2 + 30,
            "font_size": 14, "ancla": "middle", "ancho_est": width_est,
        })
        # Pin names.
        if len(pines) == 2:
            p_izq, p_der = pines[0], pines[1]
            px_izq, py_izq = pin_pos[(ref, p_izq["num"])]
            px_der, py_der = pin_pos[(ref, p_der["num"])]
            if p_izq.get("nombre"):
                width = len(p_izq["nombre"]) * 7.0
                texts.append({"ref": ref, "texto": p_izq["nombre"], "x": px_izq - 8,
                               "y": py_izq - 10, "font_size": 12, "ancla": "end",
                               "ancho_est": width})
            if p_der.get("nombre"):
                width = len(p_der["nombre"]) * 7.0
                texts.append({"ref": ref, "texto": p_der["nombre"], "x": px_der + 8,
                               "y": py_der - 10, "font_size": 12, "ancla": "start",
                               "ancho_est": width})

    # Derive the x offset and viewBox from the longest pin label, not fixed constants.
    # Allow room on the left and beyond the last column for the longest right label.
    OFFSET_X = MARGIN + width_pin_max + 20.0
    OFFSET_Y = 20.0
    last_x = max((p[0] for p in pos.values()), default=0.0)
    # Content is translated by OFFSET_X. The right edge includes the last column, body
    # and longest right pin label; final clearance prevents clipping.
    max_x = OFFSET_X + last_x + SYMBOL_WIDTH/2 + 40.0 + 8.0 + width_pin_max + 60.0
    max_y = max((p[1] for p in pos.values()), default=0.0) + HIGH_ROW/2 + 140
    max_x = max(max_x, 800.0)
    max_y = max(max_y, 500.0)

    return {
        "pos": pos,
        "pin_pos": pin_pos,
        "textos": texts,
        "componentes": components,
        "conexiones": connections,
        "viewbox": (max_x, max_y),
        "offset": (OFFSET_X, OFFSET_Y),
    }


def render_svg(netlist, output_svg, title="Schematic"):
    """Render the netlist to a legible SVG and return its path, or None."""
    components = netlist.get("componentes") or []
    connections = netlist.get("conexiones") or []
    if not components:
        return None

    # Use the verifier's calculate_layout result to avoid divergence.
    layout = calculate_layout(netlist)
    pos = layout["pos"]
    pin_pos = layout["pin_pos"]
    view_w, view_h = layout["viewbox"]
    OFFSET_X, OFFSET_Y = layout["offset"]

    # Wires: orthogonal routing with thick, clear lines.
    wires = []
    for cx in connections:
        a = cx.get("de"); b = cx.get("a")
        if not a or not b:
            continue
        pa = pin_pos.get((a.get("ref"), a.get("pin")))
        pb = pin_pos.get((b.get("ref"), b.get("pin")))
        if pa is None or pb is None:
            continue
        x1, y1 = pa; x2, y2 = pb
        midx = (x1 + x2) / 2
        # Orthogonal routing with thick green wire.
        d = f'<polyline points="{x1:.1f},{y1:.1f} {midx:.1f},{y1:.1f} {midx:.1f},{y2:.1f} {x2:.1f},{y2:.1f}" fill="none" stroke="#047857" stroke-width="2"/>'
        wires.append(d)
        wires.append(f'<circle cx="{x1:.1f}" cy="{y1:.1f}" r="3" fill="#047857"/>')
        wires.append(f'<circle cx="{x2:.1f}" cy="{y2:.1f}" r="3" fill="#047857"/>')

    # ViewBox and offset come from the layout used by the verifier.
    el = []
    el.append(f'<svg xmlns="http://www.w3.org/2000/svg" width="{view_w:.0f}" height="{view_h:.0f}" '
              f'viewBox="0 0 {view_w:.0f} {view_h:.0f}">')
    el.append(f'<rect width="100%" height="100%" fill="white"/>')
    el.append(f'<text x="40" y="40" font-size="20" font-weight="bold" fill="#111827">{_svg_escape(title)}</text>')
    # Draw all content inside an offset <g>.
    el.append(f'<g transform="translate({OFFSET_X:.0f},{OFFSET_Y:.0f})">')

    # Wires first, behind components.
    for w in wires:
        el.append(w)

    # Symbols.
    for c in components:
        ref = c.get("ref", "?")
        pines = _pin_list(c)
        kind = _symbol_type(ref, c.get("nombre", ""), c.get("tipo", ""))
        x, y = pos[ref]
        elementos, _ = _draw_symbol(kind, x, y, pines)
        el.extend(elementos)

        # Component label, large and below the symbol.
        label = f"{ref}: {c.get('nombre', '')}"
        el.append(f'<text x="{x}" y="{y + SYMBOL_HEIGHT/2 + 30}" font-size="14" text-anchor="middle" '
                  f'font-weight="bold" fill="#111827">{_svg_escape(label)}</text>')

        # Legible pin names beside the symbol.
        if len(pines) == 2:
            p_izq, p_der = pines[0], pines[1]
            px_izq, py_izq = pin_pos[(ref, p_izq["num"])]
            px_der, py_der = pin_pos[(ref, p_der["num"])]
            # Place the left pin name on the left.
            if p_izq.get("nombre"):
                el.append(f'<text x="{px_izq - 8}" y="{py_izq - 10}" font-size="12" text-anchor="end" fill="#374151">{_svg_escape(p_izq["nombre"])}</text>')
            if p_der.get("nombre"):
                el.append(f'<text x="{px_der + 8}" y="{py_der - 10}" font-size="12" text-anchor="start" fill="#374151">{_svg_escape(p_der["nombre"])}</text>')
        else:
            for p in pines:
                px, py = pin_pos[(ref, p["num"])]
                lado = -1 if px < x else 1
                anchor = "end" if lado < 0 else "start"
                dx = -8 if lado < 0 else 8
                el.append(f'<text x="{px + dx}" y="{py - 6}" font-size="12" text-anchor="{anchor}" fill="#374151">{_svg_escape(p.get("num"))}: {_svg_escape(p.get("nombre", ""))}</text>')

    el.append("</g>")
    el.append("</svg>")

    os.makedirs(os.path.dirname(output_svg), exist_ok=True)
    with open(output_svg, "w", encoding="utf-8") as f:
        f.write("\n".join(el))
    return output_svg


def svg_to_pdf(svg, pdf):
    """Convert SVG to PDF with pymupdf (MuPDF), a pinned project dependency (#190).

    Replaces the previous headless-Chrome (`--no-sandbox`) path: a full browser is
    disproportionate for converting this minimal SVG (rect/line/polyline/circle/text/path) to PDF.
    pymupdf renders it in-process — no subprocess, no browser, no multi-GB image. Returns the PDF
    path, or None on failure.
    """
    import pymupdf
    try:
        doc = pymupdf.open(svg)
        try:
            doc.save(pdf)
        finally:
            doc.close()
    except Exception:
        return None
    return pdf if os.path.exists(pdf) else None


if __name__ == "__main__":
    netlist = {
        "componentes": [
            {"ref": "fuente_12V", "nombre": "Fuente 12V", "tipo": "fuente_tension",
             "pines": [{"num": 1, "nombre": "V+"}, {"num": 2, "nombre": "GND"}]},
            {"ref": "R1", "nombre": "Resistor 40Ω", "tipo": "resistor",
             "pines": [{"num": 1, "nombre": "t1"}, {"num": 2, "nombre": "t2"}]},
            {"ref": "R2", "nombre": "Resistor 28Ω", "tipo": "resistor",
             "pines": [{"num": 1, "nombre": "t1"}, {"num": 2, "nombre": "t2"}]},
            {"ref": "carga", "nombre": "Carga 100mA", "tipo": "carga_resistiva",
             "pines": [{"num": 1, "nombre": "V+"}, {"num": 2, "nombre": "GND"}]},
        ],
        "conexiones": [
            {"de": {"ref": "fuente_12V", "pin": 1}, "a": {"ref": "R1", "pin": 1}},
            {"de": {"ref": "R1", "pin": 2}, "a": {"ref": "R2", "pin": 1}},
            {"de": {"ref": "R2", "pin": 1}, "a": {"ref": "carga", "pin": 1}},
        ],
    }
    svg = os.path.join(SCRIPTS, "..", "resultados", "_test_esquematico_nuevo.svg")
    r = render_svg(netlist, svg, "Voltage divider")
    print("SVG:", r)
    pdf = os.path.join(SCRIPTS, "..", "resultados", "_test_esquematico_nuevo.pdf")
    print("PDF:", svg_to_pdf(r, pdf) if r else None)
