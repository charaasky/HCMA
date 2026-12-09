#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""lean_spec_audit.py — ledger de ratificación del spec Lean (NL ↔ formal).

Problema (arXiv:2610.08144): un formalismo generado por un modelo COMPILA, pero puede no capturar
la INTENCIÓN en lenguaje natural. Resolver esa ambigüedad automáticamente es indecidible (SCI=∞).
Este script NO la resuelve: la hace AUDITABLE, para que un HUMANO decida en su idioma.

Empareja cada teorema/definición del spec (`spec/lean/HCMA.lean`) con su comentario en lenguaje
natural (el `--` que lo antecede) y emite:

  1) un reporte Markdown legible por humanos (español, el idioma de los comentarios), con un
     casillero de decisión por teorema: [ ] ratificado · [ ] ambiguo · [ ] rechazado.
  2) un manifiesto JSON content-addressed: `{lean_sha256, teoremas: [{nombre, kind, nl, enunciado}]}`
     + `estado` de ratificación (arranca en "no_ratificado").

El humano no necesita hablar Lean: lee la descripción NL, mira el enunciado formal, y decide si
"eso es lo que quise decir". La decisión se guarda en el manifiesto (o en un hecho gobernado
`spec_ratificacion:<teorema>`, el patrón HCMA de ratificación humana).

Uso:
  python3 architecture/scripts/lean_spec_audit.py --lean spec/lean/HCMA.lean
  python3 architecture/scripts/lean_spec_audit.py --lean spec/lean/HCMA.lean --json out.json
"""
import argparse
import hashlib
import json
import os
import re
import sys

DECL = re.compile(r"^(theorem|def|axiom|example|inductive|structure)\s+([A-Za-z0-9_']+)")


def _parse(lean_path):
    """Devuelve [(kind, nombre, nl, enunciado)] para cada declaración con su comentario NL."""
    with open(lean_path, encoding="utf-8") as f:
        lines = f.read().splitlines()

    out = []
    comment = []          # líneas '--' acumuladas (descripción NL)
    for i, line in enumerate(lines):
        stripped = line.strip()
        if stripped.startswith("--"):
            # quitar el '--' y el espacio; conservar el texto NL
            comment.append(stripped[2:].strip())
            continue
        m = DECL.match(stripped)
        if m:
            kind, name = m.group(1), m.group(2)
            # enunciado = la proposición formal: desde esta línea hasta ':=' (exclusive)
            stmt = [stripped]
            j = i + 1
            while j < len(lines):
                nxt = lines[j].strip()
                if nxt == "" or nxt.startswith(":=") or nxt.startswith("where") or DECL.match(nxt):
                    break
                stmt.append(nxt)
                j += 1
            nl = "\n".join(comment).strip()
            out.append({"kind": kind, "nombre": name,
                        "nl": nl, "enunciado": " ".join(stmt)})
            comment = []
        elif stripped == "":
            # línea vacía separa bloques de comentario; NO descartar el comentario aún
            pass
    return out


def _report_md(items, lean_sha):
    """Reporte Markdown para ratificación humana."""
    lines = [
        "# Ratificación del spec Lean — revisión humana (NL ↔ formal)",
        "",
        f"Hash del spec auditado: `{lean_sha}`",
        "",
        "Cada teorema tiene: (1) la descripción en **lenguaje natural** (como está escrita en el",
        "`.lean`), (2) el **enunciado formal** (lo que Lean verifica), y (3) tu **decisión**:",
        "¿la formalización dice lo que vos quisiste decir?",
        "",
        "Decisión por teorema: `[x] ratificado` · `[ ] ambiguo` · `[ ] rechazado` (agregá tu",
        "nota en tu idioma cuando sea ambiguo/rechazado).",
        "",
        "---",
        "",
    ]
    for it in items:
        lines.append(f"## {it['nombre']}  (`{it['kind']}`)")
        lines.append("")
        nl = it["nl"] or "_(sin descripción NL — revisar)_"
        lines.append("**Lenguaje natural (intención):**")
        lines.append(f"> {nl}")
        lines.append("")
        lines.append("**Enunciado formal (Lean):**")
        lines.append(f"```lean\n{it['enunciado']}\n```")
        lines.append("")
        lines.append("- [ ] ratificado")
        lines.append("- [ ] ambiguo — nota (ES/EN/…):")
        lines.append("- [ ] rechazado — nota (ES/EN/…):")
        lines.append("")
        lines.append("---")
        lines.append("")
    return "\n".join(lines)


def main(argv):
    REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lean", default=os.path.join(REPO, "spec", "lean", "HCMA.lean"))
    ap.add_argument("--out-md")
    ap.add_argument("--json")
    a = ap.parse_args(argv)

    lean_path = a.lean
    with open(lean_path, "rb") as f:
        lean_sha = hashlib.sha256(f.read()).hexdigest()
    items = _parse(lean_path)

    md = _report_md(items, lean_sha)
    if a.out_md:
        with open(a.out_md, "w", encoding="utf-8") as f:
            f.write(md)
    else:
        sys.stdout.write(md)

    if a.json:
        manifest = {"lean_sha256": lean_sha, "teoremas": items}
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2, sort_keys=True)
        print(f"\nmanifiesto JSON: {a.json} ({len(items)} declaraciones)", file=sys.stderr)

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
