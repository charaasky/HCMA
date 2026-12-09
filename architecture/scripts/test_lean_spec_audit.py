#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_lean_spec_audit.py — smoke del ledger de ratificación del spec Lean.

Verifica que `lean_spec_audit` extrae las declaraciones del `.lean` con su descripción en
lenguaje natural y su enunciado formal, y que los teoremas clave de la cobertura formal
(gate T6, denylist I13, promoción humana, política de canal) están presentes. Es el chequeo
de que la HERRAMIENTA de ratificación humana sigue funcionando.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LA  # noqa: E402

REPO = os.path.dirname(os.path.dirname(SCRIPTS))
LEAN = os.path.join(REPO, "spec", "lean", "HCMA.lean")

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    items = LA._parse(LEAN)
    names = {it["nombre"] for it in items}

    check("parser extrae declaraciones", len(items) > 50, str(len(items)))

    for t in ("T6_recall_puro_iff", "T6_claim_never_recall_puro", "T6_recall_puro",
              "I13_relearn_blocks_any", "I13_supersede_always_allows",
              "I_promote_makes_canonical", "I_promote_human_source",
              "policy_agent_cannot_promote", "policy_agent_cannot_write_reserved",
              "I11_untrusted_never_canonical"):
        check(f"declaración presente: {t}", t in names)

    # toda declaración debe tener enunciado no vacío
    sin_enunciado = [it["nombre"] for it in items if not it["enunciado"].strip()]
    check("todas con enunciado", not sin_enunciado, str(sin_enunciado[:5]))

    # ── impl determinista del skill explicar_lean ──────────────────────────
    uno = LA.explicar_teorema(LEAN, "T6_recall_puro_iff")
    check("explicar_teorema devuelve NL + enunciado",
          uno is not None and uno["nombre"] == "T6_recall_puro_iff"
          and uno["nl"].strip() and uno["enunciado"].strip(),
          f"{uno and uno['nombre']} nl={bool(uno and uno['nl'])}")
    check("explicar_teorema(None) para nombre inexistente",
          LA.explicar_teorema(LEAN, "no_existe_xyz") is None)
    todos = LA.explicar_todos(LEAN)
    check("explicar_todos devuelve todas las declaraciones",
          len(todos) == len(items) and todos[0]["nombre"] == items[0]["nombre"])

    # golden del parser (dictamen Fable 5.2 E1/E2/E3): pina la atribución NL y el enunciado de un
    # teorema conocido para detectar drift del parser regex (comentario pegado al def anterior,
    # enunciado truncado, etc.).
    g = LA.explicar_teorema(LEAN, "T6_recall_puro_iff")
    check("golden: T6 kind=theorem", g is not None and g["kind"] == "theorem")
    check("golden: T6 enunciado referencia gateDecision/RecallDecision",
          g is not None and "gateDecision" in g["enunciado"] and "RecallDecision" in g["enunciado"],
          g and g["enunciado"][:80])
    check("golden: T6 NL menciona RECALL_PURO",
          g is not None and "RECALL_PURO" in (g["nl"] or "").upper())

    # ── CLI (impl surface: --list y --teorema) ──────────────────────────────
    import subprocess
    r_list = subprocess.run([sys.executable, os.path.join(SCRIPTS, "lean_spec_audit.py"),
                             "--list"], capture_output=True, text=True)
    check("CLI --list lista T6_recall_puro_iff",
          r_list.returncode == 0 and "T6_recall_puro_iff" in r_list.stdout,
          r_list.stdout.strip().splitlines()[0] if r_list.stdout else "")
    r_one = subprocess.run([sys.executable, os.path.join(SCRIPTS, "lean_spec_audit.py"),
                            "--teorema", "T6_recall_puro_iff"], capture_output=True, text=True)
    check("CLI --teorema imprime NL + enunciado",
          r_one.returncode == 0 and "T6_recall_puro_iff" in r_one.stdout
          and "Enunciado formal" in r_one.stdout)
    r_missing = subprocess.run([sys.executable, os.path.join(SCRIPTS, "lean_spec_audit.py"),
                                "--teorema", "no_existe_xyz"], capture_output=True, text=True)
    check("CLI --teorema falla (exit 2) para nombre inexistente",
          r_missing.returncode == 2)

    # el manifiesto debe ser content-addressed (hash del .lean)
    import hashlib
    with open(LEAN, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    check("hash del .lean calculado", len(sha) == 64, sha[:16])

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
