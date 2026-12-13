#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_lean_spec_audit.py — smoke del extractor en Lean + manifiesto por declaración.

Verifica que el manifiesto commiteado (`spec/lean/HCMA.declarations.json`) es consistente con el
`.lean` actual: cada declaración tiene su enunciado ELABORADO (no el texto fuente), sus axiomas y
su hash POR DECLARACIÓN (dictamen Fable 5.2, corrección #1). Es el chequeo de que la herramienta de
ratificación humana sigue funcionando y de que el manifiesto no está desincronizado.
"""
import hashlib
import os
import subprocess
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LA  # noqa: E402

REPO = os.path.dirname(os.path.dirname(SCRIPTS))
LEAN = os.path.join(REPO, "spec", "lean", "HCMA.lean")

FAIL = []
SKIP = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def skip(name, detail=""):
    """Un chequeo que no se pudo verificar acá (p. ej. Lean no disponible). No es un PASS:
    se reporta aparte y con su propio símbolo, para no confundir 'verificado' con 'omitido'."""
    print(("  ⏭️  " if True else "") + name + (("  " + detail) if detail else ""))
    SKIP.append(name)


def main():
    manifest = LA.load_manifest()
    decls = manifest["declaraciones"]
    names = {it["nombre"] for it in decls}

    check("manifiesto extrae declaraciones", len(decls) > 50, str(len(decls)))

    for t in ("T6_recall_puro_iff", "T6_claim_never_recall_puro", "T6_recall_puro",
              "I13_relearn_blocks_any", "I13_supersede_always_allows",
              "I_promote_makes_canonical", "I_promote_human_source",
              "policy_agent_cannot_promote", "policy_agent_cannot_write_reserved",
              "I11_untrusted_never_canonical", "hashFn"):
        check(f"declaración presente: {t}", t in names)

    # toda declaración debe tener enunciado ELABORADO no vacío (corrección #1: no texto fuente)
    without_type = [it["nombre"] for it in decls if not (it.get("tipo") or "").strip()]
    check("todas con enunciado elaborado", not without_type, str(without_type[:5]))

    # hash por declaración (no por archivo): todas tienen hash de 64 hex
    sin_hash = [it["nombre"] for it in decls
                if not re_fullmatch_hex(it.get("hash", ""))]
    check("todas con hash por declaración", not sin_hash, str(sin_hash[:5]))

    # consistencia: el lean_sha256 del manifiesto debe ser el sha del .lean actual (sin correr Lean)
    with open(LEAN, "rb") as f:
        sha = hashlib.sha256(f.read()).hexdigest()
    check("manifiesto.lean_sha256 == sha256(.lean)", manifest["lean_sha256"] == sha,
          f"{manifest['lean_sha256'][:12]} vs {sha[:12]}")

    # consistencia fuerte: el manifiesto commiteado == build_manifest() (corre Lean; requiere lean)
    lean_bin = LA._lean_bin()
    if lean_bin and os.path.exists(lean_bin):
        built = LA.build_manifest(LEAN, lean_bin=lean_bin)
        check("manifiesto commiteado == build_manifest() (sin drift)", built == manifest,
              "regenerá con --generate-manifest")
    else:
        skip("manifiesto commiteado == build_manifest() (SKIP: lean no disponible)",
             f"lean_bin={lean_bin}")

    # impl determinista del skill explicar_lean
    uno = LA.explain_theorem(manifest, "T6_recall_puro_iff")
    check("explicar_teorema devuelve NL + enunciado elaborado + hash",
          uno is not None and uno["nombre"] == "T6_recall_puro_iff"
          and uno["nl"].strip() and uno["tipo"].strip() and uno["hash"],
          f"{uno and uno['nombre']} nl={bool(uno and uno['nl'])}")
    check("explicar_teorema(None) para nombre inexistente",
          LA.explain_theorem(manifest, "no_existe_xyz") is None)
    all_items = LA.explain_all(manifest)
    check("explicar_todos devuelve todas las declaraciones",
          len(all_items) == len(decls) and all_items[0]["nombre"] == decls[0]["nombre"])

    # golden del parser/extractor: pina la atribución NL y el enunciado elaborado de un teorema
    g = LA.explain_theorem(manifest, "T6_recall_puro_iff")
    check("golden: T6 kind=theorem", g is not None and g["kind"] == "theorem")
    check("golden: T6 tipo elaborado referencia gateDecision/RecallDecision",
          g is not None and "gateDecision" in g["tipo"] and "RecallDecision" in g["tipo"],
          g and g["tipo"][:80])
    check("golden: T6 NL menciona RECALL_PURO",
          g is not None and "RECALL_PURO" in (g["nl"] or "").upper())

    # CLI (impl surface: --list y --teorema)
    r_list = subprocess.run([sys.executable, os.path.join(SCRIPTS, "lean_spec_audit.py"),
                             "--list"], capture_output=True, text=True)
    check("CLI --list lista T6_recall_puro_iff",
          r_list.returncode == 0 and "T6_recall_puro_iff" in r_list.stdout,
          r_list.stdout.strip().splitlines()[0] if r_list.stdout else "")
    r_one = subprocess.run([sys.executable, os.path.join(SCRIPTS, "lean_spec_audit.py"),
                            "--teorema", "T6_recall_puro_iff"], capture_output=True, text=True)
    check("CLI --teorema imprime NL + enunciado elaborado",
          r_one.returncode == 0 and "T6_recall_puro_iff" in r_one.stdout
          and "Enunciado elaborado" in r_one.stdout)
    r_missing = subprocess.run([sys.executable, os.path.join(SCRIPTS, "lean_spec_audit.py"),
                                "--teorema", "no_existe_xyz"], capture_output=True, text=True)
    check("CLI --teorema falla (exit 2) para nombre inexistente", r_missing.returncode == 2)

    print(f"\nRESULT: {len(FAIL)} FAIL, {len(SKIP)} SKIP")
    sys.exit(1 if FAIL else 0)


def re_fullmatch_hex(s):
    import re
    return bool(re.fullmatch(r"[0-9a-f]{64}", s or ""))


if __name__ == "__main__":
    main()
