#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_lean_differential.py — diferencial Lean↔Python de las tablas de verdad.

Corre `lean_spec_audit.eval_probes()` (los `#eval` de Lean) y compara cada resultado contra el
código Python REAL. Cierra mecánicamente el "mirror mantenido a mano" (dictamen Fable 5.2 E9):

  - reservedNamespace ↔ monitor_facade.RESERVADOS_AGENTE + _norm_key_guard  (mirror 1:1)
  - agentAllows        ↔ monitor_channels.AGENT_OPS        (COMPLETO: 12 ops, verificado 1:1)
  - governanceOp       ↔ monitor_channels.GOVERNANCE_OPS   (COMPLETO: 47 ops, verificado 1:1)
  - trustedSource      ↔ sqlite_memory.TRUSTED_SOURCES     (mirror 1:1)
  - hitCobertura/gateDecision/gateDecisionTier ↔ la regla de la spec (2/3) — model-vs-spec
    (el model-vs-hcma_recall lo cubre test_refinement_lean.py, T6 por ejecución).

El mirror agent/gov se verifica BIDIRECCIONALMENTE (_complete_mirror): toda op de
AGENT_OPS/GOVERNANCE_OPS evalúa igual en Lean y Python, más negativos.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LA  # noqa: E402
import monitor_facade as MF  # noqa: E402
import monitor_channels as MC  # noqa: E402
import sqlite_memory as SM  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def _norm(result):
    if result == "true":
        return True
    if result == "false":
        return False
    if result.startswith("RecallDecision."):
        return result[len("RecallDecision."):]
    return result


def _reserved(key):
    return MF._norm_key_guard(key).startswith(MF.AGENT_RESERVED_NAMESPACES)


def _coverage(m, k):
    if k == 0:
        return False
    if k <= 2:
        return m == k
    return 3 * m >= 2 * k


def _gate(q, m, k, r):
    if q:
        return "no_hit"
    if not _coverage(m, k):
        return "no_hit"
    if r:
        return "hit_contextual"
    return "recall_puro"


def _gate_tier(v, q, m, k, r):
    if q:
        return "no_hit"
    if not _coverage(m, k):
        return "no_hit"
    if r:
        return "hit_contextual"
    return "recall_puro" if v else "hit_claimed"


def _gate_read(ok, q, m, k, r):
    # fail-closed: una lectura fallida NUNCA evalúa el gate (store_unreadable).
    if not ok:
        return "store_unreadable"
    return _gate(q, m, k, r)


def python_for(spec):
    kind = spec[0]
    if kind == "reserved":
        return _reserved(spec[1])
    if kind == "agent":
        return spec[1] in MC.AGENT_OPS
    if kind == "gov":
        return spec[1] in MC.GOVERNANCE_OPS
    if kind == "trusted":
        return spec[1] in SM.TRUSTED_SOURCES
    if kind == "cobertura":
        return _coverage(spec[1], spec[2])
    if kind == "gate":
        return _gate(spec[1], spec[2], spec[3], spec[4])
    if kind == "gate_tier":
        return _gate_tier(spec[1], spec[2], spec[3], spec[4], spec[5])
    if kind == "gate_read":
        return _gate_read(spec[1], spec[2], spec[3], spec[4], spec[5])
    raise ValueError(f"spec desconocida: {spec!r}")


def _complete_mirror():
    """Chequea el mirror COMPLETO: toda op de AGENT_OPS/GOVERNANCE_OPS (Python) debe matchear
    agentAllows/governanceOp (Lean), en ambas direcciones, y ser disjunta. Cierra el residual E9
    (antes agentAllows/governanceOp eran listas parciales)."""
    # Los alias canónicos en inglés mapean al MISMO handler que su nombre legado en español; la
    # spec formal Lean modela el conjunto LEGADO (español). Colapsamos los alias para que el mirror
    # compare los nombres canónicos que la spec realmente declara (la migración agregó los alias en
    # Python pero no en la spec Lean).
    _canon_to_legacy = {canonical: legacy for legacy, canonical in MF._CANONICAL_GOVERNANCE_OPS.items()}
    ops = sorted({_canon_to_legacy.get(op, op) for op in (MC.AGENT_OPS | MC.GOVERNANCE_OPS)})
    exprs = []
    cases = []  # (kind, op)
    for op in ops:
        exprs.append(f'agentAllows "{op}"')
        cases.append(("agent", op))
        exprs.append(f'governanceOp "{op}"')
        cases.append(("gov", op))
    # negativos (ops que no existen en ningún canal): deben ser false en ambos
    for op in ("definitivamente_no_existe", "watcher_procesar_log"):
        exprs.append(f'agentAllows "{op}"')
        cases.append(("agent", op))
        exprs.append(f'governanceOp "{op}"')
        cases.append(("gov", op))
    results = LA.eval_exprs(None, exprs)
    bad = 0
    for (kind, op), result in zip(cases, results):
        got = _norm(result)
        exp = (op in MC.AGENT_OPS) if kind == "agent" else (op in MC.GOVERNANCE_OPS)
        if got != exp:
            bad += 1
            check(f"mirror {kind}: {op}", False, f"lean={result!r} python={exp!r}")
    check(f"mirror completo agent/gov ({len(ops)} ops × 2)", bad == 0,
          f"{bad} desacuerdos de {len(cases)} casos")
    overlap = MC.AGENT_OPS & MC.GOVERNANCE_OPS
    check("AGENT_OPS y GOVERNANCE_OPS son disjuntos", not overlap, str(overlap))
    return bad == 0


def _lean_reserved_prefixes():
    """Literales de prefijo parseados de `reservedNamespace` en HCMA.lean (Lean ⊆ Python).

    Devuelve `(prefixes, convention_ok)`. `convention_ok` es False si alguna cláusula del cuerpo de
    `reservedNamespace` NO mantiene la forma `asciiPrefix k "<literal>".toList`: así el test FALLA
    explícitamente ante una rama nueva con otra construcción (que la regex de extracción no vería),
    en vez de ignorarla en silencio (#262)."""
    import re
    with open(LA.default_lean_path(), encoding="utf-8") as f:
        src = f.read()
    m = re.search(r'def reservedNamespace\b.*?:=\s*\n(.*?)(?=\n\n)', src, re.S)
    body = m.group(1) if m else ""
    # quitar la línea `let k := ...` (no es una cláusula de prefijo)
    body = re.sub(r'^\s*let\s+k\s*:=.*$', '', body, flags=re.M)
    prefixes = set(re.findall(r'asciiPrefix\s+k\s+"([^"]+)"', body))
    # toda cláusula debe ser `asciiPrefix k "<literal>".toList`; al quitarlas + `||` + espacios,
    # el resto debe quedar vacío (de lo contrario hay una rama con otra construcción).
    remainder = re.sub(r'asciiPrefix\s+k\s+"[^"]*"\s*\.toList', '', body)
    remainder = re.sub(r'\|\||\s', '', remainder)
    return prefixes, (remainder == "")


def _complete_reserved_mirror():
    """(#103) mirror COMPLETO de `reservedNamespace`: TODO prefijo de AGENT_RESERVED_NAMESPACES
    evalúa `reservedNamespace "<prefijo>x"` = true en Lean, más negativos. Cierra el 'mirror mantenido
    a mano' (antes `expected_reserved` en test_refinement_lean.py era un set manual); ahora el espejo
    se verifica mecánicamente contra Lean, no solo contra el set del test."""
    prefixes = list(MF.AGENT_RESERVED_NAMESPACES)
    exprs = [f'reservedNamespace "{p}x"' for p in prefixes]
    exprs += ['reservedNamespace "auto:color"', 'reservedNamespace "color_perro"']
    results = LA.eval_exprs(None, exprs)
    bad = 0
    for p, result in zip(prefixes, results):
        if _norm(result) is not True:
            bad += 1
            check(f"reserved mirror: {p}", False, f"lean={result!r}")
    for result in results[len(prefixes):]:
        if _norm(result) is not False:
            bad += 1
            check("reserved mirror (negativo)", False, f"lean={result!r}")
    check(f"mirror reservado completo ({len(prefixes)} prefijos + 2 negativos)", bad == 0,
          f"{bad} desacuerdos de {len(results)} casos")
    # (#103) Lean ⊆ Python: parsear los literales de reservedNamespace directo del .lean (detecta un
    # 47.º prefijo extra o un typo que el mirror Python⊆Lean de arriba no vería).
    lean_prefixes, convention_ok = _lean_reserved_prefixes()
    check("reservedNamespace usa solo cláusulas asciiPrefix k \"...\" (sin ramas opacas)",
          convention_ok)
    check("reservedNamespace == AGENT_RESERVED_NAMESPACES (bidireccional, parseado del .lean)",
          lean_prefixes == set(MF.AGENT_RESERVED_NAMESPACES),
          f"diff={sorted(lean_prefixes ^ set(MF.AGENT_RESERVED_NAMESPACES))}")
    return bad == 0


def main():
    # (#262) SKIP explícito (exit 0) cuando falta el binario `lean`: el conftest lo reclasifica como
    # skip (línea "SKIP: ..."), no como falso verde. Si `lean` EXISTE, un fallo de eval_probes propaga
    # exit 1 vía `sys.exit(main())` (antes el `return 1` era ignorado por `if __name__ == "__main__"`).
    lean_bin = LA._lean_bin()
    if not lean_bin or not os.path.exists(lean_bin):
        # "dependencia" matchea ALLOWED_SKIP_PATTERNS en conftest.py (no usar "lean" suelto,
        # que matchearía "clean").
        print(f"SKIP: lean no disponible (dependencia ausente: HCMA_LEAN_BIN={lean_bin!r})")
        return 0
    try:
        results = LA.eval_probes(lean_bin=lean_bin)
    except RuntimeError as e:
        check("eval_probes corre", False, str(e))
        return 1

    n_ok = 0
    for label, spec, result in results:
        got = _norm(result)
        exp = python_for(spec)
        if got == exp:
            n_ok += 1
        else:
            check(f"diferencial: {label}", False, f"lean={result!r} python={exp!r}")

    check(f"diferencial Lean↔Python idéntico", n_ok == len(results),
          f"{n_ok}/{len(results)} casos")
    check("los espejos de política coinciden (reserved/agent/gov/trusted)",
          all(_norm(r) == python_for(s) for _, s, r in results
              if s[0] in ("reserved", "agent", "gov", "trusted")))

    _complete_mirror()
    _complete_reserved_mirror()

    print(f"\nRESULT: {len(FAIL)} FAIL  (diferencial {n_ok}/{len(results)})")
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
