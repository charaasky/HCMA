#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""lean_spec_audit.py — ledger de ratificación del spec Lean (NL ↔ formal).

Problema (arXiv:2610.08144): un formalismo generado por un modelo COMPILA, pero puede no capturar
la INTENCIÓN en lenguaje natural. Resolver esa ambigüedad automáticamente es indecidible (SCI=∞).
Este script NO la resuelve: la hace AUDITABLE, para que un HUMANO decida en su idioma.

A diferencia del parser regex anterior, el ENUNCIADO de cada declaración se extrae con **Lean**
(`#check` = tipo elaborado, con los binders implícitos explicitados) y sus **axiomas** con
`#print axioms`. El NL sigue viniendo del comentario `--` (Lean no conserva comentarios). Cada
declaración tiene un **hash propio** (no el del archivo completo), de modo que editar UN teorema
invalida solo SU ratificación, no las demás (dictamen Fable 5.2, corrección #1).

Emite:
  1) un reporte Markdown con la intención NL, el enunciado elaborado, los axiomas y el hash por
     declaración, más un casillero [ ] ratificado · [ ] ambiguo · [ ] rechazado.
  2) un manifiesto JSON content-addressed por declaración (spec/lean/HCMA.declarations.json),
     que es lo que el monitor consulta en tiempo de ratificación (sin correr Lean).

Uso:
  python3 architecture/scripts/lean_spec_audit.py --generate-manifest   # (re)escribe el manifiesto
  python3 architecture/scripts/lean_spec_audit.py --teorema T6_recall_puro_iff
  python3 architecture/scripts/lean_spec_audit.py --list
  python3 architecture/scripts/lean_spec_audit.py --json out.json
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

DECL = re.compile(r"^(theorem|def|axiom|example|inductive|structure|opaque)\s+([A-Za-z0-9_']+)")

# Tablas de verdad (#eval) para ratificación humana + test diferencial Lean↔Python.
# Cada entrada: (label, expresión Lean, spec-declarativa). La spec es un tuple de datos puros que
# el test resuelve contra el código Python real (reserved/agent/gov/trusted) o contra la regla de
# la spec (cobertura/gate/gate_tier).
EVAL_PROBES = [
    # ── namespaces reservados (↔ monitor_facade.RESERVADOS_AGENTE + _norm_key_guard) ──
    ("reservedNamespace 'u:alice:color'", 'reservedNamespace "u:alice:color"',
     ("reserved", "u:alice:color")),
    ("reservedNamespace 'chunk:abc123'", 'reservedNamespace "chunk:abc123"',
     ("reserved", "chunk:abc123")),
    ("reservedNamespace 'forecast:drift:x'", 'reservedNamespace "forecast:drift:x"',
     ("reserved", "forecast:drift:x")),
    ("reservedNamespace 'skill:demo:spec'", 'reservedNamespace "skill:demo:spec"',
     ("reserved", "skill:demo:spec")),
    ("reservedNamespace 'spec_ratificacion:T6'", 'reservedNamespace "spec_ratificacion:T6"',
     ("reserved", "spec_ratificacion:T6")),
    ("reservedNamespace 'color_perro'", 'reservedNamespace "color_perro"',
     ("reserved", "color_perro")),
    ("reservedNamespace 'Chunk:x' (mayúscula)", 'reservedNamespace "Chunk:x"',
     ("reserved", "Chunk:x")),
    ("reservedNamespace 'U:alice:x' (mayúscula)", 'reservedNamespace "U:alice:x"',
     ("reserved", "U:alice:x")),
    ("reservedNamespace 'mcp:evil:tool'", 'reservedNamespace "mcp:evil:tool"',
     ("reserved", "mcp:evil:tool")),
    ("reservedNamespace 'mcp_receta:p:t'", 'reservedNamespace "mcp_receta:p:t"',
     ("reserved", "mcp_receta:p:t")),
    ("reservedNamespace 'mcp_obs:p:t:h'", 'reservedNamespace "mcp_obs:p:t:h"',
     ("reserved", "mcp_obs:p:t:h")),
    # ── allowlist por canal (↔ monitor_channels.AGENT_OPS / GOVERNANCE_OPS) ──
    ("agentAllows 'propuesta_write'", 'agentAllows "propuesta_write"', ("agent", "propuesta_write")),
    ("agentAllows 'tomar_tarea'", 'agentAllows "tomar_tarea"', ("agent", "tomar_tarea")),
    ("agentAllows 'eliminar_hecho'", 'agentAllows "eliminar_hecho"', ("agent", "eliminar_hecho")),
    ("agentAllows 'ratificar_teorema'", 'agentAllows "ratificar_teorema"', ("agent", "ratificar_teorema")),
    ("agentAllows 'pedir_egreso'", 'agentAllows "pedir_egreso"', ("agent", "pedir_egreso")),
    ("governanceOp 'ratificar_teorema'", 'governanceOp "ratificar_teorema"', ("gov", "ratificar_teorema")),
    ("governanceOp 'eliminar_hecho'", 'governanceOp "eliminar_hecho"', ("gov", "eliminar_hecho")),
    ("governanceOp 'propuesta_write'", 'governanceOp "propuesta_write"', ("gov", "propuesta_write")),
    # ── fuentes confiables (↔ sqlite_memory.TRUSTED_SOURCES) ──
    ("trustedSource 'calculadora'", 'trustedSource "calculadora"', ("trusted", "calculadora")),
    ("trustedSource 'ingeniero'", 'trustedSource "ingeniero"', ("trusted", "ingeniero")),
    ("trustedSource 'modelo'", 'trustedSource "modelo"', ("trusted", "modelo")),
    ("trustedSource 'chat:usuario'", 'trustedSource "chat:usuario"', ("trusted", "chat:usuario")),
    # ── cobertura de key (regla: k≤2 → m=k ; k≥3 → 3m ≥ 2k) ──
    ("hitCobertura m=0 k=0", 'hitCobertura 0 0', ("cobertura", 0, 0)),
    ("hitCobertura m=1 k=1", 'hitCobertura 1 1', ("cobertura", 1, 1)),
    ("hitCobertura m=1 k=2", 'hitCobertura 1 2', ("cobertura", 1, 2)),
    ("hitCobertura m=2 k=3", 'hitCobertura 2 3', ("cobertura", 2, 3)),
    ("hitCobertura m=1 k=3", 'hitCobertura 1 3', ("cobertura", 1, 3)),
    ("hitCobertura m=3 k=4", 'hitCobertura 3 4', ("cobertura", 3, 4)),
    # ── gate determinista T6 (q=false = query no vacía; r = residuo) ──
    ("gateDecision q=F m=1 k=1 r=F", 'gateDecision false 1 1 false', ("gate", False, 1, 1, False)),
    ("gateDecision q=F m=1 k=1 r=T", 'gateDecision false 1 1 true', ("gate", False, 1, 1, True)),
    ("gateDecision q=T m=1 k=1 r=F", 'gateDecision true 1 1 false', ("gate", True, 1, 1, False)),
    ("gateDecision q=F m=1 k=2 r=F", 'gateDecision false 1 2 false', ("gate", False, 1, 2, False)),
    # ── gate con tier (verified → RECALL_PURO ; claimed → HIT_CLAIMED) ──
    ("gateDecisionTier v=T q=F m=1 k=1 r=F", 'gateDecisionTier true false 1 1 false',
     ("gate_tier", True, False, 1, 1, False)),
    ("gateDecisionTier v=F q=F m=1 k=1 r=F", 'gateDecisionTier false false 1 1 false',
     ("gate_tier", False, False, 1, 1, False)),
    ("gateDecisionTier v=F q=F m=1 k=1 r=T", 'gateDecisionTier false false 1 1 true',
     ("gate_tier", False, False, 1, 1, True)),
    # ── gateRead (fail-closed de lectura): readOk=false ⇒ store_unreadable ; readOk=true ⇒ gate puro ──
    ("gateRead readOK=F q=F m=1 k=1 r=F", 'gateRead false false 1 1 false',
     ("gate_read", False, False, 1, 1, False)),
    ("gateRead readOK=T q=F m=1 k=1 r=F", 'gateRead true false 1 1 false',
     ("gate_read", True, False, 1, 1, False)),
]


# Orden de ratificación (dictamen Fable 5.2, corrección #5): el significado vive en el axioma y
# los def (y tipos), no en los teoremas triviales. Se muestran primero los que definen el dominio.
_ORDEN_KIND = {"axiom": 0, "opaque": 0, "inductive": 1, "structure": 1, "def": 2,
              "theorem": 3, "example": 4}

# Tácticas que indican RAZONAMIENTO sustantivo (no reducción trivial). Si la prueba no las usa,
# el teorema es un corolario directo de una definición (heurística, no propiedad formal).
_TACTICAS_SUSTANTIVAS = (
    "induction", "intro", "intros", "have", "constructor", "apply", "rw", "omega",
    "subst", "rcases", "refine", "use", "exfalso", "contrapose", "ring", "linarith",
    "simp_all", "cases ",
)


def _parse(lean_path):
    """Devuelve [{kind, nombre, nl, cuerpo}] (cuerpo = texto fuente de la declaración)."""
    with open(lean_path, encoding="utf-8") as f:
        lines = f.read().splitlines()

    decls = []  # (índice_de_línea, kind, nombre)
    for i, line in enumerate(lines):
        m = DECL.match(line.strip())
        if m:
            decls.append((i, m.group(1), m.group(2)))

    out = []
    for d, (i, kind, name) in enumerate(decls):
        end = decls[d + 1][0] if d + 1 < len(decls) else len(lines)
        body = list(lines[i:end])
        while body and (not body[-1].strip() or body[-1].strip().startswith("--")):
            body.pop()
        source_text = "\n".join(body).strip()
        # comentario NL = bloque '--' CONTIGUO inmediatamente anterior (sin saltar líneas en blanco:
        # evita fusionar un encabezado de sección o un comentario suelto con la declaración).
        j = i - 1
        cmts = []
        while j >= 0 and lines[j].strip().startswith("--"):
            cmts.append(lines[j].strip()[2:].strip())
            j -= 1
        cmts.reverse()
        out.append({"kind": kind, "nombre": name, "nl": "\n".join(cmts).strip(),
                    "cuerpo": source_text})
    return out


def _is_derived(kind, declaration_body):
    """Corolario trivial: un teorema cuya prueba no usa razonamiento sustantivo (heurística)."""
    if kind == "example":
        return True
    if kind != "theorem":
        return False
    idx = declaration_body.find(":=")
    if idx == -1:
        return False
    proof = declaration_body[idx + 2:]
    return not any(t in proof for t in _TACTICAS_SUSTANTIVAS)


def _lean_bin():
    """Ruta del binario `lean` (HCMA_LEAN_BIN > PATH > ~/.elan/bin/lean)."""
    env = os.environ.get("HCMA_LEAN_BIN")
    if env:
        return env
    found = shutil.which("lean")
    if found:
        return found
    return os.path.expanduser("~/.elan/bin/lean")


def _parse_lean_output(out, declaration_names):
    """Parsea la salida de `lean` sobre el probe (#check + #print axioms intercalados).

    Devuelve (checks, axioms): checks[name] = texto elaborado del #check (con binders explícitos);
    axioms[name] = lista de axiomas (orden estable)."""
    names_set = set(declaration_names)
    lines = out.splitlines()
    checks = {}
    axioms = {}
    i = 0
    n = len(lines)

    def is_check_start(line):
        if not line or line[0].isspace() or line.startswith("'"):
            return False
        tok = line.split()[0] if line.split() else ""
        return tok in names_set

    while i < n:
        line = lines[i]
        m0 = re.match(r"^'([^']+)' does not depend on any axioms$", line)
        if m0:
            axioms[m0.group(1)] = []
            i += 1
            continue
        m1 = re.match(r"^'([^']+)' depends on axioms: \[(.*)$", line)
        if m1:
            name = m1.group(1)
            rest = m1.group(2)
            while "]" not in rest:
                i += 1
                if i >= n:
                    break
                rest += lines[i]
            rest = rest.split("]", 1)[0]
            axioms[name] = [a.strip() for a in rest.split(",") if a.strip()]
            i += 1
            continue
        if is_check_start(line):
            block = [line]
            i += 1
            while i < n and (lines[i].startswith(" ") or lines[i].startswith("\t")):
                block.append(lines[i])
                i += 1
            name = line.split()[0]
            checks[name] = "\n".join(block).strip()
            continue
        i += 1
    return checks, axioms


def _extract_lean(lean_path, names, lean_bin=None):
    """Ejecuta Lean sobre un probe (HCMA.lean + #check/#print axioms) y devuelve (checks, axioms)."""
    lean_bin = lean_bin or _lean_bin()
    if not lean_bin or not os.path.exists(lean_bin):
        raise RuntimeError(f"lean no disponible (HCMA_LEAN_BIN={lean_bin!r}); "
                           "no se puede extraer el enunciado elaborado")
    probe = ["#check " + n for n in names] + ["#print axioms " + n for n in names]
    with open(lean_path, "rb") as f:
        base = f.read().decode()
    fd, tmp = tempfile.mkstemp(suffix=".lean", dir=os.path.dirname(os.path.abspath(lean_path)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(base)
            f.write("\n")
            f.write("\n".join(probe))
            f.write("\n")
        proc = subprocess.run([lean_bin, tmp], capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"lean falló en la extracción:\n{proc.stderr[-2000:]}")
        return _parse_lean_output(proc.stdout, set(names))
    finally:
        os.unlink(tmp)


def eval_exprs(lean_path, exprs, lean_bin=None):
    """Corre `#eval` sobre `exprs` (una por línea) y devuelve [resultado_str] en orden.

    Útil para tablas dinámicas (p. ej. enumerar AGENT_OPS/GOVERNANCE_OPS en el test diferencial).
    Asume que cada `#eval` imprime UNA línea (Bool/RecallDecision)."""
    lean_path = lean_path or default_lean_path()
    lean_bin = lean_bin or _lean_bin()
    if not lean_bin or not os.path.exists(lean_bin):
        raise RuntimeError(f"lean no disponible (HCMA_LEAN_BIN={lean_bin!r})")
    with open(lean_path, "rb") as f:
        base = f.read().decode()
    fd, tmp = tempfile.mkstemp(suffix=".lean", dir=os.path.dirname(os.path.abspath(lean_path)))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(base)
            f.write("\n")
            f.write("\n".join("#eval " + e for e in exprs))
            f.write("\n")
        proc = subprocess.run([lean_bin, tmp], capture_output=True, text=True)
        if proc.returncode != 0:
            raise RuntimeError(f"lean falló en #eval:\n{proc.stderr[-2000:]}")
        lines = [l.strip() for l in proc.stdout.splitlines() if l.strip()]
        if len(lines) != len(exprs):
            raise RuntimeError(f"#eval devolvió {len(lines)} líneas, esperaba {len(exprs)}")
        return lines
    finally:
        os.unlink(tmp)


def eval_probes(lean_path=None, lean_bin=None):
    """Corre los `#eval` de EVAL_PROBES y devuelve [(label, spec, resultado_str)].

    Cada `#eval` imprime una línea (Bool → true/false; RecallDecision → RecallDecision.x). Se
    parsea en el MISMO orden de EVAL_PROBES. Es la fuente de las tablas de verdad del reporte y
    del test diferencial Lean↔Python."""
    exprs = [e for _, e, _ in EVAL_PROBES]
    lines = eval_exprs(lean_path, exprs, lean_bin=lean_bin)
    return [(label, spec, result) for (label, _, spec), result in zip(EVAL_PROBES, lines)]


def _decl_hash(kind, name, nl, type_text, axioms, body=""):
    """Hash content-addressed de UNA declaración (independiente del resto del archivo).

    El CUERPO se incluye solo para def/inductive/structure, donde `#check` da el TIPO (que no
    captura el cuerpo ni los constructores) y el significado vive en el cuerpo. Para theorem/axiom/
    opaque el TIPO ES el significado (la prueba es evidencia, no contenido)."""
    obj = {"kind": kind, "nombre": name, "nl": nl, "tipo": type_text, "axiomas": sorted(axioms)}
    if kind in ("def", "inductive", "structure"):
        obj["cuerpo"] = body
    canon = json.dumps(obj, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(canon.encode()).hexdigest()


def default_lean_path():
    """Ruta por defecto del spec Lean (repo/spec/lean/HCMA.lean), relativa al módulo."""
    REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(REPO, "spec", "lean", "HCMA.lean")


def default_manifest_path():
    """Ruta por defecto del manifiesto content-addressed por declaración."""
    REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    return os.path.join(REPO, "spec", "lean", "HCMA.declarations.json")


def build_manifest(lean_path=None, lean_bin=None):
    """Construye el manifiesto por declaración (corre Lean). Devuelve el dict."""
    lean_path = lean_path or default_lean_path()
    src = _parse(lean_path)
    names = [it["nombre"] for it in src]
    checks, axioms = _extract_lean(lean_path, names, lean_bin=lean_bin)
    with open(lean_path, "rb") as f:
        lean_sha = hashlib.sha256(f.read()).hexdigest()
    declaraciones = []
    for it in src:
        n = it["nombre"]
        kind = checks.get(n, "")
        ax = sorted(axioms.get(n, []))
        d = {
            "kind": it["kind"], "nombre": n, "nl": it["nl"],
            "tipo": kind, "axiomas": ax,
            "derivado": _is_derived(it["kind"], it["cuerpo"]),
            "hash": _decl_hash(it["kind"], n, it["nl"], kind, ax, body=it["cuerpo"]),
        }
        # el CUERPO se guarda y se muestra para def/inductive/structure (ahí vive el significado;
        # el `#check` da solo el tipo). dictamen Fable 5.2: el humano debe VER lo que ratifica.
        if it["kind"] in ("def", "inductive", "structure"):
            d["cuerpo"] = it["cuerpo"]
        declaraciones.append(d)
    return {"schema": 3, "lean_sha256": lean_sha, "nl_origen": "modelo",
            "declaraciones": declaraciones}


def load_manifest(manifest_path=None):
    """Lee el manifiesto commiteado (sin correr Lean)."""
    with open(manifest_path or default_manifest_path(), encoding="utf-8") as f:
        return json.load(f)


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'nombre': 'name'}


def _accept_legacy_api_keywords(function):
    """Accept historical keyword names without changing serialized fields."""
    @_api_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_API_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_api_keywords
def explain_theorem(manifest, name):
    """Devuelve la declaración `nombre` del manifiesto (nl + enunciado elaborado + axiomas + hash)."""
    for it in manifest["declaraciones"]:
        if it["nombre"] == name:
            return it
    return None


def explain_all(manifest):
    """Todas las declaraciones del manifiesto."""
    return manifest["declaraciones"]


def _eval_md(results):
    """Tabla de verdad Markdown (resultados #eval) para ratificación humana."""
    lines = [
        "## Tablas de verdad (`#eval`) — ratificables sin leer Lean",
        "",
        "Valores concretos evaluados por Lean. Un humano puede ratificar estas filas sin entender",
        "el enunciado formal: cada fila es un comportamiento observable del gate y de la política.",
        "",
        "| Caso | Resultado (Lean) |",
        "|---|---|",
    ]
    for label, _spec, result in results:
        lines.append(f"| `{label}` | `{result}` |")
    lines.append("")
    return "\n".join(lines)


def _report_md(declaraciones, lean_sha):
    """Reporte Markdown para ratificación humana, ordenado: axioma/def primero, teoremas después."""
    ordenadas = sorted(declaraciones, key=lambda it: _ORDEN_KIND.get(it["kind"], 9))
    n_defs = sum(1 for it in declaraciones if _ORDEN_KIND.get(it["kind"], 9) <= 2)
    n_teo = sum(1 for it in declaraciones if it["kind"] in ("theorem", "example"))
    n_der = sum(1 for it in declaraciones if it.get("derivado"))
    lines = [
        "# Ratificación del spec Lean — revisión humana (NL ↔ formal)",
        "",
        f"Hash del spec auditado: `{lean_sha}`",
        "",
        f"**{len(declaraciones)} declaraciones** — {n_defs} definiciones/axiomas/tipos + "
        f"{n_teo} teoremas ({n_der} corolarios triviales).",
        "",
        "Ratificá **primero las definiciones y el axioma** (ahí vive el significado); los teoremas",
        "marcados `[derivado]` son corolarios directos de una definición (heurística, no propiedad formal).",
        "",
        "Todo el **lenguaje natural es propuesta del modelo** (`origen: modelo`, campo `nl_origen`);",
        "la ratificación de cada intención es tuya.",
        "",
        "Cada declaración tiene: (1) la **intención NL** (comentario `--`), (2) el **enunciado",
        "elaborado** (lo que Lean verifica, con los binders implícitos explicitados), (3) los",
        "**axiomas** de su prueba, (4) su **hash** (por declaración, no por archivo) y (5) tu",
        "**decisión**. ¿La formalización dice lo que vos quisiste decir?",
        "",
        "Decisión: `[x] ratificado` · `[ ] ambiguo` · `[ ] rechazado` (nota en tu idioma).",
        "",
        "---",
        "",
    ]
    for it in ordenadas:
        badge = " · `[derivado]`" if it.get("derivado") else ""
        lines.append(f"## {it['nombre']}  (`{it['kind']}`{badge})")
        lines.append("")
        nl = it["nl"] or "_(sin NL propio)_"
        lines.append("**Lenguaje natural (intención):**")
        lines.append(f"> {nl}")
        lines.append("")
        lines.append("**Enunciado elaborado (Lean):**")
        lines.append(f"```lean\n{it['tipo'] or '_(sin tipo)_'}\n```")
        if it["kind"] in ("def", "inductive", "structure") and it.get("cuerpo"):
            lines.append("")
            lines.append("**Cuerpo (fuente — define el comportamiento; ratificá ESTO):**")
            lines.append(f"```lean\n{it['cuerpo']}\n```")
        lines.append("")
        ax = ", ".join(it["axiomas"]) if it["axiomas"] else "_(ninguno)_"
        lines.append(f"**Axiomas:** `{ax}`")
        lines.append(f"**Hash (declaración):** `{it['hash']}`")
        lines.append("")
        lines.append("- [ ] ratificado")
        lines.append("- [ ] ambiguo — nota (ES/EN/…):")
        lines.append("- [ ] rechazado — nota (ES/EN/…):")
        lines.append("")
        lines.append("---")
        lines.append("")
    return "\n".join(lines)


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--lean", default=default_lean_path())
    ap.add_argument("--manifest", default=default_manifest_path(),
                    help="ruta del manifiesto por declaración")
    ap.add_argument("--lean-bin", default=None, help="ruta del binario lean (def: HCMA_LEAN_BIN/PATH)")
    ap.add_argument("--out-md")
    ap.add_argument("--json")
    ap.add_argument("--teorema", dest="theorem", help="explicar un único teorema/def por nombre")
    ap.add_argument("--list", action="store_true", help="listar nombres de todas las declaraciones")
    ap.add_argument("--generate-manifest", action="store_true",
                    help="(re)escribir el manifiesto content-addressed por declaración")
    a = ap.parse_args(argv)

    # `--list` y `--teorema` son SOLO lectura del manifiesto commiteado: no requieren el binario
    # de Lean (el enunciado elaborado ya está en el manifiesto por declaración). Así la CLI de
    # ratificación humana funciona en un entorno sin Lean (p. ej. CI). `--generate-manifest` y el
    # reporte completo SÍ corren Lean (build_manifest).
    if a.list or a.theorem:
        manifest = load_manifest(a.manifest)
        declaraciones = manifest["declaraciones"]
        lean_sha = manifest["lean_sha256"]
        if a.list:
            for it in declaraciones:
                sys.stdout.write(f"{it['kind']:9s} {it['nombre']}\n")
            return 0
        it = explain_theorem(manifest, a.theorem)
        if it is None:
            sys.stderr.write(f"no encontrado: {a.theorem}\n")
            return 2
        sys.stdout.write(_report_md([it], lean_sha))
        return 0

    manifest = build_manifest(a.lean, lean_bin=a.lean_bin)
    declaraciones = manifest["declaraciones"]
    lean_sha = manifest["lean_sha256"]

    if a.generate_manifest:
        with open(a.manifest, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2, sort_keys=True)
        print(f"manifiesto escrito: {a.manifest} ({len(declaraciones)} declaraciones, "
              f"lean_sha={lean_sha[:16]}...)", file=sys.stderr)
        return 0

    tablas = _eval_md(eval_probes(a.lean, lean_bin=a.lean_bin))
    md = tablas + "\n" + _report_md(declaraciones, lean_sha)
    if a.out_md:
        with open(a.out_md, "w", encoding="utf-8") as f:
            f.write(md)
    else:
        sys.stdout.write(md)

    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(manifest, f, ensure_ascii=False, indent=2, sort_keys=True)
        print(f"\nmanifiesto JSON: {a.json} ({len(declaraciones)} declaraciones)", file=sys.stderr)

    return 0


# Preserve legacy API names for existing callers.
explicar_teorema = explain_theorem
legacy_explicar_teorema = explicar_teorema
explicar_todos = explain_all
legacy_explicar_todos = explicar_todos


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
