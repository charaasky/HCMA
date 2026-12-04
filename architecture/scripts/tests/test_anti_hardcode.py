#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_anti_hardcode.py — test AST que detecta especs/impls de dominio hardcodeadas en .py.

Blinda el anti-patrón que volvió a aparecer dos veces: escribir `SPEC_CANDIDATA_*`,
`SPEC_CANONICA_*`, `IMPL_*` o `FUENTES_*` a mano en un archivo, en vez de dejar que el LLM las
redacte en runtime (generate_candidate_spec use_llm=True) o que un humano las ratifique por
canal sellado.

Detecta, por AST:
  (a) dict literales con las claves {inputs, formulas}   -> spec candidata hardcodeada
  (b) dict literales con la clave {tests_dorados}        -> spec canónica hardcodeada
  (c) string literales que contienen 'def calcular'      -> impl hardcodeada

Allowlist: los módulos que por diseño contienen estos dicts (el generador genérico y el
sello de procedencia), y los tests de este propio paquete.

Uso:
    PYTHONPATH=/home/charasky/Documentos/HMC/.deps python3 architecture/scripts/tests/test_anti_hardcode.py
"""
import ast
import os
import pathlib
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = pathlib.Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Archivos que por diseño SÍ contienen estos literales (librería, no un caso de dominio).
ALLOWLIST_SPEC = {
    "generate_domain_candidate.py",   # el borrador genérico del fallback (formulas vacías)
    "provenance.py",                 # el ejemplo/demo de sello
    "domain_pipeline.py",            # ejemplo docstring / demo genérico
}
ALLOWLIST_IMPL = {
    "skill_lib.py",       # lógica de skill, no impl de dominio
    "domain_pipeline.py",  # el 'def calcular' es docstring de uso, no impl de dominio
}

KEYS_SPEC_CANDIDATE = {"inputs", "formulas"}
KEY_SPEC_CANONICA = {"tests_dorados"}

# Módulos de dominio declarativo LEGADOS (etapa vieja, pre-camino-A). No son casos nuevos
# de dominio: son los dominios hardcodeados que ya sabemos que existen y que no borramos en
# este refactor (prototype.py, migrate_domains.py, component_selector.py, ferroresonant_example).
LEGADO_DOMAIN = {
    "prototype.py",
    "migrate_domains.py",
    "component_selector.py",
    "ferroresonant_example.py",
}

# Scripts de REGISTRO/SEED humanos: la spec+impl hardcodeada es el CANAL LEGÍTIMO de ratificación
# humana (el humano escribe spec+impl, la evalúa contra tests dorados y la despliega), NO el
# anti-patrón del LLM hardcodeando en runtime. El lint blinda el hardcode del RUNTIME, no el del humano.
REGISTRO_HUMANO = {
    "register_selector.py",   # deploy del skill selector_capacitor (spec humana + impl + eval)
    "seed_demo_skills.py",    # seeder de skills demo (impls de dominio escritas por un humano)
}

# Pragma auditable por línea: `# anti-hardcode: allow — <motivo>` exime UNA violación puntual
# (p. ej. un guard de seguridad), no un archivo entero.
PRAGMA = "anti-hardcode: allow"

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


def _dict_keys(node):
    if not isinstance(node, ast.Dict):
        return None
    keys = set()
    for k in node.keys:
        if isinstance(k, ast.Constant) and isinstance(k.value, str):
            keys.add(k.value)
    return keys


def _dict_es_literal_de_domain(node):
    """True si un dict literal declara inputs/formulas con VALORES literales (no accesos).

    Distingue un hardcode de dominio real (p. ej. {'inputs': [...], 'formulas': [...]})
    de una composición de campos (p. ej. {'inputs': spec.get('inputs'), 'formulas': [...]}),
    que en domainless.py no es hardcode sino re-envasado de lo que el LLM ya generó.
    Requiere que el valor de 'formulas' sea una lista NO vacía (hardcode real lleva fórmulas).
    """
    keys = _dict_keys(node)
    if not (KEYS_SPEC_CANDIDATE <= (keys or set())):
        return False
    # buscar el valor de 'formulas': si es una lista literal con >=1 elemento constante => hardcode
    for k, v in zip(node.keys, node.values):
        if isinstance(k, ast.Constant) and k.value == "formulas":
            if isinstance(v, ast.List) and len(v.elts) >= 1:
                return True
    return False


def _dict_es_literal_canonica(node):
    """True si el dict literal declara `tests_dorados` con una LISTA literal (no una variable).

    Distingue un hardcode real ({"tests_dorados": [{"id": ...}]}) de una composición
    ({"tests_dorados": tests_candidatos}), que no es hardcode sino re-envasado.
    """
    keys = _dict_keys(node)
    if not (KEY_SPEC_CANONICA <= (keys or set())):
        return False
    for k, v in zip(node.keys, node.values):
        if isinstance(k, ast.Constant) and k.value == "tests_dorados":
            return isinstance(v, ast.List) and len(v.elts) >= 1
    return False


def _define_calcular(node):
    """True si el string es código Python VÁLIDO que define `def calcular` (impl real).

    Reemplaza el chequeo por substring: un system prompt o un docstring que MENCIONE
    "def calcular" en prosa no parsea como código con una función `calcular`."""
    if not (isinstance(node, ast.Constant) and isinstance(node.value, str)):
        return False
    try:
        t = ast.parse(node.value)
    except (SyntaxError, ValueError):
        return False
    return any(isinstance(n, ast.FunctionDef) and n.name == "calcular" for n in ast.walk(t))


def _tiene_pragma(src_lines, lineno):
    """True si la línea del nodo o la inmediatamente anterior lleva el pragma auditable."""
    if lineno is None:
        return False
    for i in (lineno - 1, lineno - 2):  # 0-based: la propia línea y la anterior
        if 0 <= i < len(src_lines) and PRAGMA in src_lines[i]:
            return True
    return False


def escanear():
    violaciones = []
    pragmas = set()
    for py in SCRIPTS.rglob("*.py"):
        # los tests son fixtures legítimos por naturaleza (prueban la lógica con specs de ejemplo)
        if py.name.startswith("test_"):
            continue
        # módulos de dominio declarativo LEGADOS (etapa vieja, no casos nuevos): no los tocamos
        if py.name in LEGADO_DOMAIN:
            continue
        src = py.read_text(encoding="utf-8")
        src_lines = src.splitlines()
        try:
            tree = ast.parse(src)
        except SyntaxError as e:
            violaciones.append(f"{py.name}: SyntaxError {e}")
            continue
        for node in ast.walk(tree):
            # pragma puntual: exime UNA violación (p. ej. un guard de seguridad), no el archivo.
            if _tiene_pragma(src_lines, getattr(node, "lineno", None)):
                pragmas.add((py.name, getattr(node, "lineno", None)))
                continue
            keys = _dict_keys(node)
            exento_spec = py.name in ALLOWLIST_SPEC or py.name in REGISTRO_HUMANO
            exento_impl = (py.name in ALLOWLIST_IMPL or py.name in LEGADO_DOMAIN
                           or py.name in REGISTRO_HUMANO)
            # spec candidata hardcodeada: dict literal con inputs+formulas y formulas no vacía
            if _dict_es_literal_de_domain(node) and not exento_spec:
                violaciones.append(
                    f"{py.name}:{node.lineno} spec candidata hardcodeada (inputs+formulas con contenido)")
            # spec canónica hardcodeada: dict literal con tests_dorados como LISTA literal
            if _dict_es_literal_canonica(node) and not exento_spec:
                violaciones.append(
                    f"{py.name}:{node.lineno} spec canónica hardcodeada (clave 'tests_dorados')")
            # impl hardcodeada: string que ES código Python definiendo def calcular (no prose/docstring)
            if _define_calcular(node) and not exento_impl:
                violaciones.append(f"{py.name}:{node.lineno} impl hardcodeada ('def calcular')")
    return violaciones, pragmas


def main():
    v, pragmas = escanear()
    if pragmas:
        print(f"  (pragma '{PRAGMA}' en {len(pragmas)} sitio(s): {sorted(pragmas)})")
    if v:
        print("VIOLACIONES de anti-hardcode detectadas:")
        for x in v:
            print("  ✗", x)
        check("sin especs/impls de dominio hardcodeadas", False, f"{len(v)} violaciones")
    else:
        check("sin especs/impls de dominio hardcodeadas", True)

    print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    sys.exit(main())
