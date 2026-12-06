#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Chequeo de atributos entre módulos (CI): detecta referencias `módulo.atributo` rotas.

El refactor post-cuántico dejó `sign_checkpoint.py` usando `FA.serialization`, que
`asymmetric_signature` ya no define; ningún test llamaba a `sign_checkpoint()`, así que el
`AttributeError` quedó latente. Este chequeo AST escanea `architecture/scripts` y
`architecture/dashboard` y, para cada `alias.atributo` donde `alias` es un módulo LOCAL importado,
verifica que `atributo` exista vía `hasattr`. Es exactamente la clase de regresión que el CI debe
cazar antes de mergear.

Solo se validan atributos PÚBLICOS (sin `_`) y módulos importables en el entorno de test; los
módulos con dependencias externas (`.deps`) se omiten silenciosamente.
"""
import ast
import importlib
import os
import pathlib
import sys

SCRIPTS = pathlib.Path(os.path.dirname(os.path.abspath(__file__)))
DASH = SCRIPTS.parent / "dashboard"

# Atributos dinámicos / de terceros que se validan aparte (no son módulos locales) o que por
# diseño se resuelven en runtime y no deben dar falso positivo.
IGNORE_ATTRS = {
    "os.path", "os.environ", "sys.path", "sys.stderr", "sys.stdout", "sys.argv",
    "sys.modules", "json.dumps", "json.loads", "json.load", "json.dump",
}


def _module_map(root):
    """{stem: (nombre_módulo, archivo)} para módulos locales de `root`."""
    out = {}
    for p in sorted(root.glob("*.py")):
        out[p.stem] = p
    return out


def _resolve(root, tree, local):
    """Devuelve {alias: set(nombres_módulo)} para `import X` / `import X as Y` de módulos locales.

    NO maneja `from X import Y`: ahí `Y` es un VALOR (función/clase/dict), no el módulo, así que
    `Y.attr` es un atributo del valor (p. ej. dict.items), no del módulo X. El bug objetivo
    (`FA.serialization`) es del patrón `import X as FA`.

    Usa un SET por alias: si el mismo alias apunta a varios módulos en el archivo (p. ej. `import
    physical_verifier as VF` en una función y `import shape_verifier as VF` en otra), es AMBIGUO y
    el llamador lo omite (evita falso positivo)."""
    imports = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for n in node.names:
                if n.name in local:
                    imports.setdefault(n.asname or n.name, set()).add(n.name)
    return imports


def _scan_root(root):
    local = _module_map(root)
    problems = []
    for p in sorted(root.glob("*.py")):
        try:
            tree = ast.parse(p.read_text(encoding="utf-8"))
        except SyntaxError:
            continue
        imports = _resolve(root, tree, local)
        for node in ast.walk(tree):
            if not isinstance(node, ast.Attribute) or not isinstance(node.value, ast.Name):
                continue
            alias = node.value.id
            attr = node.attr
            if alias not in imports:
                continue
            if attr.startswith("_"):
                continue  # privado: puede ser intencionalmente removido
            mods = imports[alias]
            if len(mods) != 1:
                continue  # alias ambiguo (varios módulos en el archivo): no se puede validar
            mod = next(iter(mods))
            if f"{mod}.{attr}" in IGNORE_ATTRS:
                continue
            try:
                m = importlib.import_module(mod)
            except Exception:
                continue  # módulo no importable acá (deps externas): no se puede validar
            if not hasattr(m, attr):
                problems.append(f"{p.name}:{node.lineno} {mod}.{attr} no existe")
    return problems


def main():
    problems = []
    for root in (SCRIPTS, DASH):
        problems.extend(_scan_root(root))
    if problems:
        print("REFERENCIAS DE ATRIBUTOS ROTAS (cross-module):")
        for x in sorted(problems):
            print("  ✗", x)
        print(f"\nRESULTADO: {len(problems)} atributo(s) faltante(s)")
        sys.exit(1)
    print("chequeo de atributos entre módulos: OK (ninguna referencia rota)")
    sys.exit(0)


if __name__ == "__main__":
    main()
