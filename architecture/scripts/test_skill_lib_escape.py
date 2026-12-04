#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_skill_lib_escape.py — hallazgo 12: el exec aislado de skills no es sandbox.

Verifica que la allowlist AST de skill_lib._compile_impl cierra los vectores de escape del exec con
builtins recortados: atributos arbitrarios (__class__/__mro__/...), frame de generador, lambdas,
imports, y nombres peligrosos (open/exec/globals/...). Una impl legítima (aritmética + math) sigue
compilando.
"""
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import skill_lib as SL  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _bloqueado(codigo):
    try:
        SL._compile_impl(codigo, "calcular")
        return False  # compiló => escape NO bloqueado
    except ValueError:
        return True


def test_impl_legitima_compila():
    fn = SL._compile_impl("def calcular(inputs):\n    return {'y': round(math.sqrt(float(inputs['x'])), 3)}\n",
                      "calcular")
    check("impl legítima (aritmética + math) compila", fn({"x": 9.0}) == {"y": 3.0})


def test_escape_bloqueado():
    casos = [
        ("atributo __class__", "def calcular(inputs):\n    return (1).__class__\n"),
        ("frame de generador (escape del review)",
         "def calcular(inputs):\n    g = (x for x in [])\n    return g.gi_frame.f_back\n"),
        ("lambda", "def calcular(inputs):\n    return (lambda: 1)()\n"),
        ("dunder __import__", "def calcular(inputs):\n    return __import__('os')\n"),
        ("import os", "def calcular(inputs):\n    import os\n    return 1\n"),
        ("open()", "def calcular(inputs):\n    return open('/etc/passwd')\n"),
        ("globals()", "def calcular(inputs):\n    return globals()\n"),
        ("clase", "def calcular(inputs):\n    class X: pass\n    return X\n"),
    ]
    for name, code in casos:
        check(f"escape bloqueado: {name}", _bloqueado(code))


def test_timeout_while_true():
    """(hallazgo 13) un while True NO cuelga el proceso: timeout de wall-clock (camino _ejecutar_fn)."""
    import subprocess
    code = (
        "import sys; "
        f"sys.path.insert(0, {SCRIPTS!r}); "
        "import skill_lib as SL; "
        "fn = SL._compile_impl('def calcular(inputs):\\n    while True:\\n        pass\\n', 'calcular'); "
        "SL._ejecutar_fn(fn, {})"
    )
    env = dict(os.environ)
    env["HCMA_SKILL_TIMEOUT_SEG"] = "1"
    r = subprocess.run([sys.executable, "-c", code], env=env, capture_output=True,
                       text=True, timeout=15)
    check("while True => timeout (no hang)", r.returncode != 0 and "TimeoutError" in (r.stderr or ""),
          f"rc={r.returncode}")


def test_subprocess_timeout_while_true():
    """(hardening) el camino nuevo (subproceso con RLIMIT) también corta un while True."""
    resp = SL.ejecutar_en_subproceso(
        "def calcular(inputs):\n    while True:\n        pass\n", "calcular", [{}],
        cpu=1, mem_mib=64, timeout=3)
    # La propiedad de seguridad es que NO cuelga: el hijo muere por RLIMIT_CPU (SIGKILL, rc=-9)
    # o por el timeout de wall-clock del padre. Cualquiera de las dos => ok=False.
    check("subproceso: while True => timeout (no hang)", resp.get("ok") is False, resp)


if __name__ == "__main__":
    test_impl_legitima_compila()
    test_escape_bloqueado()
    test_timeout_while_true()
    test_subprocess_timeout_while_true()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
