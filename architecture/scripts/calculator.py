#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""calculator.py — DETERMINISTIC execution of calculations (trusted source 'calculator').

The LLM decomposes the query into a SPEC (inputs + formulas) but the EXECUTION is deterministic:
a SAFE arithmetic evaluator (AST, no eval/exec, no functions, no attributes) computes each
formula. The result is written as a verified fact with lineage (derived_from → inputs) by the
monitor, not by the LLM.

Stdlib only. Does not import prototipo.py.
"""
import ast
import json
import math
import operator
import os
import subprocess
import sys

# Allowed operators. No calls, attributes, subscripts, or comprehensions.
_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.Pow: operator.pow,
    ast.Mod: operator.mod,
    ast.USub: operator.neg,
    ast.UAdd: operator.pos,
}

# DoS limits (P0-C, Fable ruling): length, node and exponent caps. La cota de LONGITUD corre
# ANTES de ast.parse: expresiones muy anidadas ("-"*100000) hacen que el parser lance MemoryError
# ("Parser stack overflowed"), que NO es SyntaxError, y quedaba sin capturar.
MAX_EXPR_LENGTH = 4096
MAX_NODES = 200
MAX_EXPONENT = 1000

# Subproceso de contención (defensa en profundidad): el spec viene de la descomposición de un
# LLM (no confiable). El AST ya tiene límites estáticos, pero un bug o caso patológico no debe
# poder colgar/OOM el proceso del dashboard/monitor.
SUBPROCESO_CPU = 2.0          # segundos de CPU
SUBPROCESO_MEM_MIB = 512      # MiB de address space (RLIMIT_AS)
SUBPROCESO_TIMEOUT = 5.0      # segundos de wall-clock


def _count_nodes(node):
    n = 0
    for _ in ast.walk(node):
        n += 1
        if n > MAX_NODES:
            raise CalcError(f"expression is too complex (> {MAX_NODES} nodes)")
    return n


class CalcError(ValueError):
    """Invalid or not-allowed expression (=> deterministic denial)."""


def evaluate(expr, variables=None):
    """Evaluates a SAFE arithmetic expression. Returns float. Raises CalcError on any
    not-allowed node (calls, attributes, unknown names, non-numeric constants) or on
    unparseable/too-long input (incl. parser stack overflow -> MemoryError)."""
    s = str(expr).strip()
    if len(s) > MAX_EXPR_LENGTH:
        raise CalcError(f"expression is too long (> {MAX_EXPR_LENGTH} chars)")
    try:
        tree = ast.parse(s, mode="eval")
    except SyntaxError as e:
        raise CalcError(f"invalid syntax: {e}")
    except (MemoryError, RecursionError, ValueError) as e:
        # A deeply nested parser stack overflow or other parser failure is not a SyntaxError.
        raise CalcError(f"expression cannot be parsed ({type(e).__name__})")
    _count_nodes(tree.body)
    return _eval(tree.body, variables or {})


def _chequear_resultado(val):
    """(hallazgo 14) la calculator debe devolver SOLO float finito, no inf/complejo (que el store
    JSON allow_nan=False rechazaría tarde)."""
    if isinstance(val, complex):
        raise CalcError("resultado complejo no permitido (raíz de negativo)")
    if isinstance(val, float) and not math.isfinite(val):
        raise CalcError("resultado no finito (inf/nan)")
    return val


def _eval(node, variables):
    if isinstance(node, ast.Constant):
        if isinstance(node.value, (int, float)) and not isinstance(node.value, bool):
            return float(node.value)
        raise CalcError(f"non-numeric constant: {node.value!r}")
    if isinstance(node, ast.Name):
        if node.id in variables:
            return float(variables[node.id])
        raise CalcError(f"unknown variable: {node.id!r}")
    if isinstance(node, ast.BinOp):
        fn = _OPS.get(type(node.op))
        if fn is None:
            raise CalcError(f"operator not allowed: {type(node.op).__name__}")
        left = _eval(node.left, variables)
        right = _eval(node.right, variables)
        if isinstance(node.op, ast.Pow) and abs(right) > MAX_EXPONENT:
            raise CalcError(f"exponent too large (|exp| > {MAX_EXPONENT})")
        try:
            return _chequear_resultado(fn(left, right))
        except ZeroDivisionError:
            raise CalcError("division by zero")
        except OverflowError:
            raise CalcError("numeric overflow")
    if isinstance(node, ast.UnaryOp):
        fn = _OPS.get(type(node.op))
        if fn is None:
<<<<<<< HEAD
            raise CalcError(f"unary operator not allowed: {type(node.op).__name__}")
        return fn(_eval(node.operand, variables))
    raise CalcError(f"node not allowed: {type(node).__name__}")


def compute(spec):
=======
            raise CalcError(f"operador unario no permitido: {type(node.op).__name__}")
        return _chequear_resultado(fn(_eval(node.operand, variables)))
    raise CalcError(f"nodo no permitido: {type(node).__name__}")


def _normalizar_unidad(u):
    """Normaliza el campo `unit` (metadata del spec, provisto por el LLM de descomposición).

    Un `unit` válido es una unidad SI/derivada ('m/s', 'kg', 'J', 's', ...). El LLM a veces
    devuelve basura para magnitudes adimensionales ('1', 'adimensional', '-', 'n/a'), lo que
    contaminaba la respuesta ('sum = 4 1'). Regla determinista: coercer a str; si es un número
    puro (float() lo parsea) o un token 'sin unidad' conocido, devolver ''; si no, la unidad
    limpia (strip). No afecta el cálculo (solo el metadata mostrado/persistido).
    """
    if u is None:
        return ""
    if not isinstance(u, str):
        u = str(u)
    u = u.strip()
    if not u:
        return ""
    try:
        float(u)
        return ""  # número puro (1, 1.0, 1e3, ...) -> no es una unidad
    except ValueError:
        pass
    if u.lower() in {
        "adimensional", "adim", "dimensionless", "unitless", "sin_unidad",
        "sin unidad", "none", "n/a", "na", "-", "/", "u.a.",
    }:
        return ""
    return u


def computar(spec):
>>>>>>> d779cc8fbec9827f3d25f08bb16d68cc2e90986d
    """spec = {inputs: {name: value}, formulas: [{name, expr, unit}]}.

    Evaluates the formulas IN ORDER; each result becomes available as a variable for the next
    ones. Returns [{name, value, unit, expr}] (float). Raises CalcError on any failure
    (deterministic: no partial result)."""
    variables = {}
    for k, v in (spec.get("inputs") or {}).items():
        try:
            variables[k] = float(v)
        except (TypeError, ValueError):
            raise CalcError(f"non-numeric input: {k}={v!r}")
    out = []
    for f in spec.get("formulas") or []:
        name = f.get("name")
        expr = f.get("expr")
        if not isinstance(name, str) or not name:
            raise CalcError("formula missing 'name'")
        if not isinstance(expr, str) or not expr:
            raise CalcError(f"formula '{name}' missing 'expr'")
        val = evaluate(expr, variables)
        variables[name] = val
        out.append({"name": name, "value": val, "unit": _normalizar_unidad(f.get("unit")),
                    "expr": expr})
    return out


def _subprocess_worker():
    """CHILD: lee un spec JSON de stdin, computa y escribe {ok, resultados|error} a stdout.

    Se ejecuta con RLIMIT_CPU/RLIMIT_AS ya aplicados (vía _WORKER_SRC). Nunca emite stacktrace:
    cualquier fallo se reporta como {ok:False, error:...} con exit code != 0."""
    try:
        spec = json.load(sys.stdin)
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"spec inválida: {e}"}))
        sys.exit(1)
    try:
        out = computar(spec)
    except CalcError as e:
        sys.stdout.write(json.dumps({"ok": False, "error": str(e)}))
        sys.exit(1)
    except Exception as e:
        # p.ej. MemoryError por RLIMIT_AS agotado (la asignación falla antes de que el OS mate).
        sys.stdout.write(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}))
        sys.exit(1)
    sys.stdout.write(json.dumps({"ok": True, "resultados": out}))


_WORKER_SRC = (
    "import resource, json, sys\n"
    "cpu, mem, scripts = json.loads(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_CPU, (int(cpu), int(cpu)))\n"
    "resource.setrlimit(resource.RLIMIT_AS, (int(mem), int(mem)))\n"
    "sys.path.insert(0, scripts)\n"
    "import calculator\n"
    "calculator._subprocess_worker()\n"
)


def computar_en_subproceso(spec, cpu=SUBPROCESO_CPU, mem_mib=SUBPROCESO_MEM_MIB,
                           timeout=SUBPROCESO_TIMEOUT):
    """Ejecuta `computar(spec)` en un subproceso con RLIMIT de CPU y memoria.

    Defensa en profundidad: el spec (inputs + formulas) se origina en la descomposición de un LLM
    (no confiable). El hijo se limita con RLIMIT_CPU (`cpu` segundos) y RLIMIT_AS (`mem_mib` MiB), y
    el padre impone además un timeout de wall-clock. Devuelve la lista de resultados (float) o lanza
    CalcError (denegación determinista) ante cualquier fallo, incluido CPU/memoria/tiempo.
    """
    mem = int(mem_mib) * 1024 * 1024
    scripts = os.path.dirname(os.path.abspath(__file__))
    arg = json.dumps([cpu, mem, scripts])
    try:
        r = subprocess.run([sys.executable, "-c", _WORKER_SRC, arg],
                           input=json.dumps(spec).encode("utf-8"),
                           capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise CalcError("límite de tiempo excedido (subproceso de cálculo)")
    if r.returncode != 0:
        # señal (SIGXCPU/SIGSEGV/SIGKILL) o exit != 0 del worker: leer el error del stdout.
        err = None
        try:
            err = json.loads((r.stdout or b"").decode("utf-8", "replace")).get("error")
        except Exception:
            pass
        raise CalcError(err or f"subproceso de cálculo falló (rc={r.returncode})")
    try:
        data = json.loads((r.stdout or b"").decode("utf-8", "replace"))
    except Exception:
        raise CalcError("respuesta inválida del subproceso de cálculo")
    if not data.get("ok"):
        raise CalcError(data.get("error") or "error en subproceso de cálculo")
    return data.get("resultados", [])


if __name__ == "__main__":
    import json
    spec = {
        "inputs": {"v1": 4.17, "v2": 11.11, "d": 100, "m1": 120, "m2": 70},
        "formulas": [
            {"name": "time_s", "expr": "d / (v1 + v2)", "unit": "s"},
            {"name": "distance_A_m", "expr": "v1 * time_s", "unit": "m"},
            {"name": "energy_J", "expr": "0.5 * m1 * v1**2 + 0.5 * m2 * v2**2", "unit": "J"},
        ],
    }
    print(json.dumps(compute(spec), indent=2, ensure_ascii=False))
    # security: a malicious expression must fail, not execute
    try:
        evaluate("__import__('os').system('id')", {})
        print("SECURITY FAILURE!")
    except CalcError as e:
        print("safe:", e)
