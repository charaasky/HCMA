#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""calculator.py — DETERMINISTIC execution of calculations (trusted source 'calculadora').

The LLM decomposes the query into a SPEC (inputs + formulas) but the EXECUTION is deterministic:
a SAFE arithmetic evaluator (AST, no eval/exec, no functions, no attributes) computes each
formula. The result is written as a verified fact with lineage (derived_from → inputs) by the
monitor, not by the LLM.

Stdlib only. Does not import prototype.py.
"""
import ast
import operator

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
            return fn(left, right)
        except ZeroDivisionError:
            raise CalcError("division by zero")
        except OverflowError:
            raise CalcError("numeric overflow")
    if isinstance(node, ast.UnaryOp):
        fn = _OPS.get(type(node.op))
        if fn is None:
            raise CalcError(f"unary operator not allowed: {type(node.op).__name__}")
        return fn(_eval(node.operand, variables))
    raise CalcError(f"node not allowed: {type(node).__name__}")


def compute(spec):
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
        out.append({"name": name, "value": val, "unit": f.get("unit", "") or "",
                    "expr": expr})
    return out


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
