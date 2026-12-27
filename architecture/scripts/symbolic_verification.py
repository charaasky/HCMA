#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""symbolic_verification.py — SYMBOLIC verification layer (sympy) of closed physical laws.

AlphaProof principle ("the LLM proposes, the formal verifier disposes"): a physical law is written
as a SYMBOLIC EQUATION; the values the agent proposes are SUBSTITUTED and the equation is verified
within tolerance. If the agent hallucinates a value, the equation does NOT close => it is not verified.

It is SYMBOLIC derivation (solve + substitution), not a bare float: it allows `resolve()` to solve the
correct unknown deterministically, against which what the agent proposed is confronted.

Symbols without value => "not verifiable" (what has no datum is not verified): it is the honest
form of "I don't know => I don't verify", consistent with the awareness of not knowing.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import sympy as sp

# ── Common physics symbols (real) ──────────────────────────────────────
P, V, I, R = sp.symbols("P V I R", real=True)
V1, V2, I1, I2, N1, N2 = sp.symbols("V1 V2 I1 I2 N1 N2", real=True)
f, L, C = sp.symbols("f L C", real=True)

# Name->symbol map to pass values with string keys (serializable) and
# convert them to the EXACT symbols defined above (same assumptions).
SIMBOLOS = {"P": P, "V": V, "I": I, "R": R,
            "V1": V1, "V2": V2, "I1": I1, "I2": I2,
            "N1": N1, "N2": N2, "f": f, "L": L, "C": C}

# Closed physical laws (by name). Each is sp.Eq(lhs, rhs).
ECUACIONES = {
    "potencia":            sp.Eq(P, V * I),
    "ohm":                 sp.Eq(V, I * R),
    "transformador_tension":   sp.Eq(V1 / V2, N1 / N2),
    "transformador_potencia":  sp.Eq(V1 * I1, V2 * I2),
    "resonancia_lc":           sp.Eq(f, 1 / (2 * sp.pi * sp.sqrt(L * C))),
}


def _float(expr):
    return float(sp.N(expr))


def _coerce_values(values):
    """Converts string keys to the exact symbols (same assumptions)."""
    out = {}
    for k, v in (values or {}).items():
        if isinstance(k, str):
            s = SIMBOLOS.get(k)
            if s is None:
                raise ValueError(f"símbolo desconocido: {k}")
            out[s] = v
        else:
            out[k] = v
    return out


def verify_identity(ecuacion, values, tolerancia_rel=0.01):
    """Substitutes `valores` into `ecuacion` and verifies equality within relative tolerance.

    `valores` can use string keys (serializable) or symbols. Returns {ok, error_rel, lhs,
    rhs, detalle}. If symbols remain unsubstituted, returns ok=False (not verifiable).
    """
    values = _coerce_values(values)
    eq = sp.simplify(ecuacion)
    lhs = eq.lhs.subs(values)
    rhs = eq.rhs.subs(values)
    libres = (lhs.free_symbols | rhs.free_symbols)
    if libres:
        return {"ok": False, "error_rel": None, "lhs": None, "rhs": None,
                "detalle": "símbolos sin valor: " + ", ".join(sorted(map(str, libres)))}
    lv = _float(lhs)
    rv = _float(rhs)
    if rv == 0:
        err = abs(lv - rv)
    else:
        err = abs(lv - rv) / abs(rv)
    ok = err <= tolerancia_rel
    return {"ok": ok, "error_rel": err, "lhs": lv, "rhs": rv,
            "detalle": f"{lv:.6g} vs {rv:.6g} (err {err:.3g})"}


def resolve(ecuacion, incognita, values):
    """Solves the equation for `incognita` given `valores`. Returns the value or None.

    Deterministic: it is the 'physics computes the correct value' path.
    """
    values = _coerce_values(values)
    eq = sp.simplify(ecuacion)
    sol = sp.solve(sp.Eq(eq.lhs, eq.rhs).subs(values), incognita)
    if not sol:
        return None
    return _float(sol[0])


def verify_ecuaciones(ecuaciones, tolerancia_rel=0.01):
    """Verifies a list of (equation_name, values). Returns {todas_ok, resultados}."""
    results = {}
    all_ok = True
    for name, values in ecuaciones:
        ec = ECUACIONES.get(name)
        if ec is None:
            results[name] = {"ok": False, "detalle": f"ecuación desconocida: {name}"}
            all_ok = False
            continue
        r = verify_identity(ec, values, tolerancia_rel=tolerancia_rel)
        results[name] = r
        all_ok = all_ok and r["ok"]
    return {"todas_ok": all_ok, "resultados": results}


class SymbolicError(ValueError):
    """Fallo determinista de la verificación simbólica (denegación, timeout o sandbox)."""


# Subproceso de contención (defensa en profundidad): los valores propuestos vienen del agente
# (no confiable). sympy es determinista y solo recibe ecuaciones fijas, pero un bug o caso
# patológico no debe poder colgar/OOM el proceso del Monitor.
SUBPROCESS_CPU = 5.0          # segundos de CPU
SUBPROCESS_MEM_MIB = 512      # MiB de address space (RLIMIT_AS)
SUBPROCESS_TIMEOUT = 10.0     # segundos de wall-clock


def _subprocess_worker():
    """CHILD: lee una lista JSON de [ecuacion, valores] de stdin y verifica con sympy.

    Se ejecuta con RLIMIT_CPU/RLIMIT_AS ya aplicados (vía _WORKER_SRC). Nunca emite stacktrace:
    cualquier fallo se reporta como {ok:False, error:...} con exit code != 0."""
    try:
        ecuaciones = json.load(sys.stdin)
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"invalid input: {e}"}))
        sys.exit(1)
    if not isinstance(ecuaciones, list):
        sys.stdout.write(json.dumps({"ok": False, "error": "expected a list of [ecuacion, valores]"}))
        sys.exit(1)
    try:
        r = verify_ecuaciones([(n, v) for n, v in ecuaciones])
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}))
        sys.exit(1)
    sys.stdout.write(json.dumps({"ok": True, "todas_ok": r["todas_ok"],
                                 "resultados": r["resultados"]}))


_WORKER_SRC = (
    "import resource, json, sys\n"
    "cpu, mem, scripts = json.loads(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_CPU, (int(cpu), int(cpu)))\n"
    "resource.setrlimit(resource.RLIMIT_AS, (int(mem), int(mem)))\n"
    "sys.path.insert(0, scripts)\n"
    "import symbolic_verification\n"
    "symbolic_verification._subprocess_worker()\n"
)


def verify_ecuaciones_in_subprocess(ecuaciones, cpu=SUBPROCESS_CPU, mem_mib=SUBPROCESS_MEM_MIB,
                                    timeout=SUBPROCESS_TIMEOUT):
    """Ejecuta `verify_ecuaciones` en un sandbox bwrap (fail-closed) con timeout/RLIMIT.

    sympy corre en un subproceso aislado (mismo sandbox que calculator) para cerrar el vector de
    DoS sobre el Monitor y la superficie in-process. Sin bwrap, falla cerrado (SymbolicError).
    Devuelve {todas_ok, resultados} o lanza SymbolicError ante timeout/fallo/denegación.
    """
    from sandbox import run_sandboxed, sandbox_available, python_interpreter
    if not sandbox_available():
        raise SymbolicError("symbolic: bwrap no disponible (sandbox fail-closed)")
    mem = int(mem_mib) * 1024 * 1024
    scripts = os.path.dirname(os.path.abspath(__file__))
    arg = json.dumps([cpu, mem, scripts])
    run_dir = tempfile.mkdtemp(prefix="hcma-sym-")
    try:
        r = run_sandboxed(
            run_dir,
            [python_interpreter(), "-c", _WORKER_SRC, arg],
            ro_bind=[(scripts, scripts)],
            timeout=timeout,
            input=json.dumps(ecuaciones),
        )
    except subprocess.TimeoutExpired:
        raise SymbolicError("symbolic subprocess timed out")
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
    if r.returncode != 0:
        err = None
        try:
            err = json.loads(r.stdout or "").get("error")
        except Exception:
            pass
        raise SymbolicError(err or f"symbolic subprocess failed (rc={r.returncode})")
    try:
        data = json.loads(r.stdout or "")
    except Exception:
        raise SymbolicError("invalid response from symbolic subprocess")
    if not data.get("ok"):
        raise SymbolicError(data.get("error") or "symbolic subprocess error")
    return {"todas_ok": data.get("todas_ok"), "resultados": data.get("resultados", {})}


def symbolic_subprocess_available():
    """¿Se puede correr `verify_ecuaciones_in_subprocess`?

    Requiere bwrap Y sympy importable por el intérprete del sandbox (`python_interpreter()`). En CI
    con setup-python, sympy vive en el python del runner (`/opt/hostedtoolcache`), no en
    `/usr/bin/python3`; el subproceso falla cerrado (SymbolicError) y el caller debe skip/fallar.
    """
    from sandbox import sandbox_available, python_interpreter
    if not sandbox_available():
        return False
    try:
        r = subprocess.run([python_interpreter(), "-c", "import sympy"],
                           capture_output=True, timeout=10)
        return r.returncode == 0
    except Exception:
        return False


if __name__ == "__main__":
    import json
    # potencia: P=220W, V=220, I=1 -> coherent
    print("potencia 220V*1A=220W:",
          json.dumps(verify_identity(ECUACIONES["potencia"], {V: 220, I: 1, P: 220}),
                     ensure_ascii=False))
    # transformador 220V→9V, 1A→0.5A => potencia 220 vs 4.5 (INCOHERENT, negative control)
    r = verify_identity(ECUACIONES["transformador_potencia"],
                            {V1: 220, I1: 1, V2: 9, I2: 0.5})
    print("transformador 220W in vs 4.5W out:", json.dumps(r, ensure_ascii=False))
    # resolver: given V=9, I=0.5 => correct P
    print("resolver P = V*I con V=9, I=0.5 ->", resolve(ECUACIONES["potencia"], P, {V: 9, I: 0.5}))
