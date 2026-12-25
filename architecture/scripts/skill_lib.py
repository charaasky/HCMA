#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""skill_lib — skills subsystem ON TOP of HCMA (not in parallel).

Reuses the primitives of `HCMAMemorySQLite` (write/current/get_version/keys) and does NOT reimplement
verification. Implements the model validated by Fable (POSTMORTEM_skills.md §7quinquies):

  skill:<id>:spec              verified (ingeniero/usuario) — contract + tests_dorados
  skill:<id>:impl              ALWAYS unverified — candidate (self-contained source code)
  test:<id>:<impl_hash>:<caso> verified (calculator), derived_from=spec   (execution record)
  skill:<id>:ok:<impl_hash>    verified (calculator), derived_from=ALL the test:* of that impl
  skill:<id>:activo            verified, derived_from=[ok:@version]  (pointer to the impl to run)

Covered invariants: I1 (frozen source), I2 (ok by impl_hash), I3 (idempotency by hash),
I4 (ok->test->spec lineage), I7 (completeness), I8 (recomputable), I11 (no partial promotion),
I12 (hash in two places), I13 (spec coherence), I14 (impl_hash+spec_version idempotency),
I15 (purity/isolated compilation), I16 (completeness at the moment). I9 (get_version/keys) in memory.

Does NOT touch hcma_v64.py nor paper6_osf/. Does NOT import dashboard/skills.py (the old lifecycle).
"""

import ast
import hashlib
import json as _json
import math
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading


# ─────────────────────────────────────────────────────────────────────────────
# pure helpers
# ─────────────────────────────────────────────────────────────────────────────
def canon_code(code: str) -> str:
    """Normalizes the text before hashing: \r\n→\n, per-line strip, final strip.
    Hash over TEXT (not AST) so as not to couple identity to the Python version."""
    return "\n".join(line.rstrip() for line in code.replace("\r\n", "\n").split("\n")).strip()


def sha256_hex(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def impl_hash(code: str) -> str:
    return sha256_hex(canon_code(code))


def spec_hash(spec: dict) -> str:
    return sha256_hex(_json.dumps(spec, sort_keys=True, ensure_ascii=False))


def _sanitize(v):
    """Converts non-finites to a marker dict so `_enc` (allow_nan=False) does not explode."""
    if isinstance(v, float) and not math.isfinite(v):
        return {"no_finito": "nan" if math.isnan(v) else ("inf" if v > 0 else "-inf")}
    if isinstance(v, dict):
        return {k: _sanitize(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_sanitize(x) for x in v]
    return v


# Safe builtins for isolated compilation (I15). No open/import/socket/... .
_SAFE_BUILTINS = {
    "abs": abs, "min": min, "max": max, "sum": sum, "round": round,
    "len": len, "range": range, "enumerate": enumerate, "zip": zip,
    "float": float, "int": int, "str": str, "bool": bool, "list": list,
    "dict": dict, "tuple": tuple, "set": set, "sorted": sorted, "any": any,
    "all": all, "True": True, "False": False, "None": None,
}


_PELIGROSOS = {"open", "exec", "eval", "compile", "globals", "locals", "vars", "type",
               "super", "getattr", "setattr", "delattr", "object", "memoryview",
               "breakpoint", "input", "reload"}


def _validate_ast(code: str):
    """AST allowlist (finding 12): closes the escape from the isolated `exec`.

    El exec con builtins recortados NO es sandbox: se escapa con atributos arbitrarios
    (`().__class__.__mro__...`) o con el frame de un generador (`(... for ...).gi_frame.f_back`).
    Acá rechazamos de raíz los vectores: atributos (salvo math./cmath.), nombres con `_`,
    lambdas/generators/comprehensions, imports, clases, yield/await y nombres peligrosos.
    """
    try:
        tree = ast.parse(code)
    except SyntaxError as e:
        raise ValueError(f"impl no parsea: {e!r}") from e
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute):
            base = node.value
            if not (isinstance(base, ast.Name) and base.id in ("math", "cmath")):
                raise ValueError("Attribute no permitido (solo math./cmath.)")
        elif isinstance(node, ast.Name):
            if node.id.startswith("_"):
                raise ValueError(f"nombre con '_' no permitido: {node.id}")
            if node.id in _PELIGROSOS:
                raise ValueError(f"nombre no permitido: {node.id}")
        elif isinstance(node, (ast.Lambda, ast.GeneratorExp, ast.ListComp, ast.SetComp,
                               ast.DictComp)):
            raise ValueError("lambda/generator/comprehension no permitidos (escape de frame)")
        elif isinstance(node, (ast.Import, ast.ImportFrom)):
            raise ValueError("import no permitido (el sandbox ya da math/cmath)")
        elif isinstance(node, (ast.ClassDef, ast.Global, ast.Nonlocal)):
            raise ValueError("class/global/nonlocal no permitidos")
        elif isinstance(node, (ast.Yield, ast.YieldFrom, ast.Await, ast.AsyncFunctionDef)):
            raise ValueError("yield/await no permitidos")
    return True


def _skill_timeout_seconds():
    try:
        return float(os.environ.get("HCMA_SKILL_TIMEOUT_SEG", "5"))
    except (ValueError, TypeError):
        return 5.0


_SKILL_TIMEOUT_SECONDS = _skill_timeout_seconds()


def _execute_fn(fn, inputs):
    """Runs fn(inputs) with wall-clock TIMEOUT (finding 13): a `while True` does not hang the
    process. signal.alarm only works on the main thread; outside it it runs without timeout
    (the real MEMORY/CPU limit requires a subprocess, follow-up)."""
    if threading.current_thread() is not threading.main_thread():
        # (issue #128) signal.alarm no funciona fuera del hilo principal: NO ejecutar sin timeout.
        # El camino correcto para skills es execute_in_subprocess (RLIMIT). Fail-closed.
        raise RuntimeError(
            "in-process skill execution requires the main thread; use execute_in_subprocess")

    def handler(signum, frame):
        raise TimeoutError(f"skill excedió {_SKILL_TIMEOUT_SECONDS:g}s")

    prev = signal.signal(signal.SIGALRM, handler)
    signal.alarm(max(1, int(_SKILL_TIMEOUT_SECONDS)))
    try:
        return fn(inputs)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, prev)


def _compile_impl(code: str, entrypoint: str):
    """Compiles `codigo` in an isolated namespace and returns the `entrypoint` callable.

    I15 (purity): the impl does NOT have access to HCMA, fs, network, time, nor free import.
    Only `math`/`cmath` (pure modules) and minimal builtins. `_validate_ast` (finding 12) closes
    the escape via attributes/frames before the exec."""
    _validate_ast(code)
    ns = {"__builtins__": dict(_SAFE_BUILTINS), "math": math}
    try:
        import cmath
        ns["cmath"] = cmath
    except Exception:
        pass
    try:
        exec(compile(code, "<skill>", "exec"), ns)
    except Exception as e:
        raise ValueError(f"implementation does not compile: {e!r}") from e
    fn = ns.get(entrypoint)
    if fn is None:
        raise ValueError(f"entrypoint '{entrypoint}' missing from implementation")
    if not callable(fn):
        raise ValueError(f"entrypoint '{entrypoint}' is not callable")
    return fn


# ── subprocess sandbox (hardening) ───────────────────────────────────────────
# The skill impl is LLM-written (untrusted). compile+exec runs inside BWRAP (--unshare-all,
# no network/capabilities, read-only rootfs) with RLIMIT_CPU + RLIMIT_AS on top (mirror of
# calculator.compute_in_subprocess), so a crash/runaway cannot kill or OOM the monitor/dashboard
# process nor escape the process boundary. AST allowlist + restricted namespace are the first
# line; bwrap + RLIMIT are defense in depth.
SKILL_SUBPROCESS_CPU = float(os.environ.get("HCMA_SKILL_CPU_SEG", "2.0"))
SKILL_SUBPROCESS_MEM_MIB = int(os.environ.get("HCMA_SKILL_MEM_MIB", "512"))
SKILL_SUBPROCESS_TIMEOUT = float(os.environ.get("HCMA_SKILL_TIMEOUT_SEG", "5.0"))


def _skill_subprocess_worker():
    """CHILD: reads {code, entrypoint, cases} from stdin, compiles (AST + exec sandbox) and runs
    each case. Writes {ok, results:[{ok, obtained|error}]} to stdout. RLIMITs are already applied
    (via _SKILL_WORKER_SRC). Non-finite floats survive the JSON round-trip (Python lenient json)."""
    try:
        payload = _json.load(sys.stdin)
    except Exception as e:
        sys.stdout.write(_json.dumps({"ok": False, "error": f"payload inválido: {e}"}))
        sys.exit(1)
    code = payload.get("code", "")
    entrypoint = payload.get("entrypoint", "calcular")
    cases = payload.get("cases", [])
    try:
        fn = _compile_impl(code, entrypoint)
    except Exception as e:
        sys.stdout.write(_json.dumps({"ok": False, "error": f"compilación: {e!r}"}))
        sys.exit(1)
    results = []
    for inputs in cases:
        try:
            out = fn(inputs)
            _json.dumps(out)  # reject non-serializable returns (set/custom objects)
            results.append({"ok": True, "obtained": out})
        except Exception as e:
            results.append({"ok": False, "error": repr(e)})
    sys.stdout.write(_json.dumps({"ok": True, "results": results}))


_SKILL_WORKER_SRC = (
    "import resource, json, sys\n"
    "cpu, mem, scripts = json.loads(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_CPU, (int(cpu), int(cpu)))\n"
    "resource.setrlimit(resource.RLIMIT_AS, (int(mem), int(mem)))\n"
    "sys.path.insert(0, scripts)\n"
    "import skill_lib\n"
    "skill_lib._skill_subprocess_worker()\n"
)


def execute_in_subprocess(code, entrypoint, cases, cpu=None, mem_mib=None, timeout=None):
    """Runs the skill impl (compile + all cases) in a bwrap sandbox (fail-closed) with RLIMIT.

    Returns {ok, results|error}. On subprocess failure (timeout/OOM/signal) returns
    {ok: False, error}. Each result is {ok, obtained} or {ok: False, error}."""
    # import perezoso: el worker (`import skill_lib` bajo --clearenv) NO necesita sandbox/vcs.
    from sandbox import run_sandboxed, sandbox_available, python_interpreter
    from vcs import ExecutionBlocked
    if not sandbox_available():
        return {"ok": False, "error": "skill: bwrap no disponible (sandbox fail-closed)"}
    cpu = float(cpu if cpu is not None else SKILL_SUBPROCESS_CPU)
    mem_mib = int(mem_mib if mem_mib is not None else SKILL_SUBPROCESS_MEM_MIB)
    timeout = float(timeout if timeout is not None else SKILL_SUBPROCESS_TIMEOUT)
    mem = mem_mib * 1024 * 1024
    scripts = os.path.dirname(os.path.abspath(__file__))
    arg = _json.dumps([cpu, mem, scripts])
    payload = _json.dumps({"code": code, "entrypoint": entrypoint, "cases": cases})
    run_dir = tempfile.mkdtemp(prefix="hcma-skill-")
    try:
        r = run_sandboxed(
            run_dir,
            [python_interpreter(), "-c", _SKILL_WORKER_SRC, arg],
            ro_bind=[(scripts, scripts)],
            timeout=timeout,
            input=payload,
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "límite de tiempo excedido (subproceso de skill)"}
    except ExecutionBlocked as e:
        # STRICT: el gate VCS rechazó la ejecución. Mismo contrato fail-closed (no rompe callers).
        return {"ok": False, "error": f"ejecución bloqueada por VCS: {e}"}
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
    if r.returncode != 0:
        err = None
        try:
            err = _json.loads(r.stdout or "").get("error")
        except Exception:
            pass
        return {"ok": False, "error": err or f"subproceso de skill falló (rc={r.returncode})"}
    try:
        return _json.loads(r.stdout or "")
    except Exception:
        return {"ok": False, "error": "respuesta inválida del subproceso de skill"}


# ─────────────────────────────────────────────────────────────────────────────
# spec validation (minimum schema, rejects without golden tests — Fable P2)
# ─────────────────────────────────────────────────────────────────────────────
def _validate_spec(spec: dict):
    if not isinstance(spec, dict):
        raise ValueError("specification must be a dictionary")
    if not isinstance(spec.get("nombre"), str) or not spec["nombre"]:
        raise ValueError("spec.nombre is missing")
    if not isinstance(spec.get("tests_dorados"), list) or not spec["tests_dorados"]:
        raise ValueError("specification has no tests_dorados (an empty ok would trivially pass lineage validation)")
    ids = []
    for t in spec["tests_dorados"]:
        if not isinstance(t, dict) or not isinstance(t.get("id"), str) or not t["id"]:
            raise ValueError("each golden test requires a unique string 'id'")
        ids.append(t["id"])
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate golden-test IDs")
    # outputs with comparison tolerance (does not live in the evaluar code)
    for o in spec.get("outputs", []):
        if not isinstance(o.get("nombre"), str) or not o["nombre"]:
            raise ValueError("output missing nombre")
        tol = o.get("tolerancia")
        if tol is None:
            raise ValueError(f"output '{o['nombre']}' missing tolerance")


def _tolerance_by_output(spec: dict):
    """Map output.nombre -> (tipo, valor). Default: abs 1e-6 if not declared."""
    out = {}
    for o in spec.get("outputs", []):
        t = o.get("tolerancia", {})
        out[o["nombre"]] = (t.get("tipo", "abs"), t.get("valor", 1e-6))
    return out


def _compare(obtained, expected, tolerances):
    """Compares obtained vs expected per output, with the spec's tolerance. Returns (pass, detail)."""
    if not isinstance(expected, dict):
        return False, f"expected value is not a dictionary: {expected!r}"
    # (#249) un impl generado por LLM puede devolver None/escalar en vez de dict: fail-closed sin
    # TypeError en `k not in obtained`.
    if not isinstance(obtained, dict):
        return False, f"obtained value is not a dictionary: {obtained!r}"
    detail = []
    ok = True
    for k, v in expected.items():
        if k not in obtained:
            ok = False
            detail.append(f"{k}: missing (expected {v})")
            continue
        got = obtained[k]
        t_type, t_val = tolerances.get(k, ("abs", 1e-6))
        if isinstance(v, (int, float)) and isinstance(got, (int, float)) and not isinstance(got, bool):
            if math.isnan(got) or math.isinf(got):
                ok = False
                detail.append(f"{k}: non-finite {got}")
            elif t_type == "rel":
                if abs(got - v) > t_val * max(abs(v), 1e-12):
                    ok = False
                    detail.append(f"{k}: {got} vs {v} (rel {t_val})")
            else:
                if abs(got - v) > t_val:
                    ok = False
                    detail.append(f"{k}: {got} vs {v} (abs {t_val})")
        elif got != v:
            ok = False
            detail.append(f"{k}: {got!r} vs {v!r}")
    return ok, "; ".join(detail)


# ─────────────────────────────────────────────────────────────────────────────
# public API (6 functions from the postmortem + evaluar with I7/I8)
# ─────────────────────────────────────────────────────────────────────────────
def register_spec(m, id, spec, source="ingeniero"):
    """write spec verified (human authority). Validates schema and rejects without golden tests."""
    if source not in ("ingeniero", "usuario"):
        raise ValueError("specification requires a human source (ingeniero/usuario)")
    _validate_spec(spec)
    return m.write(f"skill:{id}:spec", spec, unit="", source=source, verified=True)


def propose_impl(m, id, code, source="base", entrypoint="calcular", formulas=None):
    """write impl ALWAYS unverified. Compiles early to fail on SyntaxError/entrypoint.
    Returns (version, impl_hash). Idempotent by content hash (I3)."""
    spec = m.current(f"skill:{id}:spec")
    if spec is None:
        raise ValueError(f"no specification for '{id}'; call register_spec first")
    h = impl_hash(code)
    # idempotency by (id, hash(codigo)): if the last impl has the same hash, do not rewrite
    value = {
        "lenguaje": "python",
        "entrypoint": entrypoint,
        "codigo": code,
        "formulas": formulas or {},
        "impl_hash": h,
        "spec_version_objetivo": spec["version"],
    }
    # validate AST early (before persisting) — SAFE, no exec. The real compile+exec happens
    # in evaluate() inside a subprocess with RLIMIT (untrusted impl must not run in this process).
    _validate_ast(code)
    # if a current impl with the same value already exists, return its version (no-op)
    existing = _latest_impl(m, id)
    if existing is not None:
        ev = existing.get("value")
        # I3: idempotente por (impl_hash, spec_version_objetivo, entrypoint). Si la spec avanzó de
        # versión (o cambió el entrypoint), debe escribirse una NUEVA versión de impl apuntando a
        # la spec nueva, no reusar la versión vieja. `ev` no-dict => no-op deshabilitado (fail-safe).
        if (isinstance(ev, dict)
                and ev.get("impl_hash") == h
                and ev.get("spec_version_objetivo") == spec["version"]
                and ev.get("entrypoint") == entrypoint):
            return existing["version"], h
    v = m.write(f"skill:{id}:impl", value, unit="", source=source, verified=False)
    return v, h


def evaluate(m, id, impl_version):
    """Runs ALL the spec's golden tests against impl@impl_version and, if ALL pass,
    derives `ok:<impl_hash>`. Returns a dict with the result (Evaluacion). I7/I8/I11-I16."""
    spec = m.current(f"skill:{id}:spec")
    if spec is None:
        raise ValueError(f"no specification for '{id}'")
    impl = m.get_version(f"skill:{id}:impl", impl_version)
    if impl is None:
        raise ValueError(f"impl@v{impl_version} does not exist for '{id}'")
    value = impl["value"]
    code = value.get("codigo")
    entrypoint = value.get("entrypoint", "calcular")
    h_declarado = value.get("impl_hash")
    h_real = impl_hash(code) if isinstance(code, str) else None
    if h_declarado != h_real:
        raise ValueError(f"corrupted implementation: declared hash {h_declarado} != {h_real}")  # I12

    # idempotency (I14): if a current ok already exists for (impl_hash, spec_version), return it
    prev = m.current(f"skill:{id}:ok:{h_real}")
    if prev is not None and prev["value"].get("spec_version") == spec["version"]:
        return {"id": id, "impl_hash": h_real, "impl_version": impl_version,
                "spec_version": spec["version"], "ok_version": prev["version"],
                "todos_ok": True, "reusado": True}

    tolerances = _tolerance_by_output(spec["value"])
    tests = spec["value"].get("tests_dorados", [])
    # (hardening) compile + execute the LLM-written impl in a SUBPROCESS with RLIMIT (CPU/memory),
    # like the calculator. A crash/runaway must not kill or OOM this process.
    cases = [case.get("inputs", {}) for case in tests]
    resp = execute_in_subprocess(code, entrypoint, cases)
    if not resp.get("ok"):
        results = [{"ok": False, "error": resp.get("error") or "subproceso de skill falló"}
                   for _ in tests]
    else:
        results = resp.get("results") or []
        if len(results) != len(tests):
            raise ValueError(f"subproceso devolvió {len(results)} resultados para {len(tests)} tests")
    test_refs = []   # [(caso_id, version, pass)]
    all_pass = True
    for case, res in zip(tests, results):
        cid = case["id"]
        inputs = case.get("inputs", {})
        expected = case.get("esperado", {})
        if res.get("ok"):
            obtained = res.get("obtained")
            pass_, detail = _compare(obtained, expected, tolerances)
            err = None
        else:
            obtained = None
            pass_ = False
            detail = f"excepción: {res.get('error')}"
            err = res.get("error")
        val = {
            "caso": cid,
            "inputs": _sanitize(inputs),
            "esperado": _sanitize(expected),
            "obtenido": _sanitize(obtained),
            "pass": pass_,
            "detalle": detail,
            "error": err,
            "impl_hash": h_real,
            "impl_version": impl_version,
        }
        # I11: the test's lineage carries its trust base. If the golden case declares
        # `fuente` (list of already-verified `fuente:<fid>` / `cota:*` keys), the test's `derived_from`
        # includes them, making it an oracle (grade 'canonico'). Without them, it derives
        # only from spec (grade 'conforme': consistency, not validity).
        df = {f"skill:{id}:spec": spec["version"]}
        for fk in case.get("fuente", []):
            fsrc = m.current(fk)
            if fsrc is None:
                # declared source but not current -> it does not serve as an oracle; we ignore it
                # (the test stays 'conforme', not 'canonico').
                continue
            df[fk] = fsrc["version"]
        v = m.write(f"test:{id}:{h_real}:{cid}", val, unit="", source="calculator",
                    verified=True, derived_from=df)
        test_refs.append({"caso": cid, "test_version": v, "pass": pass_})
        all_pass = all_pass and pass_

    if not all_pass:
        return {"id": id, "impl_hash": h_real, "impl_version": impl_version,
                "spec_version": spec["version"], "ok_version": None, "tests": test_refs,
                "todos_ok": False, "motivo": "failed: " + "; ".join(
                    f"{t['caso']}" for t in test_refs if not t["pass"])}

    # I7 (completeness): derived_from == ALL the test:* of this run, by full KEY
    derived_from = {f"test:{id}:{h_real}:{t['caso']}": t["test_version"] for t in test_refs}
    ok_value = {
        "impl_hash": h_real,
        "impl_version": impl_version,
        "spec_version": spec["version"],
        "spec_hash": spec_hash(spec["value"]),
        "tests": test_refs,
        "n_casos": len(tests),
    }
    ok_v = m.write(f"skill:{id}:ok:{h_real}", ok_value, unit="", source="calculator",
                   verified=True, derived_from=derived_from)
    return {"id": id, "impl_hash": h_real, "impl_version": impl_version,
            "spec_version": spec["version"], "ok_version": ok_v, "tests": test_refs,
            "todos_ok": True}


def _latest_impl(m, id):
    """Latest impl version (by descending version) for propose_impl idempotency.
    Uses direct SQL read (there is no 'latest' primitive; get_version requires a version)."""
    row = m.conn.execute(
        "SELECT version, value FROM facts WHERE key=? ORDER BY version DESC LIMIT 1",
        (f"skill:{id}:impl",)).fetchone()
    if row is None:
        return None
    return {"version": row["version"], "value": _json.loads(row["value"])}


def executable_skills(m):
    """Ids of skills with a canonical `ok:<impl_hash>`, with their COMPUTED grade (lineage).

    Returns {id: {impl_hash: {'ok_version': int, 'grado': str}}} partitioned by COMPUTED
    (not declared) grade. `grado` comes from `linaje.grade()` over the `ok`.
    """
    import lineage as _lineage
    out = {}
    for k in m.keys("skill:"):
        parts = k.split(":")
        # skill:<id>:ok:<impl_hash>
        if len(parts) == 4 and parts[2] == "ok":
            sid = parts[1]
            ok = m.current(k)
            if ok is None:
                continue
            g = _lineage.grade(m, k, ok["version"])
            out.setdefault(sid, {})[parts[3]] = {"ok_version": ok["version"], "grado": g}
    return out


def existing_skills(m, id):
    """True if there is ANY `skill:<id>:*` fact (spec/impl/ok/activo) in any state."""
    return len(m.keys(f"skill:{id}:")) > 0


def register_source(m, id, kind, ref, unit="", source="ingeniero"):
    """`fuente:<fid>` fact (independent oracle) canonical. I11.

    tipo ∈ {norma, tabla_fabricante, medición, texto_referencia, cálculo_independiente}.
    `ref` = the citation (document+page / instrument+date / hash).

    GOLDEN RULE (P0 corrected after Fable review): a canonical source is ONLY minted by a
    HUMAN ACTOR. `fuente` must be 'ingeniero' or 'usuario'. If 'tabla'/'calculator'/
    'modelo'/anything else is passed, it is DEGRADED automatically to unverified (the web is NOT 'tabla').

    To register evidence recovered by web (not human-verified), use
    register_web_evidence() instead, which stays ALWAYS unverified with autor=modelo.
    """
    if source not in ("ingeniero", "usuario"):
        # degrade: no one other than a human mints a canonical source
        return m.write(f"fuente:{id}", {"tipo": kind, "ref": ref}, unit=unit,
                       source="modelo", verified=False)
    return m.write(f"fuente:{id}", {"tipo": kind, "ref": ref}, unit=unit,
                   source=source, verified=True)


def register_web_evidence(m, id, query, urls, extract, unit=""):
    """Evidence recovered by web search. ALWAYS unverified, autor=modelo.

    It is the RECOVERY channel, not an oracle. The Lenovo/DOE/etc. URL does not prove that the
    extracted value is in the document: it requires a human to confirm the concrete datasheet
    to promote to `tabla`. We store the provenance (query, urls, extract, ts)
    so that future promotion is auditable.
    """
    import time as _time
    val = {"tipo": "web_no_verificada", "query": query, "urls": urls or [],
           "extracto": extract or {},
           "ts": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())}
    return m.write(f"fuente:{id}", val, unit=unit, source="modelo", verified=False,
                   meta={"autor": "modelo", "canal": "web"})


def register_bound(m, domain, magnitude, regime, minimum, maximum, unit, source="tabla",
                   ref=None):
    """`cota:<dominio>:<magnitud>:<regimen>` fact canonical (physical sanity filter). I12.

    `fuente` HCMA that signs it (tabla/norma/medición). `ref` optional citation."""
    val = {"min": minimum, "max": maximum, "unidad": unit}
    if ref:
        val["ref"] = ref
    return m.write(f"cota:{domain}:{magnitude}:{regime}", val, unit=unit,
                   source=source, verified=True)


def skill_grade(m, id, impl_hash):
    """Computed grade of a skill's `ok` (convenience). 'desconocido' if there is no ok."""
    import lineage as _lineage
    ok = m.current(f"skill:{id}:ok:{impl_hash}")
    if ok is None:
        return "desconocido"
    return _lineage.grade(m, f"skill:{id}:ok:{impl_hash}", ok["version"])


def record_usage(m, id, run_id, impl_hash, ok_version):
    """Records ONE use event with lineage to the impl and the ok that justified it."""
    import time as _time
    return m.write(
        f"uso:{id}:{run_id}", {"impl_hash": impl_hash}, unit="", source="orquestador",
        verified=True,
        derived_from={f"skill:{id}:ok:{impl_hash}": ok_version},
        meta={"tipo": "uso", "timestamp": _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime())})


def activate(m, id, impl_hash):
    """`activo` pointer to the impl that runs. derived_from the corresponding ok (I13)."""
    ok = m.current(f"skill:{id}:ok:{impl_hash}")
    if ok is None:
        raise ValueError(f"no current ok for '{id}' impl_hash={impl_hash}")
    return m.write(f"skill:{id}:activo", {"impl_hash": impl_hash}, unit="", source="ingeniero",
                   verified=True, derived_from={f"skill:{id}:ok:{impl_hash}": ok["version"]})


# Historical names remain available for existing integrations.
_skill_timeout_seg = _skill_timeout_seconds
_legacy_skill_timeout_seg = _skill_timeout_seg
_SKILL_TIMEOUT_SEG = _SKILL_TIMEOUT_SECONDS
_legacy_SKILL_TIMEOUT_SEG = _SKILL_TIMEOUT_SEG
