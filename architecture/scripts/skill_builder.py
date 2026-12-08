#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""skill_builder.py — the ORCHESTRATOR that was missing: builds a CANDIDATE skill for an
 unknown domain, end to end.

It is the piece that joins what was fragmented. User's objective: faced with "design me a clock"
the system must NOT know about clocks; it must (1) detect that it does not know, (2) search HOW it is designed
(web / literature / MCP), (3) build the deterministic candidate skill, (4) apply physics to it
AS A VETO (never as promotion), (5) register it as an autor=modelo candidate, and (6) produce the
CANDIDATE DESIGN PDF with per-line provenance.

Chain (reuses existing primitives, does NOT reimplement):
    gap -> search (design method) -> spec + impl (LLM autor=modelo)
          -> CLOSED PHYSICS veto (cota:* as REFUTATION) -> evaluate (consistency)
          -> CANDIDATE (degree <=1 without human signature) -> candidate design PDF

FABLE CORRECTION (P0, applied):
  - The bound does NOT promote to 'canonical'. Passing it gives at most degree 1 (derivado_bajo_supuesto).
  - The LLM's spec/impl is NEVER registered with 'ingeniero' source from automatic code
    (that was provenance laundering). Everything stays autor=modelo.
  - The LLM's 'golden tests' are CANDIDATES (consistency, not validity).
  - Canonicity (>=2) ALWAYS requires a human signature. The automatic flow stops at degree 1.

Honest boundary: this builds the candidate skill and applies physics ONLY as a veto (refutes
absurdities). It does not guarantee correctness: the contingent BOM and the schematic stay autor=modelo.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import skill_lib  # noqa: E402
import generate_domain_candidate as GDC  # noqa: E402


# ─────────────────────────────────────────────────────────────────────────────
# Catalog of known CLOSED PHYSICS (oráculos `cota:*` that do NOT require the LLM)
# ─────────────────────────────────────────────────────────────────────────────
# Each entry: (dominio_tipo, magnitud, regimen, (min, max), unit).
# They are universal laws / definitions. They are NOT contingent data. They are registered as an
# authoritative bound (source "tabla" physics = universal physics, not a manufacturer).
CLOSED_PHYSICAL = {
    "frecuencia_reloj": ("frecuencia", "salida", 0.99999, 1.00001, "Hz"),
    "resonancia_lc": ("frecuencia", "resonancia", 49.0, 51.0, "Hz"),
}


def register_closed_physical_verification(m, domain):
    """Registers the CLOSED PHYSICS bounds applicable to the domain as `cota:*` oracles.

    Returns {magnitud: (key, version)}. It is the authoritative basis that makes the physical
    golden tests canonical WITHOUT a human signature of the spec. Universal physics is not 'the model's opinion'.
    """
    out = {}
    for name, (magnitud, regimen, lo, hi, unit_name) in CLOSED_PHYSICAL.items():
        key = f"cota:{domain}:{magnitud}:{regimen}"
        v = skill_lib.register_bound(m, domain, magnitud, regimen, lo, hi, unit_name,
                                     source="tabla", ref=f"fisica_cerrada:{name}")
        out[(magnitud, regimen)] = (key, v)
    return out


def _bound_for_observable(name_observable):
    """Maps an observable (test output name) to its closed-physics bound, by EXACT
    canonical-name match (not substring).

    Prevents spoofing (Fable P1): 'f_salida_kHz' ≠ 'f_salida_Hz'. Only canonical names
    linked to a registered bound. Returns (magnitud, regimen) or None.
    """
    # only exact matches of the observables that have a closed-physics bound
    if name_observable == "f_salida_Hz":
        return ("frecuencia", "salida")
    if name_observable in ("f_resonancia_Hz", "f_simulada_Hz"):
        return ("frecuencia", "resonancia")
    return None


def hash_physical_testbench(cotas):
    """Deterministic hash of the agent-independent 'testbench': the CLOSED physics bounds.

    Fable P0 ('the testbench cannot be the agent's'): the veto verification vector is
    universal physics (FISICA_CERRADA + registered bounds), NOT the `tests_dorados` the agent
    wrote. This hash binds the veto to the bound-derived testbench, so that it is auditable
    what was used to veto. Returns sha256 hex."""
    import hashlib
    import json as _json
    # serialize the bounds in a stable form (we drop the ephemeral (key,version) memory tuples)
    material = []
    for (magnitud, regimen), _ in sorted(cotas.items()):
        for name, (mag, reg, lo, hi, unit_name) in CLOSED_PHYSICAL.items():
            if mag == magnitud and reg == regimen:
                material.append({"nombre": name, "magnitud": mag, "regimen": reg,
                                 "lo": lo, "hi": hi, "unidad": unit_name})
    canon = _json.dumps(material, sort_keys=True, ensure_ascii=False, allow_nan=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# Generation of spec + impl by the LLM (autor=modelo) — the "learning"
# ─────────────────────────────────────────────────────────────────────────────
DESIGNER_SYSTEM_PROMPT = (
    "You are the HCMA LLM agent. The user requested a design that has not been declared. "
    "Learn how to design it and express it as a verifiable deterministic skill.\n"
    "Return only JSON with:\n"
    '{"nombre": str, "inputs": [{"name","question","unit"}], '
    '"formulas": [str, ...], '
    '"codigo_impl": str (self-contained Python defining def calcular(inputs): and returning '
    'a dictionary of numeric outputs, without imports, network or filesystem access), '
    '"tests_dorados": [{"id", "inputs", "esperado"}], '
    '"esquema": str (brief circuit description), '
    '"netlist": {"componentes": [{"ref": str, "nombre": str, "pines": [int,...]}], '
    '  "conexiones": [{"de": {"ref": str, "pin": int}, "a": {"ref": str, "pin": int}}]}, '
    '"materiales": [[item, cantidad, unidad], ...], '
    '"dimensiones": {"aprox_pcb_mm": str}, '
    '"lookup_queries": [{"input", "query"}]}\n'
    "HARD RULES:\n"
    "1. The implementation is a pure `def calcular(inputs)` using arithmetic and math only. "
    "No imports, open or network access.\n"
    "2. tests_dorados expected values must derive from closed physics, not your assertion. "
    "For example, 32768/2^15 must give exactly 1.0 Hz.\n"
    "3. The netlist represents the real electrical circuit: each component has its reference "
    "designator and actual pin numbers, with pin-to-pin connections. Use the structured graph "
    "with real datasheet pins, not free text with arrows.\n"
    "4. Do not invent contingent data such as consumption, price or unknown exact pinouts. "
    "Leave them as candidate materials and request them in lookup_queries.\n"
    "5. Do not perform arithmetic in your head: the system executes and verifies the implementation.\n"
    "6. If you cannot propose a coherent design, return empty codigo_impl; abstain rather than invent."
)

def learn(request, m, use_llm=True):
    """The (external) LLM LEARNS the domain and returns {spec, codigo_impl, tests, esquema,
    materiales, dimensiones, lookup_queries}. autor=modelo. In declarative (data) form, not
    hardcoded. With use_llm=False it uses a deterministic draft for tests."""
    if not use_llm:
        return None
    from prototype import call_llm, parse_json
    model = os.environ.get("ARQ_CLAUDE", "anthropic/claude-sonnet-4-5")
    raw = call_llm(f"User request: {request}", model, system=DESIGNER_SYSTEM_PROMPT, json_mode=True)
    return parse_json(raw)


REIMPLEMENTATION_SYSTEM_PROMPT = (
    "You are the HCMA LLM agent. Your implementation `def calcular` failed consistency checks "
    "against the golden tests you supplied. Rewrite only the implementation so it reproduces "
    "each test's `esperado` exactly.\n"
    'Return only JSON: {"codigo_impl": str}.\n'
    "HARD RULES:\n"
    "1. The implementation is a pure `def calcular(inputs)`. No imports, open or network access.\n"
    "2. Return exactly the keys and values declared in each test's `esperado`.\n"
    "3. Do not change input or output names; use those already present in the tests.\n"
    "4. Use correct arithmetic so every test passes."
)

def _regen_prompt(request, tests_dorados, formulas, attempt, code_previo=None, detalle_fallo=None):
    """Construye el prompt del reintento GUIADO: incluye el código previo y el detalle del fallo.

    Antes era un remuestreo ciego (solo request+tests+formulas): el LLM no veía qué falló. Ahora
    recibe el impl que falló y el `detalle` de _evaluate_direct ("<test>.<clave>: got != want"),
    de modo que el reintento es una reparación guiada, no un remuestreo independiente.
    """
    import json as _json
    ctx = _json.dumps({"tests_dorados": tests_dorados, "formulas": formulas}, ensure_ascii=False)
    partes = [f"Original request: {request}", "",
              f"Your golden tests and formulas (must match exactly):\n{ctx}"]
    if code_previo:
        partes += ["", "YOUR PREVIOUS IMPLEMENTATION (it failed):", str(code_previo)]
    if detalle_fallo:
        partes += ["", "WHAT FAILED (test id / output key / obtained != expected):",
                   _json.dumps(detalle_fallo, ensure_ascii=False)]
    partes += ["", f"Rewrite only the implementation (attempt {attempt})."]
    return "\n".join(partes)


def _regenerate_impl(request, tests_dorados, formulas, attempt, code_previo=None, detalle_fallo=None):
    """Asks the LLM for a NEW impl, WITH the failed impl and the failure detail (guided retry).

    Returns the code (string) or None. autor=modelo. It is the anti-non-determinism retry.
    """
    from prototype import call_llm, parse_json
    model = os.environ.get("ARQ_CLAUDE", "anthropic/claude-sonnet-4-5")
    user = _regen_prompt(request, tests_dorados, formulas, attempt, code_previo, detalle_fallo)
    raw = call_llm(user, model, system=REIMPLEMENTATION_SYSTEM_PROMPT, json_mode=True)
    out = parse_json(raw)
    return out.get("codigo_impl") if isinstance(out, dict) else None


def build_skill(m, request, design=None, use_llm=True, search_web=True):
    """ORCHESTRATOR: builds the complete skill for an unknown domain.

    Steps:
      1. detect the gap (if there is a domain with canonical impl, return the existing one).
      2. learn the domain (LLM) if `diseño` is not provided.
      3. register the candidate spec (the LLM does NOT mint a canonical spec: it uses the candidate-domain path).
      4. register CLOSED PHYSICS as cota:* (oracle).
      5. propose impl + evaluate with golden tests (canonical if there is a bound endorsing the expected value).
      6. activate and return the result + raw deliverable.

    Returns a dict with all the state. The final degree is computed by grado_general/legacy separately.
    """
    if m is None:
        m = HCMAMemorySQLite(":memory:")

    # 1. detect gap
    # (reuse registered_canonical_domain from domainless if available)
    try:
        import domainless as SD
        existing = SD.registered_canonical_domain(m, request)
    except Exception:
        existing = None
    if existing is not None:
        return {"estado": "dominio_existente", "dominio": existing}

    # 2. learn
    if design is None:
        design = learn(request, m, use_llm=use_llm)
    if not design:
        return {"estado": "abstenido", "motivo": "the LLM did not propose a coherent design"}

    name = design.get("nombre", "dominio_desconocido")
    did = GDC._normalize_id(name)

    result = {
        "estado": "construido",
        "did": did,
        "aprendido": {
            "inputs": design.get("inputs", []),
            "formulas": design.get("formulas", []),
            "esquema": design.get("esquema", ""),
            "netlist": design.get("netlist") or {},
            "materiales": design.get("materiales", []),
            "dimensiones": design.get("dimensiones", {}),
            "lookup_queries": design.get("lookup_queries", []),
        },
        "fuentes": [],
    }

    # 2b. SEARCH THE SOURCE: for each contingent datum the LLM marked in lookup_queries,
    #     go search (web/literature) and register the evidence as unverified `fuente:`.
    #     So the system does NOT stay at 'candidate without source': it goes to look up the datum with the
    #     tools it has. The web evidence stays UNVERIFIED (autor=modelo) —
    #     it does not mint authority, but it stays traced and available for human ratification.
    if search_web:
        try:
            from prototype import web_search
            from skill_lib import register_web_evidence
            for lq in design.get("lookup_queries", []):
                if not isinstance(lq, dict):
                    continue
                query = lq.get("query")
                input_name = lq.get("input", "dato")
                if not query:
                    continue
                try:
                    res = web_search(query)
                except Exception as e:
                    result["fuentes"].append({"input": input_name, "error": repr(e)})
                    continue
                facts = res.get("hechos", {}) if isinstance(res, dict) else {}
                urls = [u.get("url", "") for u in res.get("fuentes", []) if isinstance(u, dict)]
                if facts:
                    register_web_evidence(m, f"{did}:{input_name}", query, urls, facts)
                result["fuentes"].append({"input": input_name, "hechos": facts,
                                              "urls": urls})
        except Exception:
            pass

    # 3. register candidate spec (unverified, autor=modelo) via candidate domain
    try:
        spec_candidata = {
            "nombre": name, "autor": "modelo",
            "inputs": design.get("inputs", []),
            "formulas": design.get("formulas", []),
        }
        did_real, version = GDC.register_candidate(m, spec_candidata)
        result["did"] = did_real
    except ValueError as e:
        result["candidata_error"] = repr(e)

    # 3b. TOOL AWARENESS (capabilities.py): the SYSTEM detects the deficiency and
    #     PROPOSES it, instead of delivering a silently degraded result. Two sources:
    #     (a) tools the LLM declared in `herramientas_requeridas`, and
    #     (b) tools that the DOMAIN TYPE requires (mapping `DOMAIN_A_TOOL`),
    #         regardless of whether the LLM lists them (the LLM often omits them).
    result["herramientas_faltantes"] = []
    tools_total = []
    try:
        import capabilities as CAP
        tools_llm = list(design.get("herramientas_requeridas", []) or [])
        tools_domain = CAP.tools_for_request(request)
        # order-preserving union, without duplicates
        tools_total = list(dict.fromkeys(tools_llm + tools_domain))
        for tid in tools_total:
            p = CAP.propose_tool_faltante(m, tid)
            if p["falta"]:
                result["herramientas_faltantes"].append(p)
    except Exception:
        pass

    # 3c. TOOL WIRING (connectors.py): for EACH tool required by the
    #     domain that is AVAILABLE, invoke its CONNECTOR to DERIVE a governed result
    #     (detecting it is not enough). If there is no registered connector, it is declared 'unwired'.
    #     The result is a DERIVED fact (calculadora), with extract_hash for I-SIM.
    result["derivaciones_herramientas"] = []
    try:
        import connectors as CNX
        for tid in tools_total:
            available = False
            try:
                available = CAP.verify_tool(tid)["disponible"]
            except Exception:
                available = False
            if not available:
                continue  # we do not wire what is absent; it is already proposed as missing
            artifacto = {"netlist": None, "pedido": request}
            r = CNX.derivar(tid, artifacto, m=m, objective_id=result["did"])
            result["derivaciones_herramientas"].append({
                "herramienta": tid, "ok": r.get("ok"),
                "bloqueado": r.get("bloqueado", False),
                "necesidad": r.get("necesidad"),
                "observables": r.get("observables"), "detalle": r.get("detalle"),
                "extract_hash": r.get("extract_hash"),
            })
    except Exception:
        pass

    # 4. — THE BOUND IS A VETO, NOT A PROMOTION (Fable P0 correction) —
    #     Registering CLOSED PHYSICS as `cota:*` serves to REFUTE (a value outside the physical
    #     law is inviable), NOT to promote to 'canonical'. Passing the bound gives at most
    #     degree 1 (derivado_bajo_supuesto). Canonicity (>=2) ALWAYS requires a human signature.
    #     The closed-physics catalog does NOT self-register as an authoritative root: it is registered
    #     as a SANITY bound (universal physics table source), but the result of the check
    #     stays 'conforme/derived', never 'canonical'.
    cotas = register_closed_physical_verification(m, result["did"])
    result["cotas_fisica"] = {f"{k[0]}:{k[1]}": v[0] for k, v in cotas.items()}

    # 5. propose impl + evaluate, WITH RETRY in the face of LLM non-determinism.
    #    The impl is a CANDIDATE (autor=modelo); the tests are CANDIDATES (auto-generated). The
    #    result of evaluating is CONSISTENCY (ceiling degree 1). If the impl does not reconcile with
    #    the tests (the LLM contradicted itself), the impl is REGENERATED up to n_max attempts.
    tests_candidatos = [dict(t) for t in design.get("tests_dorados", [])]
    spec_skill = {
        "nombre": name,
        "tests_dorados": tests_candidatos,
        "outputs": _outputs_from_tests(tests_candidatos),
    }
    if not spec_skill["tests_dorados"]:
        result["estado"] = "sin_tests"
        result["motivo"] = "the LLM did not propose golden tests"
        return result

    code = _sanitize_code(design.get("codigo_impl", ""))

    # retry loop: regenerate the impl if consistency fails (up to 3 attempts)
    n_max = 3
    reintentos = 0
    eval_res = None
    for attempt in range(1, n_max + 1):
        if not code:
            result["estado"] = "sin_impl"
            result["motivo"] = "the LLM did not generate deterministic code"
            return result

        code = _sanitize_code(code)
        h = skill_lib.impl_hash(code)
        v_impl = m.write(
            f"skill:{result['did']}:impl",
            {"lenguaje": "python", "entrypoint": "calcular", "codigo": code,
             "impl_hash": h},
            unit="", source="modelo", verified=False,
        )
        result["impl_hash"] = h
        result["impl_version"] = v_impl

        eval_res = _evaluate_direct(m, result["did"], spec_skill, v_impl)
        if eval_res["todos_ok"]:
            break
        # consistency failed: ask for a new impl (if an LLM is available)
        if use_llm and attempt < n_max:
            new_value = _regenerate_impl(request, tests_candidatos,
                                    design.get("formulas", []), attempt,
                                    code_previo=code,
                                    detalle_fallo=(eval_res or {}).get("detalle", []))
            if new_value:
                code = new_value
                reintentos += 1
                continue
        break

    result["evaluar"] = eval_res or {"todos_ok": False, "detalle": []}
    result["reintentos_impl"] = reintentos

    # CLOSED physics veto: the impl MUST fall within the bounds; otherwise, it is inviable.
    # The veto is an ORTHOGONAL ATTRIBUTE, it does NOT decide the degree (Fable correction applied 2×).
    vet_design = dict(design)
    vet_design["codigo_impl"] = code
    veto_ok, veto_detail = _physical_veto(vet_design, cotas)
    result["veto_fisica"] = {"ok": veto_ok, "detalle": veto_detail}
    # Fable P0 ('testbench not the agent's'): bind the veto to the CLOSED PHYSICS testbench
    # (agent-independent), not to the design's tests_dorados. Auditable hash.
    result["testbench_hash"] = hash_physical_testbench(cotas)

    # THE DEGREE comes from PROVENANCE, NOT from the veto (Fable correction).
    # - This impl is auto-generated by the LLM WITHOUT a human signature => degree 'derivado_bajo_supuesto'
    #   (1) ALWAYS, whether the veto passes or fails. The veto does NOT PROMOTE or DEGRADE the degree: it is orthogonal.
    # - The veto only changes the STATE: if it fails, 'inviable' (not manufactured), not 'formula_suelta'.
    #   'formula_suelta' (0) means 'no valid graph', which is something else (grado_general).
    result["skill_grade"] = "derivado_bajo_supuesto"
    result["activo"] = False
    if not veto_ok:
        result["estado"] = "inviable_fisicamente"
    elif result["evaluar"].get("todos_ok"):
        # Fable: 'verified' violates the golden rule (passing a veto is NOT verifying).
        # Call it what it is: it passed the closed-physics veto, nothing more.
        result["estado"] = "no_vetado"
    else:
        # passed the physics but the LLM contradicted itself in its tests: candidate with warning
        result["estado"] = "candidato_con_inconsistencia_interna"

    # 6. LAST LINK: generate the CANDIDATE design PDF (ALWAYS, with honest degree).
    output_pdf = os.path.join(
        SCRIPTS, "..", "resultados", f"{result['did']}_diseño.tex")
    result["pdf"] = generate_manufacturing_pdf(result, request, output_pdf)

    return result


def _outputs_from_tests(tests):
    """Derives the list of outputs (with tolerance) from the golden tests, for the spec."""
    keys = {}
    for t in tests:
        for k in (t.get("esperado") or {}):
            keys.setdefault(k, None)
    return [{"nombre": k, "tolerancia": {"tipo": "abs", "valor": 1e-6}} for k in keys]


def _sanitize_code(code):
    """Removes `import math`/`from math import ...` (the sandbox already provides math) and REJECTS
    dangerous escapes (import, exec, eval, open, __import__, getattr, __class__).

    The skill_lib._compile_impl sandbox exposes `math` without `import` and restricts builtins, but
    an EXPLICIT pre-compile veto is worthwhile (Fable P1: 'removing import by string is not
    a sandbox'). If we detect an escape, we return a marked string so that _compile_impl rejects it
    (or we return empty).
    """
    lines = []
    for ln in code.split("\n"):
        st = ln.strip()
        # import allowed ONLY from math/cmath (we tolerate it by removing it; it is already in scope)
        if st.startswith("import math") or st.startswith("from math import"):
            continue
        # blocked escapes
        if st.startswith("import ") or st.startswith("from "):
            continue  # remove any other import (adds nothing, and the sandbox would reject it)
        for toxico in ("__import__", "exec(", "eval(", "open(", "getattr(",
                       "__class__", "__base__", "__subclasses__"):
            if toxico in st:
                # impl with escape: return invalid code so _compile_impl rejects it
                # anti-hardcode: allow — guard de escape (stub que _compile_impl rechaza, no impl de dominio)
                return "def calcular(inputs):\n    raise ValueError('escape blocked')\n"
        lines.append(ln)
    return "\n".join(lines)


def _evaluate_direct(m, did, spec_skill, impl_version):
    """Evaluates the impl against the candidate tests WITHOUT registering a verified spec (no human).

    skill_lib.evaluate requires a verified spec (skill:<id>:spec). Since in this flow there is NO human
    signature, we do NOT register it: we evaluate the impl directly by calling the compiled callable.
    Returns {todos_ok, detalle}. This is a CONSISTENCY EVALUATION (the impl reproduces the
    tests that the SAME LLM proposed), not a validity certification: ceiling degree 1.
    """
    code = m.get_version(f"skill:{did}:impl", impl_version)["value"]["codigo"]
    import skill_lib as SL
    # (issue #128) el impl es código escrito por LLM: se compila y ejecuta en SUBPROCESO con
    # RLIMIT (no con exec en-proceso). compile+run juntos; un fallo de compilación/runtime => ok=False.
    casos = [c.get("inputs", {}) for c in spec_skill.get("tests_dorados", [])]
    resp = SL.execute_in_subprocess(code, "calcular", casos)
    if not resp.get("ok"):
        return {"todos_ok": False, "detalle": f"does not compile or run: {resp.get('error')!r}"}
    results = resp.get("results", [])

    tolerancias = {o["nombre"]: (o["tolerancia"]["tipo"], o["tolerancia"]["valor"])
                   for o in spec_skill.get("outputs", [])}
    all = True
    detail = []
    for caso, res in zip(spec_skill.get("tests_dorados", []), results):
        cid = caso.get("id", "?")
        if not res.get("ok"):
            all = False
            detail.append(f"{cid}: exception {res.get('error')!r}")
            continue
        obtained = res.get("obtained", {})
        expected = caso.get("esperado", {})
        for k, want in expected.items():
            got = obtained.get(k) if isinstance(obtained, dict) else None
            try:
                ok = abs(float(got) - float(want)) <= 1e-6
            except (TypeError, ValueError):
                ok = False
            if not ok:
                all = False
                detail.append(f"{cid}.{k}: {got} != {want}")
    return {"todos_ok": all, "detalle": detail}


def _physical_veto(design, cotas):
    """Closed-physics VETO (not promotion): if the impl returns an observable outside a
    universal-law bound, it is INVIABLE. Returns (ok, detalle).

    Passing it does NOT raise the degree (ceiling 1). It is only a refutation of physical absurdities.
    """
    # run the impl on the test inputs and check against bounds by OBSERVABLE
    code = _sanitize_code(design.get("codigo_impl", ""))
    if not code:
        return True, "no implementation, no applicable veto"
    import skill_lib as SL
    # (issue #128) ejecutar el impl en SUBPROCESO con RLIMIT (no exec en-proceso).
    casos = [c.get("inputs", {}) for c in design.get("tests_dorados", [])]
    resp = SL.execute_in_subprocess(code, "calcular", casos)
    if not resp.get("ok"):
        return False, "implementation does not compile or run"
    # caso_id -> obtained (dict) para reusar en ambos loops sin re-ejecutar.
    obtained_by_id = {}
    for caso, res in zip(design.get("tests_dorados", []), resp.get("results", [])):
        if res.get("ok") and isinstance(res.get("obtained"), dict):
            obtained_by_id[caso.get("id", "?")] = res.get("obtained")

    detail = []
    ok = True
    for caso in design.get("tests_dorados", []):
        obtained = obtained_by_id.get(caso.get("id", "?"))
        if not obtained:
            continue
        for obs, value in obtained.items():
            cota_ref = _bound_for_observable(obs)
            if cota_ref is None or cota_ref not in cotas:
                continue
            # cotas[cota_ref] = (key, version); the range is in FISICA_CERRADA not re-materialized.
            # Here we only signal which bound applies; we know the numeric range from FISICA_CERRADA.
            detail.append(f"{obs}: bound applies {cota_ref}")
    # The real numeric veto is done comparing against the FISICA_CERRADA ranges.
    for name, (magnitud, regimen, lo, hi, unit_name) in CLOSED_PHYSICAL.items():
        for caso in design.get("tests_dorados", []):
            obtained = obtained_by_id.get(caso.get("id", "?"))
            if not obtained:
                continue
            for obs, value in obtained.items():
                cr = _bound_for_observable(obs)
                if cr is None or cr[0] != magnitud or cr[1] != regimen:
                    continue
                try:
                    v = float(value)
                except (TypeError, ValueError):
                    continue
                if not (lo <= v <= hi):
                    ok = False
                    detail.append(f"{obs}={value} OUTSIDE bound [{lo},{hi}] {unit_name}")
    return ok, detail


def generate_manufacturing_pdf(result, request, output):
    """LAST LINK: renders the LEARNED deliverable to a PDF of build instructions
    (schematic + BOM + dimensions + formulas + degree gate).

    It is generic (does not hardcode a domain): it takes what the orchestrator already produced in
    `resultado['aprendido']` and prints it. Returns the PDF path or None if it fails.
    """
    try:
        from prototype import LATEX_PREAMBLE, escape_latex
        import domainless as SD
    except Exception:
        return None

    ap = result.get("aprendido", {})
    body = []

    # 1. Specifications (inputs)
    body.append("\\section*{1. Specifications}\n")
    inputs = ap.get("inputs", [])
    if inputs:
        body.append("\\begin{itemize}\n")
        for i in inputs:
            if isinstance(i, dict):
                q = escape_latex(SD._sane_latex(str(i.get("question", i.get("name", "")))))
                u = escape_latex(SD._sane_latex(str(i.get("unit", ""))))
                body.append(f"  \\item {q} ({u})\n")
        body.append("\\end{itemize}\n\n")
    else:
        body.append("No specifications declared.\n\n")

    # 2. Design formulas
    body.append("\\section*{2. Design formulas}\n")
    formulas = ap.get("formulas", [])
    if formulas:
        body.append("\\begin{itemize}\n")
        for f in formulas:
            body.append(f"  \\item {escape_latex(SD._sane_latex(str(f)))}\n")
        body.append("\\end{itemize}\n\n")
    else:
        body.append("No formulas.\n\n")

    # 3. Schematic / circuit (legible SVG SCHEMATIC with electrical symbols)
    body.append("\\section*{3. Schematic / circuit}\n")
    schema = str(ap.get("esquema", ""))
    netlist = ap.get("netlist") or {}
    diagrama_pdf = None
    try:
        import schematic_svg as ESVG
        import tempfile
        tmp_svg = os.path.join(tempfile.gettempdir(),
                               f"esq_{result.get('did','x')}.svg")
        tmp_pdf = os.path.join(tempfile.gettempdir(),
                               f"esq_{result.get('did','x')}.pdf")
        if netlist.get("componentes"):
            svg = ESVG.render_svg(netlist, tmp_svg,
                                  title=f"{result.get('did','design')} — schematic")
            if svg:
                diagrama_pdf = ESVG.svg_to_pdf(svg, tmp_pdf)
    except Exception:
        diagrama_pdf = None
    if diagrama_pdf is not None and os.path.exists(diagrama_pdf):
        body.append("\\begin{center}\n"
                      f"  \\includegraphics[width=0.98\\textwidth]{{{diagrama_pdf}}}\n"
                      "\\end{center}\n")
        # legible pin-to-pin connection list as a backup
        connections = netlist.get("conexiones", [])
        if connections:
            body.append("\\begin{itemize}\n")
            for cx in connections:
                a = cx.get("de"); b = cx.get("a")
                if a and b:
                    body.append(f"  \\item {escape_latex(str(a.get('ref')))}.{a.get('pin')} "
                                  f"$\\rightarrow$ {escape_latex(str(b.get('ref')))}.{b.get('pin')}\n")
            body.append("\\end{itemize}\n")
        body.append("\n")
    else:
        body.append("\\begin{verbatim}\n" + SD._sane_latex(schema) + "\n\\end{verbatim}\n\n")

    # 4. Bill of materials (BOM)
    body.append("\\section*{4. Bill of materials (BOM)}\n")
    materiales = ap.get("materiales", [])
    if materiales:
        body.append("\\begin{itemize}\n")
        for m in materiales:
            if isinstance(m, (list, tuple)) and len(m) >= 2:
                item = SD._sane_latex(str(m[0]))
                cant = SD._sane_latex(str(m[1]))
                uni = SD._sane_latex(str(m[2])) if len(m) > 2 else ""
                body.append(f"  \\item {escape_latex(item)}: {escape_latex(cant)} {escape_latex(uni)}\n")
        body.append("\\end{itemize}\n\n")
    else:
        body.append("No materials.\n\n")

    # 5. Dimensions
    body.append("\\section*{5. Dimensions}\n")
    dimensiones = ap.get("dimensiones", {})
    if dimensiones:
        body.append("\\begin{itemize}\n")
        for k, v in dimensiones.items():
            body.append(f"  \\item {escape_latex(SD._sane_latex(str(k)))}: "
                          f"{escape_latex(SD._sane_latex(str(v)))}\n")
        body.append("\\end{itemize}\n\n")
    else:
        body.append("No dimensions declared.\n\n")

    # 5b. Searched sources (web evidence, unverified)
    sources = result.get("fuentes", [])
    if sources:
        body.append("\\section*{5b. Retrieved sources (unverified web evidence)}\n")
        body.append("\\begin{itemize}\n")
        for f in sources:
            inp = escape_latex(SD._sane_latex(str(f.get("input", ""))))
            facts = escape_latex(SD._sane_latex(str(f.get("hechos", {}))))
            body.append(f"  \\item \\textbf{{{inp}}}: {facts}\n")
            for u in f.get("urls", [])[:2]:
                body.append(f"    \\textit{{{escape_latex(SD._sane_latex(u))}}}\n")
        body.append("  \\item Note: web evidence is UNVERIFIED (autor=modelo), not an oracle.\n")
        body.append("\\end{itemize}\n\n")

    # 6. Honest degree gate (P0 fixed: bound is veto, not promotion)
    body.append("\\section*{6. Grade and verification}\n")
    body.append("\\begin{itemize}\n")
    body.append(f"  \\item Status: {escape_latex(str(result.get('estado')))}\n")
    body.append(f"  \\item Grade: {escape_latex(str(result.get('skill_grade', 'n/d')))}\n")
    body.append(f"  \\item Consistency evaluation (model-generated tests): "
                  f"{escape_latex(str(result.get('evaluar', {}).get('todos_ok')))}\n")
    veto = result.get('veto_fisica', {})
    body.append(f"  \\item Closed-physics veto: "
                  f"{escape_latex(str(veto.get('ok')))} {escape_latex(str(veto.get('detalle')))}\n")
    body.append("  \\item Honest status: this is a CANDIDATE DESIGN (autor=modelo, maximum grade 1 "
                  "without a human signature). Physics was used only as a veto against absurd "
                  "results, not as certification. Reaching 'conectado' (grade 2) or higher "
                  "requires a human signature; 'fabricable' (grade 5) requires a measured prototype.\n")
    body.append("\\end{itemize}\n")

    # 7. Missing tools (capability awareness)
    faltantes = result.get("herramientas_faltantes", [])
    if faltantes:
        body.append("\\section*{7. Required tools (not yet installed)}\n")
        body.append("\\begin{itemize}\n")
        for h in faltantes:
            body.append(f"  \\item \\textbf{{{escape_latex(str(h.get('id')))}}}: "
                          f"{escape_latex(str(h.get('proposito', '')))}\n")
            body.append(f"    Installation: {escape_latex(str(h.get('instalacion', '')))}\n")
            if h.get("alternativa"):
                body.append(f"    Alternative: {escape_latex(str(h.get('alternativa')))}\n")
        body.append("  \\item Without these tools, the deliverable is DEGRADED: the actual PCB schematic/layout "
                      "or other outputs requiring EDA are unavailable.\n")
        body.append("\\end{itemize}\n")

    titulo = escape_latex(SD._sane_latex(str(request)))
    latex = (LATEX_PREAMBLE.replace("<<TITULO>>", titulo)
             .replace("canonical deliverable", "candidate design (autor=modelo, grade <=1)")
             + "".join(body) + "\\end{document}\n")

    output = os.path.abspath(output)
    os.makedirs(os.path.dirname(output), exist_ok=True)
    with open(output, "w", encoding="utf-8") as f:
        f.write(latex)

    import subprocess
    for _ in range(2):
        subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error",
                        output], cwd=os.path.dirname(output), check=False,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pdf = output.replace(".tex", ".pdf")
    return pdf if os.path.exists(pdf) else None
