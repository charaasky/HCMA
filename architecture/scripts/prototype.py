#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Prototype v3: generic core + declarative domains.

The key design idea: the CORE (orchestrator, status router, HCMA, verification,
preflight, escalation, cost) does NOT change per domain. To add a new domain
(e.g. electric motor) you only add a declarative SPEC in the DOMAINS section:
deterministic formulas + inputs + ranges + examples + golden tests.

The LLM never does arithmetic: it picks the formula and extracts inputs; the code computes.
"""
import hashlib
import json
import math
import os
import re
import sys

import _prototype_memory_verify as _pmv  # noqa: E402
import _prototype_retrieval as _pr  # noqa: E402
from _prototype_domains_civil import (  # noqa: E402, F401
    ARENA_M2_M3, CABLE_CAPACITY_A, CAIDA_ADMISIBLE_PCT, CEMENTO_M2_BOLSAS,
    DIAMETRO_FALLBACK, DIFERENCIAL_MA, DOMAINS, DOMAIN_HABITACION,
    DOMAIN_NETWORK, ELECTRICAL_NETWORK_PRICES, ENCADENADO_REFUERZOS, HIERRO_PESOS,
    JABALINA_MM2, KEY_HEIGHT_M, LADRILLOS_M2, MOTOR_HEIGHT_M,
    OUTLET_HEIGHT_M, PANEL_HEIGHT_M, PRECIOS_HABITACION, RHO_CU_OHM_MM2_M,
    SECCIONES_CABLE, SECCION_MIN_ILUMINACION, SECCION_MIN_MOTOR, SECCION_MIN_TOMA,
    TERMICAS_A, ZONA_SISMICA_DIAMETRO, _manh, _section_by_capability,
    _section_by_failure, _termica_minima, calc_room, calculate_electrical_network,
    derive_lengths, electrical_network_materials, electrical_network_notes, electrical_network_quantities,
    electrical_network_schema, room_materials, room_notes, room_schema,
)
from _prototype_domains_mech import (  # noqa: E402, F401
    AWG, DENS_CU, DOMAIN_BARRA, DOMAIN_BOBINA,
    DOMAIN_MOTOR, MATERIALES, MOTOR_ESTANDAR, PV_LIMIT_BUSHING,
    RHO_CU, SECTIONS, calc_buje_pv, calc_motor_current,
    calc_motor_power, calc_peso_cobre, calc_pullup_bar, calc_resistencia_bobina,
    calc_seccion_cable, calculate_bobinado, calculate_motor, calculate_pullup_bar,
    report_bobinado, report_motor, report_pullup_bar,
)
from _prototype_llm import (  # noqa: E402, F401
    CACHE_DIR, DEMO, FRONTIER_MODEL, G,
    HERE, KEY, MODEL, SYS_SEARCH_MODEL,
    SYS_SEARCH_WEB, USAGE, WEB_COST, _DASH,
    _TEL, _add_usage, _anthropic_request, _catalog,
    _cfg_panel, _llm_config_panel, _llm_conn, _openai_request,
    _record_llm, _safe_max_tokens, _skills_mod, _telemetry,
    call_llm, call_vision, get_model_max_tokens, get_pricing,
    load_key, parse_json, report_cost, search_model,
    ureg, web_search,
)
from _prototype_memory_verify import (  # noqa: E402, F401
    DIMENSIONES, HCMAMemory, HCMAState, TRUSTED_SOURCES,
    VALID_UNITS, _convert_to_canonical, _has_conflict, _normalize_unit,
    _num, _separate_value_unit, _token_num, verify,
)
from _prototype_retrieval import (  # noqa: E402, F401
    CONOCIMIENTO_DIR, DELIVERABLE_DEBT, DENSE_MODEL, LATEX_PREAMBLE,
    METADATA_EXACTAS, METADATA_SUBCADENAS, SECCIONES_DELIVERABLE, SECTION_TITLES,
    SINONIMOS, STOP, SYS_RERANK, _SIMBOLOS,
    _block_latex, _block_text, _build_dense, _build_index,
    _dense_cache, _expandir_query, _fields, _fmt_unit,
    _formato_candidatos, _is_metadata, _load_index, _load_stores,
    _norm_key, _retrieve_dense, _retrieve_hybrid, _retrieve_local,
    _stem, _stores_cache, _strip_accents, _text_item,
    _tokens, build_deliverable, escape_latex, generic_report,
    re_rank_local, register_budget, render_console, render_latex,
    search_en_memory, search_local, search_memory,
)


PLAN_SYS = (
    "You are an orchestrator. Given a task and available domains, split the task into sequential "
    "steps, each assigned to a domain. Return only JSON (json_object):\n"
    '{"pasos":[{"dominio":"<exact ID from the list>","paso":"<description>"}]}\n'
    "Use only IDs from the available-domain list. Order the steps so one domain's outputs feed "
    "the next. Return one to five steps."
)

def specialist_system_prompt(domain):
    return (
        f"You are a specialist in {domain['nombre']}. Return only JSON (json_object) with:\n"
        '- "status": one of ["ok","needs_input","needs_compute","needs_lookup","uncertain"]\n'
        '- "missing_inputs": list of {"name","question"} (only for needs_input)\n'
        '- "calc_request": {"formula_id","inputs":[{"name","value","unit"}]} (only for needs_compute)\n'
        '- "quantities": list of {"name","value","unit"} (only for status=ok)\n'
        '- "assumptions": list of {"name","value","unit","why"}\n'
        '- "note": short sentence (at most 200 characters)\n'
        "HARD RULES:\n"
        "1. Never perform arithmetic; use status=needs_compute when calculation is required.\n"
        "2. Every number has a unit.\n"
        "3. If user data is missing, use status=needs_input.\n"
        "4. If you do not know or judgment is difficult, use status=uncertain. Do not invent.\n"
        f"\nAVAILABLE FORMULAS: {list(domain['formulas'].keys())}\n"
        f"ROUTING EXAMPLES:\n{domain['ejemplos']}"
    )

PROCUREMENT_SYSTEM_PROMPT = (
    "You are a procurement specialist in Argentina. Given a bill of materials, determine what "
    "to buy and where, using real suppliers such as Acindar/Ternium/Siderar for steel, "
    "Sodimac/Easy for construction, and electrical suppliers for copper and windings. Return "
    "only JSON with status, quantities, missing_inputs, lookup_query, assumptions and note. "
    "If an Argentine supplier's actual price is unknown, use status=needs_lookup and do not invent prices."
)


def ask_user(faltantes, demo_inputs, demo_lookup=None):
    demo_lookup = demo_lookup or {}
    print(f"  👤 Requesting from the user: {len(faltantes)} input(s).")
    if DEMO:
        resp = {}
        for i in faltantes:
            name = i.get("name")
            if name == "lookup":
                resp.update(demo_lookup)
            else:
                resp[name] = demo_inputs.get(name, "demo")
        print(f"     [demo] response: {json.dumps(resp, ensure_ascii=False)}")
        return resp
    out = {}
    for i in faltantes:
        name = i.get("name", "?")
        out[name] = input(f"     {i.get('question', name)} ({name}): ").strip()
    return out


def _req(hcma, name):
    f = hcma.current(name)
    if f is None:
        raise ValueError(f"required input missing: {name}")
    return f["value"]


def _register_usage_skill(hcma, domain, res):
    """Record successful in_range skill use as a lineage-linked event. Each skill_uso fact references the executed skill version and all supporting canonical results. Invalidating any dependency marks the use stale and recomputes its count. Optional telemetry: missing skills does not interrupt execution."""
    if _skills_mod is None:
        return
    qs = [q for q in res.get("quantities", []) if isinstance(q, dict) and q.get("name")]
    if not qs:
        return
    skill_id = domain.get("clave") or domain.get("nombre")
    if not isinstance(skill_id, str) or not skill_id:
        return
    try:
        # Canonical results (verified ∧ authority ∧ ¬stale) supporting this use.
        refs = []
        for q in qs:
            f = hcma.current(q["name"])
            if f is not None and f["verified"] and f["authority"] and not f["stale"]:
                refs.append((q["name"], f["version"]))
        if not refs:
            return  # sin resultado canónico no hay nada que justifique un uso exitoso
        # Declare the skill (no-op if unchanged) and obtain its version for lineage.
        v_skill = _skills_mod.register_skill(hcma, skill_id, domain.get("nombre", skill_id),
                                       source="ingeniero", verified=True,
                                       meta={"dominio": skill_id})
        _skills_mod.record_usage(hcma, skill_id, v_skill, refs, success=True)
    except Exception as e:
        print(f"     ⚠️ skill registration failed (noncritical): {e}")


def write_result(hcma, res):
    source = res.get("fuente", "base")
    verified = source in TRUSTED_SOURCES
    derived_from = res.get("derived_from") or {}
    for q in res.get("quantities", []):
        hcma.write(q["name"], q["value"], unit=q.get("unit", ""),
                   source=source, verified=verified, derived_from=derived_from)


def _write_inputs(hcma, resp, domain):
    """Write user inputs using specification units, converting numeric values to numbers. Only declared domain inputs are accepted; nonnumeric inputs are not verified."""
    specs = {i["name"]: i for i in domain["inputs"]}
    for n, v in resp.items():
        spec = specs.get(n)
        if spec is None:
            print(f"     ↳ ignoring undeclared LLM input: {n}")
            continue
        unit = spec.get("unit", "")
        kind = spec.get("tipo", "num" if unit not in ("", "1") else "str")
        if kind == "num":
            try:
                v = float(v)
            except (TypeError, ValueError):
                print(f"     ⚠️ input {n}='{v}' not numeric → NOT written as verified")
                continue
            if not math.isfinite(v):
                print(f"     ⚠️ input {n}={v} not finite → NOT written")
                continue
        hcma.write("in_" + n, v, unit=unit, source="usuario", verified=True)


def _validate_domain(domain):
    """Validate the domain design: every calculation input must be declared, and every universal constant documented in constantes with fuente and porque_no_input. This prevents treating case-specific parameters as constants."""
    errs = []
    declarados = {i["name"] for i in domain.get("inputs", [])}
    outputs = set(domain.get("dimensiones", {}))
    for n in domain.get("calc_inputs", []):
        if n not in declarados:
            errs.append(f"calc_input '{n}' is not declared in 'inputs' (assumed)")
    for fid, spec in domain.get("formulas", {}).items():
        if isinstance(spec, dict):
            for n in spec.get("inputs", []):
                # A formula input may be declared input or another formula output in the domain.
                if n not in declarados and n not in outputs:
                    errs.append(f"formula '{fid}' reads input '{n}' that is neither declared nor a domain output")
    consts = domain.get("constantes")
    if consts is None:
        print(f"   ⚠️ domain '{domain.get('nombre')}' does not document 'constantes' "
              "(review what is assumed and why)")
    else:
        for c in consts:
            if not c.get("fuente"):
                errs.append(f"constant '{c.get('name')}' missing 'fuente'")
            if not c.get("porque_no_input"):
                errs.append(f"constant '{c.get('name')}' missing 'porque_no_input'")
    dims, ranges = domain.get("dimensiones", {}), domain.get("ranges", {})
    for n in dims:
        if n not in ranges:
            errs.append(f"output '{n}' has a dimension but no range")
    if errs:
        raise RuntimeError("invalid domain: " + "; ".join(errs))


def _validate_deliverable(dom_id, dom):
    """Enforce the deliverable contract: abort if a new domain omits a section; warn for older domains in DEUDA_ENTREGABLE."""
    e = dom.get("entregable")
    if e is None:
        if dom_id in DELIVERABLE_DEBT:
            print(f"   ⚠️ domain '{dom_id}' has outstanding work: missing 'entregable' (backfill)")
            return
        raise RuntimeError(f"domain '{dom_id}' missing 'entregable' (deliverable contract)")
    for k in ("titulo", "esquema", "materiales", "precios", "exclusiones"):
        if k not in e:
            raise RuntimeError(f"{dom_id}: deliverable missing '{k}'")
    if e["materiales"] is None and not e.get("porque_sin_materiales"):
        raise RuntimeError(f"{dom_id}: materiales=None without justification")
    if not e["exclusiones"]:
        raise RuntimeError(f"{dom_id}: empty exclusions")
    inp = dict(dom["demo_inputs"])
    Q = {o["name"]: o["value"] for o in dom["calcular"](inp)}
    ent = build_deliverable(dom_id, dom, inp, Q)  # KeyError si un item no tiene precio
    for s in SECCIONES_DELIVERABLE:
        b = ent["secciones"][s]
        if not (b.get("filas") or b.get("texto") or b.get("items")):
            raise RuntimeError(f"{dom_id}: empty section '{s}'")
    items = {m[0] for m in e["materiales"](inp, Q)} if e["materiales"] else set()
    precios = {p[0] for p in e["precios"]}
    if not items <= precios:
        raise RuntimeError(f"{dom_id}: items without prices: {items - precios}")
    corr = dom.get("correccion", {})
    name = corr.get("input", "").removeprefix("in_")
    if name in inp:
        inp2 = dict(inp)
        inp2[name] = corr.get("valor")
        Q2 = {o["name"]: o["value"] for o in dom["calcular"](inp2)}
        if e["esquema"](inp2, Q2) == e["esquema"](inp, Q):
            raise RuntimeError(f"{dom_id}: schematic does not depend on the case (hardcoded)")
    total = sum(f[-1] for f in ent["secciones"]["presupuesto"]["filas"])
    if abs(total - ent["presupuesto_total"]) >= 0.01:
        raise RuntimeError(f"{dom_id}: presupuesto_total ≠ sum of rows")
    for render in (render_console, render_latex):
        txt = render(ent)
        for s in SECCIONES_DELIVERABLE:
            if SECTION_TITLES[s] not in txt:
                raise RuntimeError(f"{dom_id}: {render.__name__} omits '{s}'")


def _eval_evidence(ev, dom, inputs, Q, ent):
    """Evaluate one requirement evidence item and return a dictionary with ok, seccion and detalle."""
    t = ev["tipo"]
    S = ent["secciones"]
    if t == "salida":
        k = ev["name"]
        if k not in Q or Q[k] is None:
            return {"ok": False, "seccion": "calculo", "detalle": f"salida '{k}' ausente"}
        return {"ok": True, "seccion": "calculo", "detalle": f"{k}={Q[k]}"}
    if t == "input":
        k = ev["name"]
        if inputs.get(k) in (None, ""):
            return {"ok": False, "seccion": "especificaciones", "detalle": f"input '{k}' no provisto"}
        return {"ok": True, "seccion": "especificaciones", "detalle": f"{k}={inputs[k]}"}
    if t == "material":
        item = ev["item"]
        rows = [f for f in S["materiales"]["filas"] if f[0] == item and f[1] > 0]
        if not rows:
            return {"ok": False, "seccion": "materiales", "detalle": f"BOM sin ítem '{item}'"}
        if "cant_min" in ev and rows[0][1] < ev["cant_min"]:
            return {"ok": False, "seccion": "materiales", "detalle": f"cant {rows[0][1]} < {ev['cant_min']}"}
        return {"ok": True, "seccion": "materiales", "detalle": f"{item} x{rows[0][1]}"}
    if t == "esquema":
        txt = S["esquema"]["texto"]
        m = re.search(ev["regex"], txt, re.IGNORECASE)
        return {"ok": bool(m), "seccion": "esquema",
                "detalle": f"regex /{ev['regex']}/ " + ("OK" if m else "no encontrada")}
    if t == "seccion":
        b = S.get(ev["name"])
        ok = bool(b and (b.get("filas") or b.get("texto") or b.get("items")))
        return {"ok": ok, "seccion": ev["name"], "detalle": "presente" if ok else "vacía/ausente"}
    if t == "derivacion":
        k = ev["salida"]
        declarados = {i["name"] for i in dom["inputs"]}
        if ev.get("no_input") and k in declarados:
            return {"ok": False, "seccion": "calculo", "detalle": f"'{k}' sigue siendo input (debía derivarse)"}
        if k not in Q:
            return {"ok": False, "seccion": "calculo", "detalle": f"'{k}' no es salida"}
        return {"ok": True, "seccion": "calculo", "detalle": f"{k}={Q[k]} derivada"}
    if t == "precio":
        malos = [p for p in ent["precios_usados"] if "demo" in str(p[3]).lower()]
        return {"ok": not malos, "seccion": "presupuesto",
                "detalle": ("precios demo detectados: " + ", ".join(p[0] for p in malos))
                if malos else f"{len(ent['precios_usados'])} precios no-demo"}
    raise RuntimeError(f"unknown evidence type: {t}")


def _validate_coverage(dom, inputs, Q, ent):
    """Evaluate all requirements and return rows with id, texto, estado and detalles."""
    matrix = []
    for r in dom.get("requerimientos", []):
        evs = [dict(ev, **_eval_evidence(ev, dom, inputs, Q, ent)) for ev in r["satisface_con"]]
        n_ok = sum(e["ok"] for e in evs)
        state = "cubierto" if n_ok == len(evs) else ("parcial" if n_ok > 0 else "no_cubierto")
        matrix.append({"id": r["id"], "texto": r["texto"], "estado": state,
                       "detalles": [f"{'OK' if e['ok'] else 'FALTA'}: {e['detalle']}" for e in evs]})
    return matrix


def _validate_requirements(dom_id, dom):
    """Statically validate requirement structure and references without evaluating them."""
    reqs = dom.get("requerimientos")
    if reqs is None:
        if dom_id in DELIVERABLE_DEBT:
            return
        raise RuntimeError(f"domain '{dom_id}' missing 'requerimientos' (completeness contract)")
    if not reqs:
        raise RuntimeError(f"domain '{dom_id}': empty requirements")
    declarados = {i["name"] for i in dom["inputs"]}
    dims = set(dom["dimensiones"])
    precios = {p[0] for p in dom["entregable"]["precios"]}
    for r in reqs:
        for field in ("id", "texto", "satisface_con"):
            if field not in r:
                raise RuntimeError(f"{dom_id}: requirement missing '{field}'")
        if not r["satisface_con"]:
            raise RuntimeError(f"{dom_id}: requirement {r.get('id')} has no evidence")
        for ev in r["satisface_con"]:
            t = ev["tipo"]
            if t == "salida" and ev.get("name") not in dims:
                raise RuntimeError(f"{dom_id}: evidence output '{ev.get('name')}' is not an output")
            if t == "input" and ev.get("name") not in declarados:
                raise RuntimeError(f"{dom_id}: evidence input '{ev.get('name')}' is undeclared")
            if t == "material" and ev.get("item") not in precios:
                raise RuntimeError(f"{dom_id}: evidence material '{ev.get('item')}' has no price")


def _run_tests(domain, dom_id=None):
    """Validate the calculation, deliverable and requirement specification, then run golden tests."""
    _validate_domain(domain)
    if dom_id is not None:
        _validate_deliverable(dom_id, domain)
        _validate_requirements(dom_id, domain)
        if domain.get("requerimientos"):
            inp = dict(domain["demo_inputs"])
            Q = {o["name"]: o["value"] for o in domain["calcular"](inp)}
            ent = build_deliverable(dom_id, domain, inp, Q)
            matrix = _validate_coverage(domain, inp, Q, ent)
            failures = [m["id"] for m in matrix if m["estado"] != "cubierto"]
            if failures:
                raise RuntimeError(f"{dom_id}: requirements NOT covered: {failures}")
    tests = domain.get("tests", [])
    for i, (inputs, expected) in enumerate(tests):
        try:
            got = domain["calcular"](inputs)
        except Exception as e:
            raise RuntimeError(f"golden test {i} failed (exception): {e}")
        got_d = {q["name"]: q["value"] for q in got}
        for k, v in expected.items():
            if k not in got_d or abs(got_d[k] - v) > 0.01:
                raise RuntimeError(f"golden test {i} failed: {k} = {got_d.get(k)} vs {v}")
    print(f"   ✔ golden tests ({len(tests)}) passed")


def _expected_unit(domain, name):
    """Return an input's expected specification unit, or its output's canonical unit from dimensiones."""
    for i in domain["inputs"]:
        if i["name"] == name:
            return i.get("unit", "")
    return domain.get("dimensiones", {}).get(name, "")


def _convert_value(val, unit_actual, expected_unit):
    """Convert a value between parseable, commensurable Pint units; otherwise return it unchanged."""
    if not unit_actual or not expected_unit or unit_actual == expected_unit:
        return val
    n_a = _normalize_unit(unit_actual)
    n_e = _normalize_unit(expected_unit)
    if not n_a or not n_e:
        return val
    try:
        q = ureg.Quantity(val, n_a)
        return float(q.to(n_e).magnitude)
    except Exception:
        return val


def _execute_calculation(hcma, domain, fid=None):
    """Run the calculator or one formula and return (qs, verified, inputs_ok, derived_from, errs, missing). Read only declared inputs, preferring in_<name> over an existing output <name>, and record exact consumed versions for invalidation."""
    if fid is not None:
        spec = domain["formulas"].get(fid)
        fn = spec["fn"] if isinstance(spec, dict) else spec
        in_names = (spec["inputs"] if isinstance(spec, dict)
                    else domain.get("calc_inputs") or [i["name"] for i in domain["inputs"]])
    else:
        fn = domain["calcular"]
        in_names = domain.get("calc_inputs") or [i["name"] for i in domain["inputs"]]

    inputs = {}
    derived_from = {}
    missing = []
    inputs_ok = bool(in_names)
    for name in in_names:
        f = hcma.current("in_" + name)
        key = "in_" + name
        if f is None:
            f = hcma.current(name)
            key = name
        if f is None:
            missing.append(name)
            inputs_ok = False
            continue
        if not f["verified"] or f["stale"]:
            inputs_ok = False
        inputs[name] = _convert_value(f["value"], f.get("unit", ""), _expected_unit(domain, name))
        derived_from[key] = f["version"]
    if missing:
        return [], False, inputs_ok, derived_from, [], missing
    try:
        qs = fn(inputs)
    except Exception as e:
        return [], False, inputs_ok, derived_from, [f"fórmula falló: {e}"], []
    ok, errs = verify(qs, domain["ranges"], domain.get("dimensiones"), domain.get("allowlist"))
    verified = ok and inputs_ok and bool(qs)
    return qs, verified, inputs_ok, derived_from, errs, []


STATUS_VALID = {"ok", "needs_input", "needs_compute", "needs_lookup", "uncertain"}


def _normalize_output(out):
    """Validate and normalize the LLM JSON contract; malformed output degrades to uncertain instead of raising AttributeError or TypeError."""
    if not isinstance(out, dict):
        return {}
    if not isinstance(out.get("calc_request"), dict):
        out["calc_request"] = {}
    # A6: formula_id must be a hashable string, otherwise None.
    fid = out["calc_request"].get("formula_id")
    out["calc_request"]["formula_id"] = fid if isinstance(fid, str) else None
    for items in ("quantities", "missing_inputs", "assumptions"):
        if not isinstance(out.get(items), list):
            out[items] = []
        out[items] = [x for x in out[items] if isinstance(x, dict)]
    # A6: missing_inputs require a hashable string name.
    out["missing_inputs"] = [x for x in out["missing_inputs"] if isinstance(x.get("name"), str)]
    # B9: each quantity requires a string name and numeric, non-boolean value.
    out["quantities"] = [q for q in out["quantities"]
                         if isinstance(q.get("name"), str)
                         and isinstance(q.get("value"), (int, float))
                         and not isinstance(q.get("value"), bool)]
    st = out.get("status")
    out["status"] = st if isinstance(st, str) and st in STATUS_VALID else "uncertain"
    return out


def execute_step(domain, step, hcma, current_state, system=None):
    """Route a step by status using the domain's formulas and ranges. Return in_range or out_of_range for the range and dimension check; HCMA decides verification from provenance during write."""
    sys_prompt = system or specialist_system_prompt(domain)
    ctx = json.dumps(hcma.state(), ensure_ascii=False) if hcma.state() else "(vacío)"
    out = _normalize_output(parse_json(call_llm(f"Tarea: {step}\n\nEstado vigente (HCMA):\n{ctx}",
                                                MODEL, system=sys_prompt)))
    status = out.get("status", "uncertain")

    if status == "needs_input":
        return "user", {"faltan": out.get("missing_inputs", [])}

    if status == "needs_compute":
        fid = (out.get("calc_request") or {}).get("formula_id")
        if fid not in domain["formulas"]:
            return "user", {"faltan": [{"name": "formula_id",
                                        "question": f"unknown formula: {fid}"}]}
        # The LLM validates the formula; the deterministic pipeline produces every domain
        # output so cross-domain flow does not depend on the LLM choosing the right formula.
        qs, verified, inputs_ok, derived_from, errs, missing = _execute_calculation(hcma, domain)
        if missing:
            return "user", {"faltan": [{"name": m, "question": f"missing input: {m}"}
                                         for m in missing]}
        action = "in_range" if verified else "out_of_range"
        return action, {"quantities": qs,
                        "errores": errs or ([] if verified else ["inputs no verificados"]),
                        "fuente": "calculadora", "derived_from": derived_from}

    if status == "needs_lookup":
        # search_memory() already falls back to the model when web is unavailable; do not gate here.
        q = out.get("lookup_query") or step
        query = q if isinstance(q, str) else json.dumps(q, ensure_ascii=False)
        print(f"     ↳ status=needs_lookup → hybrid search: {query[:80]}")
        return "lookup", search_memory(query, current_state, hcma=hcma)

    if status == "uncertain":
        key = (domain["nombre"], hashlib.sha256(
            json.dumps(hcma.state(), sort_keys=True).encode()).hexdigest()[:12])
        if key in current_state.frontier_failed or current_state.frontier_calls >= current_state.frontier_budget:
            return "user", {"faltan": [{"name": "uncertain",
                                        "question": out.get("note") or "unresolved judgment"}]}
        current_state.frontier_calls += 1
        print("     ↳ status=uncertain → calling frontier model (Luna, one attempt per run)")
        try:
            luna = _normalize_output(parse_json(call_llm(
                f"Tarea difícil: {step}\n\nEstado (HCMA):\n{ctx}\n"
                f"El modelo base la marcó como uncertain. Respondé con el MISMO contrato JSON.",
                FRONTIER_MODEL, system=sys_prompt)))
        except Exception as e:
            print(f"     ⚠️ frontier model failed: {e} → returning to user")
            current_state.frontier_failed.add(key)
            return "user", {"faltan": [{"name": "uncertain",
                                        "question": out.get("note") or "unresolved judgment"}]}
        ls = luna.get("status", "uncertain")
        if ls == "ok":
            qs = luna.get("quantities", [])
            if not qs:
                return "out_of_range", {"quantities": [], "errores": ["sin cantidades"],
                                        "fuente": "frontera"}
            ok, errs = verify(qs, domain["ranges"], domain.get("dimensiones"), domain.get("allowlist"))
            return ("in_range" if ok else "out_of_range"), {"quantities": qs, "errores": errs,
                                                              "fuente": "frontera"}
        if ls == "needs_compute":
            fid = (luna.get("calc_request") or {}).get("formula_id")
            if fid in domain["formulas"]:
                # Read inputs from HCMA as the single source; run the full cross-domain pipeline.
                qs, verified, inputs_ok, derived_from, errs, missing = _execute_calculation(hcma, domain)
                if missing:
                    return "user", {"faltan": [{"name": m, "question": f"missing input: {m}"}
                                                 for m in missing]}
                return ("in_range" if verified else "out_of_range"), \
                       {"quantities": qs, "errores": errs, "fuente": "calculadora",
                        "derived_from": derived_from}
        current_state.frontier_failed.add(key)
        return "user", {"faltan": [{"name": "uncertain",
                                    "question": luna.get("note") or "unresolved judgment"}]}

    qs = out.get("quantities", [])
    if not qs:
        return "out_of_range", {"quantities": [], "errores": ["sin cantidades"],
                                "fuente": "especialista"}
    ok, errs = verify(qs, domain["ranges"], domain.get("dimensiones"), domain.get("allowlist"))
    return ("in_range" if ok else "out_of_range"), {"quantities": qs, "errores": errs,
                                                      "fuente": "especialista"}


def _norm_domain(s):
    import unicodedata
    s = unicodedata.normalize("NFKD", str(s)).encode("ascii", "ignore").decode()
    return re.sub(r"[^a-z0-9]+", " ", s.lower()).strip()


def _resolve_domain(dom_id, domains):
    """Return (key, spec) for a plan domain ID, or None if unresolved or ambiguous."""
    if not isinstance(dom_id, str):
        return None
    if dom_id in domains:
        return dom_id, domains[dom_id]
    n = _norm_domain(dom_id)
    matches = [(k, v) for k, v in domains.items()
               if _norm_domain(k) == n or (n and any(
                   n in _norm_domain(name)
                   for name in [v.get("nombre", ""), *(v.get("legacy_names") or [])]))]
    return matches[0] if len(matches) == 1 else None


def _preflight_domain(hcma, domain):
    """Request only inputs not already present in HCMA as earlier inputs or outputs."""
    faltantes = []
    for i in domain["inputs"]:
        name = i["name"]
        if hcma.current("in_" + name) is None and hcma.current(name) is None:
            faltantes.append(i)
    if faltantes:
        resp = ask_user(faltantes, domain["demo_inputs"], domain.get("demo_lookup"))
        _write_inputs(hcma, resp, domain)


def _handle_action(action, res, domain, hcma, current_state):
    if action == "in_range":
        write_result(hcma, res)  # HCMA decide verified por fuente
        _register_usage_skill(hcma, domain, res)  # refuerza el skill (uso con linaje)
        print(f"   ✔ [{domain['nombre']}] in range: {res.get('quantities')}")
    elif action == "out_of_range":
        # Write an unverified draft for traceability rather than all-or-nothing behavior (B3).
        for q in res.get("quantities", []):
            if isinstance(q, dict) and q.get("name"):
                hcma.write(q["name"], q.get("value"), unit=q.get("unit", ""),
                           source="especialista", verified=False,
                           meta={"errores": res.get("errores", [])})
        print(f"   ✗ [{domain['nombre']}] out of range / unverifiable: {res.get('errores')}")
    elif action == "lookup":
        facts = res.get("hechos", {}) or {}
        if not isinstance(facts, dict):
            facts = {}
        vigencia = res.get("vigencia", "drift_temporal")
        via = res.get("via", "modelo")
        sources = res.get("fuentes") or res.get("procedencia") or []
        for k, v in facts.items():
            hcma.write(k, v, source="busqueda", verified=False,
                       meta={"vigencia": vigencia, "fuente_tipo": res.get("fuente_tipo", "otro"),
                             "via": via, "fuentes": sources,
                             "procedencia": res.get("procedencia", []),
                             "conflicto": res.get("conflicto", False)})
        print(f"   🔎 [{domain['nombre']}] search [{vigencia}] via {via}: {facts}")
        if res.get("conflicto") is True:
            print("      ⚠️ CONFLICT between model and web → do not collapse")
        elif res.get("conflicto") is None:
            print("      ⚠️ comparison inconclusive")
    else:
        print(f"   ⚠️ unknown action: {action!r}")


def _apply_correction(hcma, domain):
    """Demonstrate version collapse at the end of a plan by correcting an input and checking stale-use=0. Report errors instead of relying on assertions removed by -O."""
    corr = domain.get("correccion")
    if not corr:
        return
    f_actual = hcma.current(corr["input"])
    if f_actual is not None and f_actual["value"] == corr["valor"]:
        return  # ya corregido
    key = domain["clave"]
    print("=" * 60)
    print(f"✏️  Engineer correction: {corr['input']} = {corr['valor']}.")
    name = corr["input"].replace("in_", "", 1)
    spec = next((i for i in domain["inputs"] if i["name"] == name), {})
    hcma.write(corr["input"], corr["valor"], unit=spec.get("unit", ""),
               source="ingeniero", verified=True)
    try:
        qs2, verified2, inputs_ok2, derived_from2, errs2, missing2 = _execute_calculation(hcma, domain)
    except Exception as e:
        print(f"⚠️ recalculation failed: {e}\n")
        return
    for q in qs2:
        hcma.write(q["name"], q["value"], unit=q.get("unit", ""), source="calculadora",
                   verified=verified2, meta={"inputs_verified": inputs_ok2},
                   derived_from=derived_from2)
    f = hcma.current(key)
    if f is None or not qs2:
        print(f"⚠️ no canonical result after correction (errs={errs2}, missing={missing2}).\n")
        return
    expected = next((q["value"] for q in qs2 if q["name"] == key), None)
    if expected is None:
        print(f"⚠️ '{key}' is not among recalculated outputs.\n")
        return
    if abs(f["value"] - expected) >= 1e-9:
        print(f"⚠️ ¡stale-use! {key}={f['value']} vs recalculated {expected}")
    else:
        print(f"🔎 '{key}' current = {f['value']} {f['unit']} "
              f"(version {f['version']}, source {f['fuente']})")
        print("✅ stale-use = 0: uses the corrected version.\n")


def _normalize_plan(plan, ids, max_pasos=5):
    """Normalize the LLM plan into dictionaries with string dominio/paso, deduplicating and enforcing a limit."""
    pasos = plan.get("pasos", []) if isinstance(plan, dict) else []
    out = []
    vistos = set()
    for p in pasos:
        if not isinstance(p, dict):
            continue
        dom, step = p.get("dominio"), p.get("paso")
        if not isinstance(dom, str) or not isinstance(step, str):
            continue
        if (dom, step) in vistos:
            continue
        vistos.add((dom, step))
        out.append({"dominio": dom, "paso": step})
        if len(out) >= max_pasos:
            break
    return out


def _execute_step_with_retry(domain, step, hcma, current_state, max_intentos=3):
    """Execute a step with retry after user input and failure isolation. Request only declared inputs; internal formula IDs or outputs fail the step."""
    declarados = {i["name"] for i in domain["inputs"]}
    for attempt in range(max_intentos):
        try:
            action, res = execute_step(domain, step, hcma, current_state)
        except Exception as e:
            print(f"   ⚠️ step failed (exception): {e}")
            return
        if action != "user":
            _handle_action(action, res, domain, hcma, current_state)
            return
        missing = [f for f in (res.get("faltan") or []) if f.get("name") in declarados]
        if not missing:
            print(f"   ⚠️ model requested undeclared/internal inputs → step failed: "
                  f"{[f.get('name') for f in (res.get('faltan') or [])]}")
            return
        resp = ask_user(missing, domain["demo_inputs"], domain.get("demo_lookup"))
        _write_inputs(hcma, resp, domain)
        print(f"   ↳ retry {attempt + 1} after requesting inputs")
    print(f"   ⚠️ step unresolved after {max_intentos} attempts")


def _recalculate_domain(hcma, domain):
    """Rerun the domain pipeline and write its outputs to propagate downstream changes."""
    qs, verified, inputs_ok, derived_from, _, _ = _execute_calculation(hcma, domain)
    for q in qs:
        hcma.write(q["name"], q["value"], unit=q.get("unit", ""), source="calculadora",
                   verified=verified, meta={"inputs_verified": inputs_ok},
                   derived_from=derived_from)
    return verified


def orchestrate(task, domains=None):
    """Run the full plan, dispatching each domain step by status and producing reports. Steps share one HCMA instance so one domain's outputs can feed the next through in_<name> -> <name> fallback."""
    domains = domains or DOMAINS
    for did, d in domains.items():
        _run_tests(d, did)
    memory_db = os.environ.get("ARQ_MEMORIA_DB")
    if memory_db:
        from sqlite_memory import HCMAMemorySQLite
        hcma = HCMAMemorySQLite(memory_db)
        print(f"🗄️  Memory persisted in SQLite: {memory_db}")
    else:
        hcma = HCMAMemory()
    state = HCMAState()
    print(f"🏗️  Task: {task}\n")

    ids = list(domains)
    plan = parse_json(call_llm(
        f"Tarea: {task}\n\nDominios disponibles (ids exactos): {json.dumps(ids, ensure_ascii=False)}",
        MODEL, system=PLAN_SYS))
    pasos = _normalize_plan(plan, ids) or [{"dominio": ids[0], "paso": task}]
    print(f"📋 Plan ({len(pasos)} steps):")
    for p in pasos:
        print(f"   - [{p.get('dominio')}] {p.get('paso')}")
    print()

    order = []
    for p in pasos:
        dom_id = p.get("dominio")
        resuelto = _resolve_domain(dom_id, domains)
        if resuelto is None:
            print(f"⚠️ unrecognized or ambiguous domain '{dom_id}' → skipped\n")
            continue
        dom_key, domain = resuelto
        step = p.get("paso") or task
        print(f"▶ [{domain['nombre']}] {step}")
        try:
            _preflight_domain(hcma, domain)
        except Exception as e:
            print(f"   ⚠️ preflight failed: {e}")
            continue
        state.frontier_calls = 0  # breaker de frontera por paso (B8)
        _execute_step_with_retry(domain, step, hcma, state)
        order.append(dom_key)
        print()

    # Demonstrate version collapse after executed domains, in plan order.
    for dom_key in order:
        _apply_correction(hcma, domains[dom_key])
    # Re-propagate downstream after corrections.
    for dom_key in order:
        _recalculate_domain(hcma, domains[dom_key])

    for dom_id, domain in domains.items():
        if domain.get("report") and hcma.current(domain["clave"]) is not None:
            domain["report"](hcma)

    print("=" * 60)
    print("📄 Final document (current HCMA state):")
    for k, v in sorted(hcma.state().items()):
        val = v["value"]
        if isinstance(val, (dict, list)):
            val = json.dumps(val, ensure_ascii=False)
        print(f"   {k}: {val} {v['unit']}  [{v['fuente']}]")
    pend = hcma.pending_unverified()
    if pend:
        print(f"\n⚠️  Unverified facts (noncanonical drafts): {list(pend)}")
    report_cost()
    return hcma


def run_task(task, domain=None):
    """Orchestrate all domains, or one domain when a specification is supplied."""
    if domain is None:
        return orchestrate(task, DOMAINS)
    dom_id = next((k for k, v in DOMAINS.items() if v is domain), next(iter(DOMAINS)))
    return orchestrate(task, {dom_id: domain})


_pmv._bind_proto(sys.modules[__name__])
_pr._bind_proto(sys.modules[__name__])

# ═══════════════════════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════════════════════
def main():
    domain_id = os.environ.get("ARQ_DOMINIO", "barra_dominadas")
    if domain_id in ("todos", "motor_completo"):
        task = ("Diseñar un motor eléctrico completo: (1) dimensionar potencia y corriente a partir "
                 "de par y velocidad, (2) diseñar el bobinado (sección del alambre, resistencia, peso) "
                 "y verificar el buje usando la corriente ya calculada.")
        return orchestrate(task, DOMAINS)
    domain = DOMAINS[domain_id]
    if domain_id == "motor_electrico":
        task = ("Dimensionar un motor eléctrico: calcular la potencia y la corriente necesarias "
                 "a partir del par y la velocidad nominales.")
    elif domain_id == "motor_bobinado":
        task = ("Diseñar el bobinado de un motor: calcular la sección del alambre de cobre, la "
                 "resistencia y el peso de la bobina, y verificar el buje (PV).")
    elif domain_id == "habitacion":
        task = ("Construir una habitación de 4 m × 4 m con puerta estándar de madera "
                 "(0.80 × 2.00 m), sobre terreno regular. Entregar: plano, cómputo de "
                 "mampostería, lista de materiales y presupuesto aproximado.")
    elif domain_id == "red_electrica":
        task = ("Calcular la instalación eléctrica de la habitación: alimentar el motor "
                 "diseñado, una lámpara LED de 100 W y un tomacorriente, con tecla de "
                 "encendido/apagado, puesta a tierra y protecciones. Determinar secciones de "
                 "cable, térmicas, diferencial, puesta a tierra y cañería.")
    else:
        task = ("Diseñar una viga para hacer ejercicio (dominadas/barra de tracción) para una "
                 "persona de 180 kg. Luz 2 m, apoyos simples, con factor de carga dinámica. "
                 "Entregar: comparativa de viga T vs doble T, material acero vs hormigón armado, "
                 "peso y estructura necesaria de cada opción, y presupuesto.")
    run_task(task, domain)


# Historical function names remain available.
_es_metadata = _is_metadata
_legacy_es_metadata = _es_metadata


if __name__ == "__main__":
    main()
