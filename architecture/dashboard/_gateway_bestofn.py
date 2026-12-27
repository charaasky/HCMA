# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Best-of-N para los carriles symbolic y lean (issue #278a) — plano NO confiable del gateway.

Vive FUERA del Monitor. Genera candidatos con el LLM y los valida en sandbox contra una conexión
READ-ONLY al store (reutilizando `best_of_n_verify` / `_verify_with_sandbox` de `_gateway_verifiers`),
respetando `verifier_config` activo, pin e isolation fail-closed, SIN escribir en facts. La promoción
canónica sigue yendo por staging → promote_batch del Monitor (I11 intacto).

Se extrajo de `_gateway_verifiers.py` para no exceder el presupuesto de LOC del TCB (audit_tcb).
"""
import json
import os
import re

from _gateway_verifiers import (  # noqa: E402
    _BEST_OF_N_ABORT,
    _BEST_OF_N_ABORT_LEAN,
    _best_of_n_config,
    _has_number,
    _llm_json,
    _looks_like_calculation,
    _synthetic_response,
    _verify_with_sandbox,
    best_of_n_calculation,
    best_of_n_verify,
)

# Salida del proponente simbólico: un dict símbolo→número (las claves son del set cerrado de
# símbolos; la LEY se inyecta por código, nunca la elige el LLM).
_SYMBOLIC_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "valores": {"type": "object", "additionalProperties": {"type": "number"}},
    },
    "required": ["valores"],
    "additionalProperties": False,
}

# Salida del proponente Lean: SOLO la prueba (el enunciado/contexto/nombre son confiables).
_LEAN_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "prueba": {"type": "string"},
    },
    "required": ["prueba"],
    "additionalProperties": False,
}

_SYMBOLIC_SYS = (
    "Sos un proponente de valores para una ley física CERRADA. Devolvé EXCLUSIVAMENTE un JSON "
    '(sin markdown) con la forma {"valores": {"<símbolo>": <número>, ...}}.\n'
    "Reglas:\n"
    "1. Usá EXACTAMENTE los valores numéricos explícitos de la consulta (no los cambies, no "
    "inventes otros).\n"
    "2. Los símbolos permitidos son: P, V, I, R, V1, V2, I1, I2, N1, N2, f, L, C.\n"
    '3. Si no podés extraer valores coherentes, respondé exactamente {"valores": {}}.'
)

_LEAN_SYS = (
    "Sos un probador de teoremas en Lean 4. Devolvé EXCLUSIVAMENTE un JSON (sin markdown) con "
    'la forma {"prueba": "<término o bloque by ...>"}.\n'
    "Reglas:\n"
    "1. La prueba es el ÚNICO campo que generás; el enunciado es CONFIABLE y NO lo modificás.\n"
    "2. NO uses sorry, admit, axiom ni native_decide (introducen axiomas no permitidos).\n"
    '3. Si no podés probarlo, respondé exactamente {"prueba": ""}.'
)

# Unidad/símbolo física (número+unidad, p.ej. '220V', '1A'; o símbolo=número, p.ej. 'V=220').
# La clase de una letra cubre P,V,I,R,A,W,f,L,C,H; las variantes multi-letra evitan ambigüedad.
_UNIT = (r"(?:volt(?:io)?s?|amp(?:erio)?s?|watt?s?|vatios?|hertz|hercio|hz|ohm|Ω|ω|henry|"
         r"farad(?:io)?s?|v1|v2|i1|i2|n1|n2|[pvirwaflch])")
_UNIT_RE = re.compile(r"\d+\s*" + _UNIT + r"\b|\b" + _UNIT + r"\s*[=:]\s*\d", re.I)

# Fuentes de las que JAMÁS sale un enunciado de teorema (entrada no confiable del agente/LLM).
_UNTRUSTED_THEOREM_SOURCES = ("chat:", "mcp:", "resp:", "forecast:")

# Verbo de pedido de prueba + nombre/clave del teorema (el enunciado sale del store, no del texto).
# Acepta 'demostrá el teorema X', 'probá teorema:X', 'prove theorem X', 'probá X'.
_PROOF_REQUEST_RE = re.compile(
    r"\b(?:demostr(?:ar|á|a)?|prob(?:ar|á|a)?|prove)\b"
    r"[\s:]+"
    r"(?:(?:el\s+)?(?:teorema|theorem)\s*:?\s*)?"
    r"([A-Za-z_][A-Za-z0-9_.:-]{0,127})",
    re.I)


def _looks_like_symbolic(query):
    """Detector SIMBÓLICO conservador: devuelve el nombre de la ley cerrada o None.

    Exige número explícito + palabra de ley. Bajo falso positivo: 'qué es la ley de ohm' (sin
    número), 'potencia de un motor' (sin símbolo de ley) no disparan."""
    q = (query or "").lower()
    if not _has_number(q):
        return None
    if "ohm" in q and _UNIT_RE.search(q):
        return "ohm"
    if "resonancia" in q and ("lc" in q or "inductancia" in q or "capacidad" in q
                              or "capacitancia" in q or "frecuencia" in q):
        return "resonancia_lc"
    if "transformador" in q:
        if any(s in q for s in ("espira", "vuelta", "primario", "secundario", "relación", "relacion")):
            return "transformador_tension"
        if _UNIT_RE.search(q):
            return "transformador_potencia"
        return None  # 'transformador' sin símbolos → ambigüedad → no dispara
    if ("potencia" in q or "watts" in q or "vatios" in q) and _UNIT_RE.search(q):
        return "potencia"
    return None


def _query_numbers(query):
    """Números explícitos del query (dígitos literales)."""
    return [float(x.replace(",", ".")) for x in re.findall(r"\d+(?:\.\d+)?", query or "")]


def _values_grounded(query, valores, tol=0.01):
    """Grounding de entradas: cada número explícito del query debe estar presente en `valores`
    (dentro de tolerancia relativa). Evita el candidato tramposo {P:1,V:1,I:1} que satisface P=V*I
    ignorando los datos del usuario."""
    vals = [float(v) for v in (valores or {}).values() if isinstance(v, (int, float))]
    if not vals:
        return False
    for n in _query_numbers(query):
        if not any(abs(v - n) <= max(1e-9, abs(n) * tol) for v in vals):
            return False
    return True


def _theorem_name(query):
    m = _PROOF_REQUEST_RE.search(query or "")
    if not m:
        return None
    return m.group(1).strip().rstrip(".,;:?!")


def _open_store():
    """Conexión read-only al store de memoria (None si no está configurado/alcanzable)."""
    import memory_context as MC
    if not MC.MEMORY_DB or not os.path.exists(MC.MEMORY_DB):
        return None
    from sqlite_memory import HCMAMemorySQLite
    return HCMAMemorySQLite(MC.MEMORY_DB, create_schema=False, read_only=True)


def _looks_like_theorem(query, mem):
    """Resuelve un teorema CONFIABLE desde el store read-only (Opción b, fail-closed).

    El query solo referencia el nombre/clave; el enunciado/nombre/contexto salen EXCLUSIVAMENTE de
    un hecho canónico bajo `fuente:teorema:*` (namespace reservado, no escribible por el agente) con
    `authority=1 ∧ verified=1 ∧ stale=0` y fuente NO en {chat,mcp,resp,forecast}. Sin ese hecho →
    None (el LLM jamás auto-abastece el enunciado)."""
    name = _theorem_name(query)
    if not name:
        return None
    for key in ("fuente:teorema:" + name, "teorema:" + name):
        f = mem.current(key)
        if f is None:
            continue
        if not (f.get("authority") and f.get("verified") and not f.get("stale")):
            continue
        src = f.get("fuente") or ""
        if any(src.startswith(u) for u in _UNTRUSTED_THEOREM_SOURCES):
            continue
        val = f.get("value")
        if not isinstance(val, dict) or not str(val.get("enunciado") or "").strip():
            continue
        return {"enunciado": str(val["enunciado"]).strip(),
                "nombre": str(val.get("nombre") or name).strip(),
                "contexto": str(val.get("contexto") or "").strip()}
    return None


def _generate_symbolic_candidates(query, model, law, n):
    """Genera hasta `n` conjuntos de `valores` (símbolo→número) para la ley cerrada `law`."""
    out, seen = [], set()
    user = "Ley: %s\nConsulta: %s" % (law, query)
    for i in range(n):
        temperature = min(0.7, round(0.0 + i * 0.25, 2))
        try:
            spec = _llm_json(_SYMBOLIC_SYS, user, model, "hcmasym", _SYMBOLIC_JSON_SCHEMA,
                             temperature=temperature)
        except Exception:
            spec = None
        if not isinstance(spec, dict):
            continue
        valores = spec.get("valores")
        if not isinstance(valores, dict) or not valores:
            continue
        key = json.dumps(valores, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append(valores)
    return out


def _generate_lean_candidates(query, model, enunciado, nombre, contexto, n):
    """Genera hasta `n` pruebas (solo `prueba`) para un enunciado CONFIABLE dado."""
    out, seen = [], set()
    user = "Enunciado (CONFIABLE): %s\nNombre: %s\nContexto: %s\nConsulta: %s" % (
        enunciado, nombre, contexto or "(vacío)", query)
    for i in range(n):
        temperature = min(0.7, round(0.0 + i * 0.25, 2))
        try:
            spec = _llm_json(_LEAN_SYS, user, model, "hcmalean", _LEAN_JSON_SCHEMA,
                             temperature=temperature)
        except Exception:
            spec = None
        if not isinstance(spec, dict):
            continue
        prueba = str(spec.get("prueba") or "").strip()
        if not prueba:
            continue
        if prueba in seen:
            continue
        seen.add(prueba)
        out.append(prueba)
    return out


def _symbolic_verify(query, ev, mem):
    """Grounding de entradas + verificación simbólica en sandbox (read-only)."""
    valores = (ev.get("value") or {}).get("valores") or {}
    if not _values_grounded(query, valores):
        return {"ok": False, "why": "symbolic_not_grounded"}
    return _verify_with_sandbox("verifier:symbolic", ev, mem)


def best_of_n_symbolic(query, model, mem=None):
    """Best-of-N (carril symbolic): valores coherentes para una ley física cerrada (read-only)."""
    n, timeout = _best_of_n_config()
    if n <= 0:
        return {"ok": False, "why": "best_of_n_disabled", "abort": False}
    law = _looks_like_symbolic(query)
    if law is None:
        return {"ok": False, "why": "not_symbolic", "abort": False}
    close_after = False
    if mem is None:
        mem = _open_store()
        if mem is None:
            return {"ok": False, "why": "best_of_n_no_store", "abort": False}
        close_after = True
    try:
        config = mem.active_verifier("verifier:symbolic")
        if config is None:
            return {"ok": False, "why": "verifier_not_active", "abort": True}
        if config.get("isolation") == "reject":
            return {"ok": False, "why": "verifier_isolation_reject", "abort": True}
        candidates = _generate_symbolic_candidates(query, model, law, n)
        if not candidates:
            return {"ok": False, "why": "best_of_n_no_candidates", "abort": False}
        ev_views = [{"fuente": "verifier:symbolic",
                     "value": {"ecuacion": law, "valores": c}} for c in candidates]
        res = best_of_n_verify(ev_views, lambda ev: _symbolic_verify(query, ev, mem),
                               n=n, timeout=timeout)
        if not res.get("ok"):
            return res
        res["candidate"] = candidates[res["intentos"] - 1]
        res["ley"] = law
        return res
    finally:
        if close_after:
            mem.close()


def best_of_n_lean(query, model, mem=None):
    """Best-of-N (carril lean): pruebas para un teorema CONFIABLE (enunciado del store, read-only)."""
    n, timeout = _best_of_n_config()
    if n <= 0:
        return {"ok": False, "why": "best_of_n_disabled", "abort": False}
    if _theorem_name(query) is None:
        # fast-fail: sin verbo de pedido de prueba no hay teorema; no abrir el store.
        return {"ok": False, "why": "no_trusted_theorem", "abort": False}
    close_after = False
    if mem is None:
        mem = _open_store()
        if mem is None:
            return {"ok": False, "why": "best_of_n_no_store", "abort": False}
        close_after = True
    try:
        teo = _looks_like_theorem(query, mem)
        if teo is None:
            return {"ok": False, "why": "no_trusted_theorem", "abort": False}
        config = mem.active_verifier("verifier:lean")
        if config is None:
            return {"ok": False, "why": "verifier_not_active", "abort": True}
        if config.get("isolation") == "reject":
            return {"ok": False, "why": "verifier_isolation_reject", "abort": True}
        pruebas = _generate_lean_candidates(query, model, teo["enunciado"], teo["nombre"],
                                             teo["contexto"], n)
        if not pruebas:
            return {"ok": False, "why": "best_of_n_no_candidates", "abort": False}
        ev_views = [{"fuente": "verifier:lean",
                     "value": {"enunciado": teo["enunciado"], "prueba": p,
                               "nombre": teo["nombre"], "contexto": teo["contexto"]}}
                    for p in pruebas]
        res = best_of_n_verify(ev_views,
                               lambda ev: _verify_with_sandbox("verifier:lean", ev, mem),
                               n=n, timeout=timeout, abort_set=_BEST_OF_N_ABORT_LEAN)
        if not res.get("ok"):
            return res
        res["candidate"] = pruebas[res["intentos"] - 1]
        res["teorema"] = teo
        return res
    finally:
        if close_after:
            mem.close()


def best_of_n(query, model, body=None, user="", alcance="privado", mem=None):
    """Router Best-of-N: calculator → symbolic → lean (orden creciente de costo).

    Si la lane elegida ABORTA por gobernanza/entorno → propaga el abort (NO salta a otra lane)."""
    if _looks_like_calculation(query):
        return best_of_n_calculation(query, model, user=user, alcance=alcance, mem=mem)
    if _looks_like_symbolic(query) is not None:
        return best_of_n_symbolic(query, model, mem=mem)
    return best_of_n_lean(query, model, mem=mem)


def render_bestofn_winner(model, won):
    """Renderiza un ganador symbolic/lean de Best-of-N como completion sintético READ-ONLY.

    Cero escrituras a SQLite y `persisted: False` explícito (la promoción canónica iría después por
    staging → promote_batch). Devuelve None para un ganador calculator (ese carril ya lo persiste
    `resolve_calculation` en el router de cálculo, no acá)."""
    fuente = won.get("fuente")
    if fuente == "verifier:symbolic":
        ley = won.get("ley") or "?"
        valores = won.get("candidate") or {}
        content = ("Verificación simbólica (ley '%s'): valores coherentes.\nvalores = %s"
                   % (ley, json.dumps(valores, ensure_ascii=False, default=str)))
        meta = {"lane": "symbolic", "verifier": fuente, "persisted": False,
                "attempts": won.get("intentos"), "ley": ley, "valores": valores,
                "proof_digest": won.get("proof_digest")}
    elif fuente == "verifier:lean":
        teo = won.get("teorema") or {}
        content = ("Teorema '%s' demostrado en Lean 4.\nenunciado: %s\nprueba: %s"
                   % (teo.get("nombre") or "?", teo.get("enunciado") or "?",
                      won.get("candidate") or ""))
        meta = {"lane": "lean", "verifier": fuente, "persisted": False,
                "attempts": won.get("intentos"), "nombre": teo.get("nombre"),
                "enunciado": teo.get("enunciado"), "prueba": won.get("candidate"),
                "proof_digest": won.get("proof_digest")}
    else:
        return None
    resp = _synthetic_response(model, content)
    resp["origen"] = "verificador"
    resp["llm_llamado"] = False
    resp["hcma_bestofn"] = meta
    resp["procedencia"] = "bestofn_%s" % meta["lane"]
    return resp
