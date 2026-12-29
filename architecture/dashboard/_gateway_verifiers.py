# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Deterministic verifiers (letter count, bwrap calculator, declarative skills) and fact extractor.

Extracted from llm_gateway.py; provider and monitor hooks resolve through `_gw()` so test
monkeypatches on `llm_gateway` intercept every call identically.
"""
import hashlib
import json
import os
import re
import sys
import time
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import llm_config  # noqa: E402
from _gateway_transport import (  # noqa: E402
    GatewayError,
    _from_anthropic,
    _from_google,
    _from_openai,
    _is_anthropic,
    _is_google,
)

_GW_MOD = None


def _bind_gateway(mod):
    global _GW_MOD
    _GW_MOD = mod


def _gw():
    return _GW_MOD or sys.modules.get("llm_gateway") or sys.modules[__name__]



def _looks_like_letter_count(query):
    """Heurística barata: ¿el pedido pide CONTAR letras/caracteres de una palabra? (determinista,
    sin LLM: el LLM alucina el conteo de letras, p.ej. 'strawberry' → 2 en vez de 3).

    Solo filtramos el verbo de conteo: el resolver falla cerrado con 'no_extraible', así que no
    exijas 'letra'/'letter' acá ('¿cuántas r hay en strawberry?' no los trae y caía al LLM)."""
    q = (query or "").lower()
    return ("cuántas" in q or "cuantas" in q or "cuántos" in q or "cuantos" in q
            or "how many" in q or "count" in q or "contar" in q)


def resolve_letter_count(query):
    """Contador DETERMINISTA de letras (sin LLM, sin alucinación).

    '¿Cuántas letras 'r' hay en 'strawberry'?' → n=3. Soporta también 'how many r's in strawberry'.
    Devuelve {ok, n, letra, palabra, texto} o {ok:False, razon} (fail-closed: si no extrae, cae a advisory)."""
    import re as _re
    q = query or ""
    letra = None
    word = None
    # forma con comillas: la letra (1 char) y la palabra (>=2 chars)
    for tok in _re.findall(r"['\"\u201c\u201d]([^'\"\u201c\u201d]+?)['\"\u201c\u201d]", q):
        t = tok.strip()
        if not t:
            continue
        if letra is None and len(t) == 1 and t.isalpha():
            letra = t.lower()
        elif word is None and len(t) >= 2 and t.isalpha():
            word = t
    # forma sin comillas: "how many r's in strawberry" / "cuántas r hay en strawberry"
    if letra is None or word is None:
        m = _re.search(
            r"(?:how\s+many|cu[aá]nt[oa]s?|count\s+the|contar)\s+['\"]?([a-záéíóúñ])['\"]?(?:'s)?\s+"
            r"(?:are\s+(?:there\s+)?|hay\s+|en\s+|in\s+|letters?\s+in\s+|letras?\s+(?:hay\s+)?en\s+)+['\"]?([a-záéíóúñ]{2,})['\"]?",
            q, _re.IGNORECASE)
        if m:
            letra = letra or m.group(1).lower()
            word = word or m.group(2)
    # "cuántas r tiene strawberry" / "how many r has strawberry"
    if letra is None or word is None:
        m2 = _re.search(
            r"(?:cu[aá]nt[oa]s?|how\s+many)\s+['\"]?([a-záéíóúñ])['\"]?(?:'s)?\s+"
            r"(?:tiene\s+|tienen\s+|has\s+)+['\"]?([a-záéíóúñ]{2,})['\"]?",
            q, _re.IGNORECASE)
        if m2:
            letra = letra or m2.group(1).lower()
            word = word or m2.group(2)
    if letra is None or word is None:
        return {"ok": False, "razon": "no_extraible"}
    n = word.lower().count(letra)
    en = bool(_re.search(r"how\s+many|count\s+the", q, _re.IGNORECASE))
    if en:
        text = f"The word '{word}' has {n} '{letra}' letter{'s' if n != 1 else ''}."
    else:
        text = f"The word '{word}' has {n} '{letra}' letter{'s' if n != 1 else ''}."
    return {"ok": True, "n": n, "letra": letra, "palabra": word, "texto": text}


# ── Verificación híbrida (paper 1: "SLM propone + script determinista valida") ──────────────
# Tras el forward del LLM, verificadores NO-LLM chequean la respuesta contra una ground truth
# determinista (conteo, cálculo, skill, memoria, herramienta, web). 'ok' => llm_verificado_mec;
# 'fallo' => reintento con feedback (SIN el valor esperado); agotado => NO se entrega la candidata.

VERIFICADORES = []


def _register_verifier(fn):
    VERIFICADORES.append(fn)
    return fn


def _count_verifier(q, content):
    """Verifica si el content contradice el conteo determinista de letras (si aplica).

    Es una red de seguridad para el caso en que la heurística pre-LLM no cortocircuitó (falso
    negativo), pero el resolver SÍ puede extraer y computar la cuenta correcta."""
    try:
        cnt = resolve_letter_count(q)
    except Exception:
        return None
    if not cnt.get("ok"):
        return None
    numeros = [int(x) for x in re.findall(r"\b\d+\b", content or "")]
    if not numeros:
        return None  # no menciona número: no hay contradicción verificable
    if cnt["n"] not in numeros:
        return "fallo"
    return "ok"


_register_verifier(_count_verifier)


def _verify_response(q, content):
    """Corre TODOS los verificadores no-LLM. Devuelve 'ok' | 'fallo' | None."""
    result = None
    for fn in VERIFICADORES:
        try:
            r = fn(q, content)
        except Exception:
            r = None
        if r == "fallo":
            return "fallo"
        if r == "ok":
            result = "ok"
    return result


def _forward_llm(base, key, provider, body, model):
    """Forward del LLM (sin verificación)."""
    if _is_google(base, provider):
        return _from_google(_gw()._forward_google(base, key, body), model)
    if _is_anthropic(base, provider):
        return _from_anthropic(_gw()._forward_anthropic(base, key, body), model)
    return _from_openai(_gw()._forward_openai(base, key, body), model)


def _llm_with_verification(base, key, provider, body, model, q, n_max=2):
    """Forward + verificación con reintentos. Devuelve (resp, veredicto, intentos).

    veredicto: 'ok' (verificado mec), 'fallo' (agotado sin verificar), None (sin verificador aplicable)."""
    intentos = 0
    messages = list(body.get("messages") or [])
    while True:
        _body = dict(body)
        _body["messages"] = messages
        resp = _gw()._forward_llm(base, key, provider, _body, model)
        intentos += 1
        content = ((resp.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
        veredicto = _verify_response(q, content)
        if veredicto != "fallo":
            return resp, veredicto, intentos
        if intentos >= n_max:
            return resp, "fallo", intentos
        # feedback pasa/falla SIN el valor esperado (no se filtra el "3")
        messages = messages + [{"role": "user", "content":
                                "Your previous response did not pass deterministic verification. Review it and respond again."}]


_CALCULATION_HINTS = ("calcula", "calcular", "cuanto", "cuánto", "distancia", "energia", "energía",
                   "velocidad", "choque", "encuentro", "pesa", "peso", "masa", "tiempo", "fuerza",
                   "km/h", "m/s", "kg", "joule", "watt", "volt", "amper", "potencia", "impacto",
                   "aceleracion", "aceleración", "volumen", "area", "área", "perimetro", "perímetro")

_ARIT_VERBOS = ("mas", "más", "menos", "suma", "sumar", "sumado", "sumale",
                "resta", "restar", "restado", "restale",
                "multiplica", "multiplicar", "multiplicado",
                "divide", "dividir", "dividido", "elevado", "elevar")

# Números escritos con palabras (ES/EN): el descomponedor LLM los entiende ("veintiuno" = 21), pero
# la heurística exigía un dígito literal. Cubre los comunes; otros idiomas los resuelve el LLM.
_NUMBER_WORDS = {
    # ES
    "cero": 0, "uno": 1, "una": 1, "dos": 2, "tres": 3, "cuatro": 4, "cinco": 5,
    "seis": 6, "siete": 7, "ocho": 8, "nueve": 9, "diez": 10, "once": 11, "doce": 12,
    "trece": 13, "catorce": 14, "quince": 15, "dieciseis": 16, "dieciséis": 16,
    "diecisiete": 17, "dieciocho": 18, "diecinueve": 19, "veinte": 20,
    "veintiuno": 21, "veintiun": 21, "veintidos": 22, "veintidós": 22,
    "veintitres": 23, "veintitrés": 23, "veinticuatro": 24, "veinticinco": 25,
    "veintiseis": 26, "veintiséis": 26, "veintisiete": 27, "veintiocho": 28,
    "veintinueve": 29, "treinta": 30, "cuarenta": 40, "cincuenta": 50, "sesenta": 60,
    "setenta": 70, "ochenta": 80, "noventa": 90, "cien": 100, "ciento": 100,
    "doscientos": 200, "trescientos": 300, "cuatrocientos": 400, "quinientos": 500,
    "seiscientos": 600, "setecientos": 700, "ochocientos": 800, "novecientos": 900,
    "mil": 1000, "millon": 1000000, "millón": 1000000,
    # EN
    "zero": 0, "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6,
    "seven": 7, "eight": 8, "nine": 9, "ten": 10, "eleven": 11, "twelve": 12,
    "thirteen": 13, "fourteen": 14, "fifteen": 15, "sixteen": 16, "seventeen": 17,
    "eighteen": 18, "nineteen": 19, "twenty": 20, "thirty": 30, "forty": 40,
    "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90,
    "hundred": 100, "thousand": 1000, "million": 1000000, "billion": 1000000000,
}
_NUM_PALABRAS = _NUMBER_WORDS  # Historical alias.
_legacy_NUM_PALABRAS = _NUM_PALABRAS


def _has_number(q):
    """¿El texto lleva un número (dígito literal o palabra numérica ES/EN)? Cubre 'veintiuno', 'dos'…"""
    if re.search(r"\d", q):
        return True
    toks = set(re.findall(r"[a-záéíóúüñ]+", q))
    return any(t in _NUMBER_WORDS for t in toks)


def _number(text):
    """Parsea un número: dígito ('25', '3.5') o palabra numérica ES/EN ('cinco' -> 5, 'veinticinco' -> 25).

    Devuelve float o None. Multi-palabra ('veinte y cinco') -> None: lo resuelve el descomponedor."""
    s = (text or "").strip().lower().replace(",", ".")
    if not s:
        return None
    try:
        return float(s)
    except ValueError:
        pass
    return _NUMBER_WORDS.get(s)


def _looks_like_calculation(query):
    """Cheap heuristic: does the query look numeric? Avoids calling the decomposition LLM on every
    message. A false positive only costs one decomposer call (it answers `es_calculo=false`); a false
    negative drops the deterministic calculator, so we bias toward detecting arithmetic."""
    q = (query or "").lower()
    if not _has_number(q):
        return False
    if any(p in q for p in _CALCULATION_HINTS):
        return True
    # aritmética explícita: operador aritmético (sin '-' suelto: es guion en 'T-800' / 'anti-replay')
    if re.search(r"[+*/=×÷^]|\d\s*-\s*\d", q):
        return True
    # verbo aritmético + número ("menos 25", "mas 3", "sumado a veintiuno")
    if any(v in q for v in _ARIT_VERBOS):
        return True
    return False


def _looks_like_code(text):
    """Señales DETERMINISTAS de código (dictamen Fable, benchmark adversarial): word boundaries +
    contexto de llamada, SIN regla de llaves (que bloquea LaTeX/set/JSON = el caso de uso principal
    de la calculadora). Fail-safe: el falso positivo (fórmula que no se autocalcula) es seguro; el
    falso negativo (script que llega al descomponedor) es el peligro. El código ofuscado sin
    ninguna señal se acepta como limitación (no se persigue con keywords)."""
    t = text or ""
    tl = t.lstrip()
    if "```" in t or "~~~" in t or tl.startswith("#!"):
        return True
    # keywords con límite de palabra (evita 'excepto', 'CIF ', 'importante', 'Country:')
    if re.search(r"\b(def|class|import|return|self|async|await|yield|elif|except)\b", t, re.I):
        return True
    if re.search(r"\bfrom\s+\w+\s+import\b", t, re.I):
        return True
    # llamadas con '(' (acepta 'print (' y 'print(')
    if re.search(r"\b(print|range|len|exec|eval)\s*\(", t, re.I):
        return True
    # lambda como función (lambda x: / lambda:), no 'lambda = 500 nm'
    if re.search(r"\blambda\s*\w*\s*:", t, re.I):
        return True
    # control: if(/if: , for( , for x in , while(/while: , try: , else:
    if re.search(r"\bif\s*[:(]|\bfor\s*\(|\bfor\s+\w+\s+in\b|\bwhile\s*[:(]|\btry\s*:|\belse\s*:", t, re.I):
        return True
    # SQL
    if re.search(r"\b(select|update|insert|delete|drop|create|where)\b", t, re.I):
        return True
    # JS
    if re.search(r"=>|\b(const|let|var|function)\b|\.(log|map|filter|join|forEach)\s*\(", t, re.I):
        return True
    # Lisp
    if re.search(r"\((define|lambda|letrec|let)\b", t, re.I):
        return True
    return False


def _synthetic_response(model, content):
    """Locally built OpenAI-compatible response (without calling the provider)."""
    return {
        "id": "chatcmpl-hcma-" + uuid.uuid4().hex[:24],
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "message": {"role": "assistant", "content": content},
                     "finish_reason": "stop"}],
        "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
    }


def _write_monitor(op):
    """Sends ONE op to the monitor (governance socket, single writer). Returns {ok, ...}."""
    import socket
    import monitor_ipc as IPC
    sock = os.environ.get("HCMA_MONITOR_SOCK", "/run/hcma/gobernanza.sock")
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(10.0)
    try:
        s.connect(sock)
    except OSError as e:
        return {"ok": False, "error": f"cannot connect to {sock}: {e}"}
    try:
        cli = IPC.MonitorClient(sock=s)
        return cli.request(op)
    finally:
        s.close()


_CALC_SYS = (
    "Sos un descomponedor de problemas de cálculo a JSON. Devolvé EXCLUSIVAMENTE un JSON "
    "(sin markdown) con esta forma:\n"
    '{"es_calculo": true|false, "inputs": {"nombre": valor_numérico, ...}, '
    '"formulas": [{"name": "...", "expr": "expresión", "unit": "..."}]}\n\n'
    "Reglas:\n"
    "1. Convertí TODO a unidades SI (km/h→m/s, km→m, g→kg, cm→m, minutos→s) y poné el valor "
    "ya convertido en `inputs`.\n"
    "2. `expr` usa SOLO: números, + - * / **, paréntesis, y nombres de `inputs` o de fórmulas "
    "anteriores. NADA de funciones (sin sqrt/pow/sin), sin comas, sin unidades dentro de la expr.\n"
    "3. Ordená las fórmulas para que cada una use solo lo ya definido.\n"
    "4. Si la consulta NO es un problema de cálculo, devolvé exactamente {\"es_calculo\": false}.\n"
    "5. Redondeá los inputs a 4 decimales.\n"
    "6. Si el resultado es adimensional (sin unidad), `unit` es la cadena vacía \"\" (nunca un número como 1, ni 'adimensional' ni '-')."
)

# Esquema JSON de la salida del descomponedor (estructurada, no ejecutada). Se usa en
# `response_format` (json_schema / llguidance) para que el LLM emita JSON válido sin decidir
# en chat libre. Las claves de `inputs` son arbitrarias, así que se permite `additionalProperties`.
_CALC_JSON_SCHEMA = {
    "type": "object",
    "properties": {
        "es_calculo": {"type": "boolean"},
        "inputs": {"type": "object", "additionalProperties": True},
        "formulas": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "name": {"type": "string"},
                    "expr": {"type": "string"},
                    "unit": {"type": "string"},
                },
                "required": ["name", "expr"],
                "additionalProperties": True,
            },
        },
    },
    "required": ["es_calculo", "formulas"],
    "additionalProperties": True,
}


def _llm_json(sys_prompt, query, model, schema_name, schema, temperature=0.0):
    """Una llamada LLM para salida JSON estructurada (provider-agnostic). Devuelve dict o None.

    La salida viaja como `response_format` (json_schema para llama-server, json_object por defecto);
    `cache_prompt` para llama-server. No ejecuta nada: solo propone JSON (plano no confiable)."""
    base, key, provider = _gw()._conn()
    body = {"model": model, "temperature": temperature,
            "messages": [{"role": "system", "content": sys_prompt},
                         {"role": "user", "content": query}],
            "response_format": _structured_json_format(
                schema_name, schema, prefer_schema=(provider == "local"))}
    if provider == "local":
        body["cache_prompt"] = True
    try:
        if _is_google(base, provider):
            resp = _from_google(_gw()._forward_google(base, key, body), model)
        elif _is_anthropic(base, provider):
            resp = _from_anthropic(_gw()._forward_anthropic(base, key, body), model)
        else:
            resp = _from_openai(_gw()._forward_openai(base, key, body), model)
        text = (resp.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    except GatewayError:
        return None
    return _parse_json_loose(text)


def _structured_json_format(name, schema, prefer_schema=False):
    """`response_format` para una salida JSON estructurada (compatible OpenAI).

    Política:
      - `HCMA_STRUCTURED_JSON=json_schema` fuerza `json_schema` (llguidance / structured outputs).
      - `HCMA_STRUCTURED_JSON=json_object` fuerza el fallback amplio `json_object`.
      - por defecto, `json_schema` SOLO para llama-server (`prefer_schema=True`, donde llguidance/GBNF
        aceptan esquemas no estrictos con claves arbitrarias); el resto de backends (OpenAI/OpenRouter)
        exigen `strict:true` en `json_schema`, incompatible con inputs de nombres arbitrarios, así que
        se usa `json_object` (que ya fuerza JSON válido sin romper el request).
    """
    mode = os.environ.get("HCMA_STRUCTURED_JSON", "").strip().lower()
    if mode == "json_object":
        return {"type": "json_object"}
    if mode == "json_schema":
        return {"type": "json_schema", "json_schema": {"name": name, "schema": schema}}
    if prefer_schema:
        return {"type": "json_schema", "json_schema": {"name": name, "schema": schema}}
    return {"type": "json_object"}


def _decompose_calculation(query, model, temperature=0.0):
    """LLM decomposes the query into a spec {es_calculo, inputs, formulas}. Returns dict or None.

    Provider-agnostic: Google (generateContent), Anthropic (messages) and OpenAI-compatible. The
    EXECUTION (AST calculator) is deterministic and does not depend on the provider."""
    return _llm_json(_CALC_SYS, query, model, "hcmacalc", _CALC_JSON_SCHEMA, temperature=temperature)


def _parse_json_loose(text):
    if not isinstance(text, str):
        return None
    t = re.sub(r"```(?:json)?", "", text)
    s, e = t.find("{"), t.rfind("}")
    if s == -1 or e <= s:
        return None
    try:
        return json.loads(t[s:e + 1])
    except Exception:
        return None


_LAST_CALCULATION = {}   # user -> {"value": float, "name": str} (last deterministic result)

_CONT_OPS = {
    "mas": "+", "más": "+", "menos": "-", "por": "*", "entre": "/",
    "sumale": "+", "súmale": "+", "sumar": "+",
    "restale": "-", "réstale": "-", "restar": "-",
    "+": "+", "-": "-", "*": "*", "/": "/",
}


def _calculation_continuation(query):
    """Detects a query that CONTINUES the previous calculation ('minus 25?', '+ 3', 'add five').

    Devuelve (simbolo_operador, numero) o None. Acepta número en dígito o palabra ES/EN; exige un
    operador al inicio y UN solo número, así '20 mas 7' o 'menos mal' NO se tratan como continuación."""
    q = (query or "").strip().rstrip("?").strip().lower()
    m = re.match(r"^([a-záéíóúñ]+|[+\-*/])\s*(.*)$", q)
    if not m:
        return None
    op = m.group(1)
    num = _number(m.group(2).strip())
    if num is None:
        return None
    sym = _CONT_OPS.get(op)
    return (sym, num) if sym else None

_ANAFORA_RE = re.compile(
    r"\b(eso mismo|ese resultado|ese valor|ese numero|ese número|el resultado|"
    r"el valor|el numero|el número|lo anterior|el anterior|el de antes|eso)\b",
    re.IGNORECASE)


def _resolve_anaphora(query, previous_value):
    """Substitutes the reference to the previous result ('that', 'the result', ...) with its numeric
    value, so the decomposer continues the previous calculation.

    "y eso sumado a veintiuno menos dos?" -> "y -2 sumado a veintiuno menos dos?"."""
    return _ANAFORA_RE.sub(f"{previous_value:.4g}", query or "")


import functools as _user_compat_functools


def _accept_legacy_user_keyword(function):
    """Keep accepting the historical usuario keyword at the Python boundary."""
    @_user_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "usuario" in kwargs:
            if "user" in kwargs:
                raise TypeError(f"{function.__name__} received both usuario and user")
            kwargs["user"] = kwargs.pop("usuario")
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_user_keyword
def resolve_calculation(query, model, user="", alcance="privado", spec=None):
    """DETERMINISTIC calculation router. Returns {ok, texto, hechos} or {ok:False, razon}.

    The LLM ONLY decomposes (inputs + formulas); EXECUTION is deterministic (calculator.compute_in_subprocess, safe
    AST evaluator) and the inputs/results are persisted as verified facts with lineage (source
    calculator, derived_from → inputs). It remains auditable.

    `spec` (optional): a pre-decomposed spec {es_calculo, inputs, formulas} already produced by
    the Best-of-N verifier. When provided, the LLM decomposition / continuation / anaphora steps are
    skipped and this spec is executed + persisted directly.

    Alcance (dictamen Fable #6): `privado` (default) antepone `u:<dueño>:` a inputs y resultados."""
    import calculator as CALC
    import sqlite_memory as SM
    if spec is None:
        if _looks_like_code(query):
            return {"ok": False, "razon": "parece_codigo"}
        prev = _LAST_CALCULATION.get(user) if user else None
        cont = _calculation_continuation(query)
        if cont:
            if prev:
                spec = {"inputs": {"previo": prev["value"]},
                        "formulas": [{"name": "resultado",
                                      "expr": f"previo {cont[0]} {cont[1]}", "unit": ""}]}
            else:
                # "menos 25?" sin resultado previo es ambiguo: no se descompone como "-25".
                return {"ok": False, "razon": "no_es_calculo"}
        else:
            # natural anaphora ("that added to 21 minus 2"): substitute the reference with the previous
            # value and let the LLM decomposer build the full expression.
            q2 = _resolve_anaphora(query, prev["value"]) if prev else query
            spec = _gw()._decompose_calculation(q2, model)
            if not isinstance(spec, dict) or not spec.get("es_calculo"):
                return {"ok": False, "razon": "no_es_calculo"}
    formulas = spec.get("formulas") or []
    if not formulas:
        return {"ok": False, "razon": "sin_formulas"}
    try:
        results = CALC.compute_in_subprocess({"inputs": spec.get("inputs") or {}, "formulas": formulas})
    except CALC.CalcError as e:
        return {"ok": False, "razon": f"calculation error: {e}"}

    if alcance not in ("privado", "publico"):
        alcance = "privado"
    pref = "calc:" + hashlib.sha256(query.encode("utf-8")).hexdigest()[:8]

    def _k(sufijo):
        k = f"{pref}:{sufijo}"
        if alcance == "privado" and user:
            k = SM.private_key(user, k)
        return k

    versions = {}
    for k, v in (spec.get("inputs") or {}).items():
        kk = _k("in:" + k)
        r = _gw()._write_monitor({"tipo": "escribir_hecho", "key": f"{pref}:in:{k}", "value": v, "unit": "",
                            "usuario": user, "alcance": alcance})
        if not r.get("ok"):
            return {"ok": False, "razon": r.get("detalle") or r.get("error") or "write failed"}
        versions[kk] = r.get("version")
    facts = []
    for res in results:
        kk = _k(res['name'])
        r = _gw()._write_monitor({"tipo": "escribir_calculo", "key": f"{pref}:{res['name']}",
                            "value": res["value"], "unit": res["unit"],
                            "usuario": user, "alcance": alcance,
                            "derived_from": dict(versions)})
        if not r.get("ok"):
            return {"ok": False, "razon": r.get("detalle") or r.get("error") or "write failed"}
        facts.append({"key": kk, "value": res["value"],
                       "unit": res["unit"], "fuente": "calculator",
                       "version": r.get("version")})
    lines = ["Deterministic calculation (calculator source):"]
    for res in results:
        linea = f"- {res['name']} = {res['value']:.4g}"
        if res["unit"]:
            linea += f" {res['unit']}"
        lines.append(linea)
    if user and results:
        _LAST_CALCULATION[user] = {"value": results[-1]["value"],
                                    "name": results[-1]["name"]}
    return {"ok": True, "texto": "\n".join(lines), "hechos": facts,
            "formulas": results}


# ── Best-of-N (Tramo 2b) ───────────────────────────────────────────────────────
# El gateway (plano NO confiable) genera N candidatos y valida cada uno en sandbox contra una
# conexión READ-ONLY al store (respetando `verifier_config` activo, pin e isolation fail-closed,
# SIN escribir en facts). La promoción canónica sigue yendo por staging → promote_batch del Monitor
# (I11 intacto: el gateway nunca escribe verified=1). Vive en el gateway, nunca en el Monitor.

_BEST_OF_N_DEFAULT = 3
_BEST_OF_N_MAX = 5

# Errores de GOBERNANZA/entorno/enunciado NO recuperables: un candidato distinto NUNCA los arregla
# → abortar sin reintento. Los fallos de CONTENIDO (prueba no type-check, axiomas no permitidos,
# valores que no cierran) se rechazan y se prueba el siguiente candidato.
_BEST_OF_N_ABORT = frozenset({
    # gobernanza / routing
    "verifier_not_active",
    "verifier_isolation_reject",
    "verifier_pin_no_coincide",
    "isolation_no_soportado",
    "unknown_verifier",
    "missing_verifier_source",
    # entorno / enunciado confiable (estados de lean_verifier; no recuperables por otro candidato)
    "SANDBOX_NO_DISPONIBLE",   # lean_verifier.SANDBOX_UNAVAILABLE
    "FALTA_HERRAMIENTA",        # lean_verifier.TOOL_MISSING
    "ENUNCIADO_NO_COINCIDE",    # lean_verifier.STATEMENT_MISMATCH
    "AUDITORIA_FALLO",          # lean_verifier.AUDIT_FAILED
    "RECHECK_FALLO",            # lean_verifier.RECHECK_FAILED
})

# Lean: el timeout (60s por prueba) es caro y no lo arregla otro candidato → abortar.
_BEST_OF_N_ABORT_LEAN = _BEST_OF_N_ABORT | frozenset({"TIMEOUT"})


def _best_of_n_config():
    """Lee (n, timeout_s) de Best-of-N. `off`/`0` desactiva; default 3, tope 5.

    HCMA_BEST_OF_N: entero 1..5 (default 3) o 'off'/'0' para desactivar.
    HCMA_BEST_OF_N_TIMEOUT: timeout global en segundos (default 30)."""
    raw = os.environ.get("HCMA_BEST_OF_N", str(_BEST_OF_N_DEFAULT)).strip().lower()
    if raw in ("", "off", "0", "false", "no"):
        return 0, 0.0
    try:
        n = int(raw)
    except ValueError:
        n = _BEST_OF_N_DEFAULT
    n = max(1, min(n, _BEST_OF_N_MAX))
    try:
        timeout = float(os.environ.get("HCMA_BEST_OF_N_TIMEOUT", "30"))
    except ValueError:
        timeout = 30.0
    return n, timeout


def best_of_n_verify(candidates, verify_fn, n=3, timeout=30.0, abort_set=None):
    """Bucle Best-of-N puro (sin I/O de LLM): valida candidatos hasta el primero válido.

    verify_fn(ev_view) -> {"ok": True, ...} | {"ok": False, "why": str}.
    abort_set: conjunto de `why` NO recuperables (gobernanza/entorno/enunciado). Por defecto
    `_BEST_OF_N_ABORT`; el carril Lean pasa `_BEST_OF_N_ABORT_LEAN` (suma TIMEOUT).

    Reglas:
      - early-exit en el primer `ok` (devuelve el resultado verificado + `intentos`).
      - ABORTA de inmediato ante un `why` en `abort_set` (reintentar no lo arregla).
      - fallo de contenido/sandbox (prueba rechazada, axiomas, valores que no cierran) → siguiente candidato.
      - tope duro de `n` candidatos y timeout global de pared.

    Devuelve {ok, ...} (éxito) o {ok:False, why, intentos, abort, t_ms}.
    """
    if abort_set is None:
        abort_set = _BEST_OF_N_ABORT
    t0 = time.monotonic()
    cands = list(candidates or [])[:max(1, n)]
    for i, ev in enumerate(cands, start=1):
        if timeout and (time.monotonic() - t0) > timeout:
            return {"ok": False, "why": "best_of_n_timeout", "intentos": i - 1,
                    "abort": False, "t_ms": round((time.monotonic() - t0) * 1000.0, 2)}
        try:
            r = verify_fn(ev)
        except Exception as e:
            r = {"ok": False, "why": "best_of_n_verify_error: %s" % type(e).__name__}
        if not isinstance(r, dict):
            r = {"ok": False, "why": "best_of_n_bad_result"}
        if r.get("ok"):
            r["intentos"] = i
            r["best_of_n"] = True
            r["t_ms"] = round((time.monotonic() - t0) * 1000.0, 2)
            return r
        why = r.get("why") or "verifier_failed"
        if why in abort_set:
            return {"ok": False, "why": why, "intentos": i, "abort": True,
                    "t_ms": round((time.monotonic() - t0) * 1000.0, 2)}
    return {"ok": False, "why": "best_of_n_exhausted", "intentos": len(cands),
            "abort": False, "t_ms": round((time.monotonic() - t0) * 1000.0, 2)}


def _generate_candidates(query, model, n):
    """Genera hasta `n` candidatos de descomposición distintos (LLM, JSON estructurado).

    Deduplica por JSON canónico y descarta None/`es_calculo=False`/inválidos. El LLM sigue siendo
    NO confiable: estos candidatos solo se validan en sandbox, nunca se promueven sin verificación.
    """
    out = []
    seen = set()
    for i in range(n):
        temperature = min(0.7, round(0.0 + i * 0.25, 2))
        try:
            spec = _decompose_calculation(query, model, temperature=temperature)
        except Exception:
            spec = None
        if not isinstance(spec, dict) or not spec.get("es_calculo"):
            continue
        key = json.dumps(spec, sort_keys=True, ensure_ascii=False, default=str)
        if key in seen:
            continue
        seen.add(key)
        out.append(spec)
    return out


def _verify_with_sandbox(name, ev, mem):
    """Resuelve la config activa + corre el sandbox del verificador `name` (read-only).

    No es `verify_deducible` completo: Best-of-N valida candidatos con inputs literales (sin
    `derived_from` de hechos canónicos), así que no aplica el chequeo de linaje del Monitor; sí
    mantiene el aislamiento de autoridad (config SOLO de SQLite) y el fail-closed de isolation/pin.
    Aplica a calculator/symbolic/lean por igual (name ∈ VERIFIER_SOURCES).
    """
    from verifier_dispatch import run_verifier_sandbox
    config = mem.active_verifier(name)
    if config is None:
        return {"ok": False, "why": "verifier_not_active"}
    if config.get("isolation") == "reject":
        return {"ok": False, "why": "verifier_isolation_reject"}
    ok, digest, artifact, isolation = run_verifier_sandbox(config, ev)
    if not ok:
        return {"ok": False, "why": digest or "verifier_failed"}
    return {"ok": True, "fuente": name, "proof_digest": digest,
            "verifier_config_hash": config["config_hash"], "isolation": isolation,
            "artifact": artifact}


def _calculator_verify(ev, mem):
    """Compat: verificación del carril calculator (read-only)."""
    return _verify_with_sandbox("verifier:calculator", ev, mem)


def best_of_n_calculation(query, model, user="", alcance="privado", mem=None):
    """Best-of-N (carril calculator): genera N candidatos y devuelve el primero verificado.

    READ-ONLY: no escribe en facts. Devuelve el spec ganador para que el caller lo persista por el
    camino determinista (`resolve_calculation(..., spec=...)` → staging → promote_batch).

    Devuelve {"ok": True, "spec": {...}, "resultados": [...], "intentos", ...} o
             {"ok": False, "why": ..., "abort": bool}.
    """
    n, timeout = _best_of_n_config()
    if n <= 0:
        return {"ok": False, "why": "best_of_n_disabled", "abort": False}
    close_after = False
    if mem is None:
        try:
            import memory_context as MC
            if not MC.MEMORY_DB or not os.path.exists(MC.MEMORY_DB):
                return {"ok": False, "why": "best_of_n_no_store", "abort": False}
            from sqlite_memory import HCMAMemorySQLite
            mem = HCMAMemorySQLite(MC.MEMORY_DB, create_schema=False, read_only=True)
            close_after = True
        except Exception as e:
            return {"ok": False, "why": "best_of_n_no_store: %s" % type(e).__name__, "abort": False}
    try:
        # fail-closed ANTES de gastar llamadas de LLM: sin config activa no hay nada que validar.
        config = mem.active_verifier("verifier:calculator")
        if config is None:
            return {"ok": False, "why": "verifier_not_active", "abort": True}
        if config.get("isolation") == "reject":
            return {"ok": False, "why": "verifier_isolation_reject", "abort": True}
        candidates = _generate_candidates(query, model, n)
        if not candidates:
            return {"ok": False, "why": "best_of_n_no_candidates", "abort": False}
        ev_views = [{"fuente": "verifier:calculator",
                     "value": {"inputs": c.get("inputs") or {}, "formulas": c.get("formulas") or []}}
                    for c in candidates]
        res = best_of_n_verify(ev_views, lambda ev: _calculator_verify(ev, mem), n=n, timeout=timeout)
        if not res.get("ok"):
            return res
        idx = res["intentos"] - 1
        res["spec"] = candidates[idx]
        return res
    finally:
        if close_after:
            mem.close()


def execute_skill(skill_id, spec, memory=None):
    """Executes a DECLARATIVE skill deterministically (P0-C). PURE function: does not write the monitor.

    spec = {inputs: {name: {key: <hecho>} | {valor: <literal>} | <literal>},
            formulas: [{name, expr, unit}]}

    Input binding: first VERIFIED facts by key (memory), then literals. The LLM NEVER calculates or
    invents inputs. If an input is missing, returns {ok:False, falta:[...]} to ask the user for it.
    Result verified only if ALL inputs are verified (tier is inherited).

    Returns {ok, texto, resultados, tier, faltan} or {ok:False, falta|razon}."""
    import calculator as CALC
    inputs = {}
    missing = []
    all_verified = True
    for name, src in (spec.get("inputs") or {}).items():
        if isinstance(src, dict) and "key" in src:
            k = src["key"]
            if isinstance(k, str) and k.startswith("u:"):
                # PRIVACIDAD (dictamen Fable #7): el binding es una key literal del spec; no lleva
                # usuario. Leer `u:<dueño>:*` acá expondría un privado ajeno vía memoria.current.
                return {"ok": False, "razon": f"input '{name}': private key not allowed in binding"}
            f = memory.current(k) if memory is not None else None
            if f is None:
                missing.append({"name": name, "key": k})
                continue
            inputs[name] = f["value"]
            if not f.get("verified"):
                all_verified = False
        elif isinstance(src, dict) and "valor" in src:
            inputs[name] = src["valor"]
            all_verified = False
        else:
            inputs[name] = src
            all_verified = False
    if missing:
        return {"ok": False, "falta": missing, "razon": "verified inputs are missing"}
    formulas = spec.get("formulas") or []
    if not formulas:
        return {"ok": False, "razon": "specification has no formulas"}
    try:
        results = CALC.compute_in_subprocess({"inputs": inputs, "formulas": formulas})
    except CALC.CalcError as e:
        return {"ok": False, "razon": f"calculation error: {e}"}
    lines = [f"Skill {skill_id} (deterministic):"]
    for res in results:
        line = f"- {res['name']} = {res['value']:.4g}"
        if res["unit"]:
            line += f" {res['unit']}"
        lines.append(line)
    return {"ok": True, "texto": "\n".join(lines), "resultados": results,
            "tier": "verified" if all_verified else "claimed"}



def _plain_value(v):
    if isinstance(v, (dict, list)):
        return json.dumps(v, ensure_ascii=False)
    return "" if v is None else str(v)


def _parse_facts_json(text):
    """Parses the fact extractor output (a JSON list). Robust to markdown/noise."""
    if not isinstance(text, str):
        return []
    m = re.search(r"\[[\s\S]*\]", text)
    if not m:
        return []
    try:
        data = json.loads(m.group(0))
    except (ValueError, RecursionError):
        return []
    if not isinstance(data, list):
        return []
    out = []
    for item in data:
        if not isinstance(item, dict):
            continue
        k = item.get("key")
        v = item.get("value")
        if not isinstance(k, str) or not k.strip() or v is None:
            continue
        unit = item.get("unit")
        out.append({"key": k.strip(), "value": _plain_value(v),
                    "unit": "" if unit is None else str(unit).strip()})
    return out


def extract_facts(messages):
    """Extracts facts declared by the user (best effort, without memory) as [{key,value,unit}].

    Used to PERSIST into HCMA memory what a human tells in the chat, so another model/session can
    retrieve it. If the model does not return valid JSON, returns [] without failing."""
    if not messages:
        return []
    # Only the USER's turns: never extract from what the assistant, the system nor injected context
    # said (prevents the model's self-description from being saved as a user fact).
    user_msgs = [{"role": "user", "content": (m or {}).get("content", "")}
                 for m in messages if (m or {}).get("role") == "user"]
    if not user_msgs:
        return []
    sys_msg = {"role": "system", "content": (
        "Extraé los hechos que el USUARIO afirma (sobre sí mismo, su entorno o el mundo) "
        "como una lista JSON de objetos con claves: \"key\" (nombre corto en minúsculas, "
        "usá ':' para categorías, ej. \"perro:color\"), \"value\" (texto simple) y "
        "\"unit\" (opcional, vacío si no aplica). Reglas estrictas:\n"
        "1) Solo hechos declarados explícitamente por el usuario.\n"
        "2) Ignorá preguntas puras, saludos, pedidos e instrucciones; PERO si dentro de una "
        "pregunta el usuario AFIRMA un hecho (ej. \"¿por qué no sabés que mi guiya es mi perra?\" "
        "→ hecho: guiya = apodo de mi perra), extraé ese hecho igual.\n"
        "3) Si el usuario NIEGA, duda o presupone algo (ej. \"¿por qué dijiste que mi guiya es mi "
        "gata?\"), NO lo extraigas: negación/presuposición no es afirmación.\n"
        "4) Respondé EXCLUSIVAMENTE con el JSON, sin markdown ni texto extra.\n"
        "5) Si no hay hechos, respondé exactamente: []")}
    try:
        cfg = llm_config.load()
        resp = _gw().chat_completions({"model": cfg.get("model") or "",
                                  "messages": [sys_msg] + user_msgs,
                                  "hcma_memory": False})
        content = (resp.get("choices") or [{}])[0].get("message", {}).get("content") or ""
    except Exception:
        return []
    return _parse_facts_json(content)


# Historical names remain available for existing integrations.
_parece_conteo_letras = _looks_like_letter_count
_legacy_parece_conteo_letras = _parece_conteo_letras
