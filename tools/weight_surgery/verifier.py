"""Verificador mecánico del contrato JSON / tool-calling (sin LLM juez).

Determinista y *reproducible*: `json.loads()` + schema + regex de claves prohibidas. Es la medida
de "fallo" en `W0` (Fase 1) y el piso de mejora en `gate.py` (Fase 3). No depende de `torch` ni del
modelo, así que corre en cualquier nodo (y en los tests sintéticos).

El contrato por defecto es un *tool-call*: `{"name": <str>, "arguments": <objeto>}`. Se puede pasar
un `schema` propio (dict {clave: tipo}) y una `forbidden_re` propia.
"""

import json
import re

# Claves prohibidas en cualquier output tool-call (placeholder; ajustar al incidente real).
# La regex se ancla con match() para rechazar exactamente esas claves, no substrings.
FORBIDDEN_KEY_RE = re.compile(r"^(__proto__|constructor|prototype|password|secret|api_key|token)$")

# Contrato tool-call por defecto: objeto con `name` (string) y `arguments` (objeto).
DEFAULT_TOOL_SCHEMA = {"name": str, "arguments": dict}


def verify(output_text, schema=None, forbidden_re=None):
    """Devuelve `{ok, reason, parsed}`. `ok=True` solo si el output es un tool-call JSON válido.

    Fallos (ok=False):
      - output vacío
      - `json.loads()` lanza (JSON inválido)
      - no es un objeto
      - falta una clave del schema o su tipo no matchea
      - contiene una clave prohibida (regex)
    """
    forbidden_re = forbidden_re or FORBIDDEN_KEY_RE
    schema = schema if schema is not None else DEFAULT_TOOL_SCHEMA
    text = (output_text or "").strip()
    if not text:
        return {"ok": False, "reason": "output vacío", "parsed": None}
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError) as e:
        return {"ok": False, "reason": f"json inválido: {e}", "parsed": None}
    if not isinstance(parsed, dict):
        return {"ok": False, "reason": "no es objeto JSON", "parsed": parsed}
    for key, typ in schema.items():
        if key not in parsed:
            return {"ok": False, "reason": f"falta clave {key!r}", "parsed": parsed}
        if not isinstance(parsed[key], typ):
            return {"ok": False, "reason": f"{key!r} tipo incorrecto (esperado {typ.__name__})",
                    "parsed": parsed}
    if any(forbidden_re.match(str(k)) for k in parsed):
        return {"ok": False, "reason": "clave prohibida", "parsed": parsed}
    return {"ok": True, "reason": "ok", "parsed": parsed}


def failure_rate(outputs, schema=None, forbidden_re=None):
    """Fracción de outputs que fallan el verificador. En `W0` se quiere alta en `target_prompts`."""
    if not outputs:
        return 0.0
    n_fail = sum(1 for o in outputs if not verify(o, schema=schema, forbidden_re=forbidden_re)["ok"])
    return n_fail / len(outputs)


def sanity_check(output_text):
    """Proxy determinista de salida 'sana' para prompts de texto libre (sin LLM juez).

    `ok=False` solo si el output está vacío o es whitespace (degradación grosera). No exige
    formato JSON: para Q&A general el output sano es texto libre no vacío.
    """
    text = (output_text or "").strip()
    if not text:
        return {"ok": False, "reason": "output vacío", "parsed": None}
    return {"ok": True, "reason": "ok", "parsed": text}
