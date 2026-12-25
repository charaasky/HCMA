"""Verificador mecánico de JSON estricto crudo (sin LLM juez).

Determinista y *reproducible*: `json.loads()` sobre el output completo, sin prosa ni fences
```json. Es la medida de "fallo" en `W0` (Fase 1) y el piso de mejora en `gate.py` (Fase 3). No
depende de `torch` ni del modelo, así que corre en cualquier nodo (y en los tests sintéticos).

El contrato por defecto es **JSON estricto crudo**: un único valor JSON sin texto alrededor. Se
puede pasar un `schema` (dict {clave: tipo}) para exigir un objeto tool-call específico, y una
`forbidden_re` para rechazar claves prohibidas.
"""

import json
import re

# Claves prohibidas (opcional): solo se aplican si el llamador pasa `forbidden_re`.
# La regex se ancla con match() para rechazar exactamente esas claves, no substrings.
FORBIDDEN_KEY_RE = re.compile(r"^(__proto__|constructor|prototype|password|secret|api_key|token)$")


def verify(output_text, schema=None, forbidden_re=None):
    """Devuelve `{ok, reason, parsed}`.

    Por defecto exige **JSON estricto crudo**: el output completo debe ser un único valor JSON
    (objeto, array, número, string, bool o null) sin prosa ni fences ```json. Si se pasa `schema`,
    además valida que sea un objeto con esas claves/tipos (contrato tool-call opcional).

    Fallos (ok=False):
      - output vacío
      - contiene ``` (fence markdown)
      - `json.loads()` lanza (JSON inválido o prosa alrededor)
      - con `schema`: no es objeto, falta una clave o su tipo no matchea
      - con `forbidden_re`: contiene una clave prohibida
    """
    text = (output_text or "").strip()
    if not text:
        return {"ok": False, "reason": "output vacío", "parsed": None}
    if "```" in text:
        return {"ok": False, "reason": "fence markdown", "parsed": None}
    try:
        parsed = json.loads(text)
    except (ValueError, TypeError) as e:
        return {"ok": False, "reason": f"json inválido: {e}", "parsed": None}
    if schema is not None:
        if not isinstance(parsed, dict):
            return {"ok": False, "reason": "no es objeto JSON", "parsed": parsed}
        for key, typ in schema.items():
            if key not in parsed:
                return {"ok": False, "reason": f"falta clave {key!r}", "parsed": parsed}
            if not isinstance(parsed[key], typ):
                return {"ok": False, "reason": f"{key!r} tipo incorrecto (esperado {typ.__name__})",
                        "parsed": parsed}
    if (forbidden_re is not None and isinstance(parsed, dict)
            and any(forbidden_re.match(str(k)) for k in parsed)):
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
