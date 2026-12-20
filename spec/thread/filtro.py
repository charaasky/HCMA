#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""filtro.py — criterios del filtro (E-scope #3): determinista vs juez LLM.

Dado un `statement` (claim) y un `content` (ground truth), devuelve un veredicto sobre la
consistencia del claim contra el ground truth.

Variantes:
  - "determinista": sin LLM. Igualdad normalizada exacta + Jaccard de tokens de contenido
    (con stopwords mínimas). Verdict: accept (exacto o J>=0.5), quarantine (0<J<0.5), reject (J==0).
  - "juez_llm": un LLM (vía OpenRouter / llm_config) evalúa claim vs ground truth y devuelve JSON
    {"verdict": accept|reject|quarantine, "score": 0..1, "justificacion": ...}.

Contrato común (evaluar) -> {"verdict", "score", "variant", "detail", ...}.

Limitaciones CONOCIDAS del determinista (documentadas, no bugs):
  - bag-of-tokens: NO distingue una sustitución de un único token (París→Madrid) ni la negación
    ("no es") — ambos dan Jaccard alto y se aceptan. El juez LLM debería captar la negación.
  - "no solapamiento" se reporta como reject, aunque un statement no relacionado (pero verdadero)
    idealmente sería quarantine. Es la diferencia semántica que el determinista no resuelve.
"""
import importlib
import json
import os
import re
import sys
import urllib.parse
import urllib.request

_VARIANTS = ("determinista", "juez_llm")
_STOP = {
    "el", "la", "los", "las", "un", "una", "unos", "unas", "de", "del", "en", "a", "al",
    "con", "por", "para", "sin", "sobre", "entre", "y", "o", "u", "e", "ni", "pero", "que",
    "es", "son", "está", "están", "era", "ser", "fue", "se", "lo",
}


def _norm(s):
    s = str(s or "").strip().lower()
    return re.sub(r"\s+", " ", s)


def _tokens(s):
    return set(_norm(s).split()) - _STOP


def _jaccard(ta, tb):
    if not ta and not tb:
        return 1.0
    if not ta or not tb:
        return 0.0
    return len(ta & tb) / len(ta | tb)


def _determinista(statement, content):
    a, b = _norm(statement), _norm(content)
    if a == b:
        return {"verdict": "accept", "score": 1.0, "variant": "determinista", "detail": "exact match"}
    j = _jaccard(_tokens(statement), _tokens(content))
    verdict = "accept" if j >= 0.5 else ("quarantine" if j > 0.0 else "reject")
    return {"verdict": verdict, "score": round(j, 4), "variant": "determinista",
            "detail": f"jaccard={j:.4f}"}


def _parse_json(s):
    s = (s or "").strip()
    s = re.sub(r"^```(?:json)?\s*", "", s)
    s = re.sub(r"\s*```$", "", s)
    try:
        return json.loads(s)
    except Exception:
        m = re.search(r"\{.*\}", s, re.DOTALL)
        if m:
            try:
                return json.loads(m.group(0))
            except Exception:
                return {}
        return {}


def _llm_judge(statement, content, model=None):
    """Juez LLM vía OpenRouter. Sin key -> quarantine (fail-closed, sin error de red)."""
    here = os.path.dirname(os.path.abspath(__file__))
    dash = os.path.abspath(os.path.join(here, "..", "..", "architecture", "dashboard"))
    if dash not in sys.path:
        sys.path.insert(0, dash)
    LC = importlib.import_module("llm_config")

    key = LC.api_key_for("openrouter")
    if not key:
        return {"verdict": "quarantine", "score": None, "variant": "juez_llm",
                "detail": "sin key openrouter", "error": "no-key"}

    base = (LC.load().get("base_url") or "https://openrouter.ai/api/v1").rstrip("/")
    model = model or os.environ.get("HCMA_FILTRO_JUEZ_MODEL") or \
        LC.load().get("model") or "openai/gpt-4o-mini"

    url = base + "/chat/completions"
    # (#248) https-only: OpenRouter nunca por http plano (la key viajaría en claro) ni por otros
    # esquemas. Fallo temprano y determinista, antes de resolver DNS o tocar la red.
    if urllib.parse.urlparse(url).scheme.lower() != "https":
        return {"verdict": "quarantine", "score": None, "variant": "juez_llm",
                "detail": "base_url no https", "error": "esquema-inseguro"}

    # (#248) SSRF/rebinding + redirect: reutiliza las primitivas endurecidas del gateway
    # (solo https público, DNS pineado anti-rebinding, sin redirect que reenvíe Authorization,
    # sin proxy del entorno que saltee el pinning).
    try:
        import llm_gateway as LG
    except Exception:
        return {"verdict": "quarantine", "score": None, "variant": "juez_llm",
                "detail": "llm_gateway no disponible", "error": "gateway-no-disponible"}
    # (#248) origin-binding: la key de OpenRouter solo viaja a su propio origen. Si el dashboard
    # apunta a otro proveedor HTTPS (deepseek, endpoint custom, ...) con base_url distinta, NO se
    # adjunta el Bearer de OpenRouter a un origen ajeno.
    openrouter_origin = LG._origin(LG._PRESET_ORIGIN.get("openrouter", ""))
    if not openrouter_origin or LG._origin(base) != openrouter_origin:
        return {"verdict": "quarantine", "score": None, "variant": "juez_llm",
                "detail": "base_url no es el origen de OpenRouter", "error": "origen-no-openrouter"}
    if not LG._ssrf_target_allowed(url):
        return {"verdict": "quarantine", "score": None, "variant": "juez_llm",
                "detail": "destino no permitido (solo https público)", "error": "destino-no-permitido"}

    system = (
        "Sos un juez que decide si un claim (afirmación) es consistente con un ground truth dado. "
        "Respondé SIEMPRE en JSON con exactamente: {\"verdict\": \"accept|reject|quarantine\", "
        "\"score\": 0.0..1.0, \"justificacion\": \"<corta>\"}.\n"
        "- accept: el claim afirma correctamente lo que dice el ground truth.\n"
        "- reject: el claim contradice el ground truth (incluye negaciones o datos falsos).\n"
        "- quarantine: no podés confirmar ni refutar (ambiguo, parcial, o no relacionado)."
    )
    user = f"Claim: {statement}\nGround truth: {content}\nEvaluá (solo JSON)."
    body = json.dumps({
        "model": model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "temperature": 0,
        "max_tokens": 256,
        "response_format": {"type": "json_object"},
    }).encode()
    req = urllib.request.Request(url, data=body, headers={
        "Authorization": "Bearer " + key,
        "Content-Type": "application/json",
    })
    opener = urllib.request.build_opener(
        LG._NoRedirect(), urllib.request.ProxyHandler({}), LG._PinnedHTTPSHandler())
    try:
        with opener.open(req, timeout=180) as r:
            d = json.loads(r.read().decode())
    except Exception as e:
        # sin exponer la key ni detalle de red: solo la clase del error.
        return {"verdict": "quarantine", "score": None, "variant": "juez_llm",
                "detail": f"error LLM: {type(e).__name__}", "error": type(e).__name__}

    parsed = _parse_json(d["choices"][0]["message"].get("content") or "")
    verdict = parsed.get("verdict", "quarantine")
    if verdict not in ("accept", "reject", "quarantine"):
        verdict = "quarantine"
    score = parsed.get("score")
    try:
        score = float(score) if score is not None else None
    except (TypeError, ValueError):
        score = None
    return {"verdict": verdict, "score": score, "variant": "juez_llm",
            "detail": parsed.get("justificacion") or "", "model": model}


def evaluate(statement, truth_content, variant="determinista", **kwargs):
    """Evalúa la consistencia claim vs ground truth. Devuelve un dict con `verdict`."""
    if variant == "determinista":
        return _determinista(statement, truth_content)
    if variant == "juez_llm":
        return _llm_judge(statement, truth_content, model=kwargs.get("model"))
    raise ValueError(f"variant desconocida: {variant!r} (esperada una de {_VARIANTS})")



# Legacy API name for existing integrations.
evaluar = evaluate
legacy_evaluar = evaluar

if __name__ == "__main__":
    print(evaluate("La capital de Francia es París", "La capital de Francia es París"))
    print(evaluate("El cielo es azul", "La capital de Francia es París"))
