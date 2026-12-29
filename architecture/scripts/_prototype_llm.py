# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Prototype v3 pint UnitRegistry, LLM/Vision/Web client, pricing catalog, and telemetry hooks."""
import hashlib
import json
import os
import re
import sys
import time
from urllib.request import Request, urlopen

import pint

ureg = pint.UnitRegistry()
# Dimensionless units for counting (bricks, bags, etc.). Pint accepts them as
# `dimensionless`; the semantic name is kept for the report.
ureg.define("unidad = [] = und")
ureg.define("bolsa = [] = bol")

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE_DIR = os.path.join(HERE, "llm_cache")
# Dashboard (skills) lives one level up; optional import (does not break if absent).
_DASH = os.path.join(os.path.dirname(HERE), "dashboard")
if _DASH not in sys.path:
    sys.path.insert(0, _DASH)
try:
    import skills as _skills_mod
except Exception:
    _skills_mod = None
MODEL = os.environ.get("ARQ_MODEL", "openai/gpt-4o-mini")
FRONTIER_MODEL = os.environ.get("ARQ_FRONTERA", "openai/gpt-6-luna-pro")
DEMO = os.environ.get("ARQ_DEMO", "1") == "1"
G = 9.80665

# ═══════════════════════════════════════════════════════════════════════════════
# GENERIC CORE (does not change by domain)
# ═══════════════════════════════════════════════════════════════════════════════


SYS_SEARCH_MODEL = (
    "You are a technical search module for materials, prices, standards, geology and similar "
    "topics. Given a topic, return only JSON (json_object) with:\n"
    '- "tema": queried topic\n'
    '- "hechos": object {key: value} with concrete data and units for numbers when applicable\n'
    '- "fuente_tipo": "constante_fisica" | "norma_tecnica" | "precio_mercado" | "catalogo" | "otro"\n'
    '- "vigencia": "estable" | "drift_temporal"\n'
    '- "nota": brief clarification of reliability and source\n'
    "For prices, dates and standards that change, set vigencia=drift_temporal and identify "
    "approximations. Physical constants and standard tables use vigencia=estable. Do not invent "
    "an exact price: provide a range and mark drift_temporal."
)

SYS_SEARCH_WEB = (
    "You are a web search module. Use only retrieved search results and cite the source for "
    "each fact. Return only JSON (json_object) with:\n"
    '- "hechos": object {key: value} containing found facts and units for numbers\n'
    '- "nota": brief clarification\n'
    "If there is no reliable result, return empty hechos. Do not invent."
)


def load_key():
    env = {}
    # Search for .env in the repository root, architecture, and scripts directories.
    for p in (os.path.join(HERE, "..", "..", ".env"),
              os.path.join(HERE, "..", ".env"),
              os.path.join(HERE, ".env")):
        if os.path.exists(p):
            for line in open(p, encoding="utf-8"):
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                env[k.strip()] = v.strip().strip('"').strip("'")
    return env.get("OPENROUTER_API_KEY", "")


KEY = load_key()
USAGE = {}
WEB_COST = {"usd": 0.0, "llamadas": 0, "cache_hits": 0}

# ── Dashboard LLM settings: configure the connection without editing .env ──
# Priority: explicit environment variable > panel (llm_config.json) > default. The panel's
# API key is used only when OPENROUTER_API_KEY is absent from .env and the environment.
# The panel is the human's single source, but an explicit override takes precedence.
def _llm_config_panel():
    try:
        import llm_config as _lc
        return _lc.load()
    except Exception:
        return {}


_cfg_panel = _llm_config_panel()
if not KEY and _cfg_panel.get("api_key"):
    KEY = _cfg_panel["api_key"]
if not os.environ.get("ARQ_MODEL") and _cfg_panel.get("model"):
    MODEL = _cfg_panel["model"]
if not os.environ.get("ARQ_FRONTERA") and _cfg_panel.get("model_frontera"):
    FRONTIER_MODEL = _cfg_panel["model_frontera"]


def _add_usage(model, pt, ct):
    u = USAGE.setdefault(model, [0, 0])
    u[0] += pt
    u[1] += ct


_TEL = None
def _telemetry():
    global _TEL
    if _TEL is None:
        try:
            _dash = os.path.join(HERE, "..", "dashboard")
            if _dash not in sys.path:
                sys.path.insert(0, _dash)
            from telemetry import Telemetry
            _TEL = Telemetry(os.environ.get("ARQ_TELEMETRY_DB") or
                             os.path.join(_dash, "telemetry.db"))
        except Exception:
            _TEL = False
    return _TEL


def _record_llm(model, pt, ct, latency_ms=0.0, cached=False, call_type="llm", cost=None):
    t = _telemetry()
    if t:
        try:
            t.record(model, pt, ct, latency_ms=latency_ms, cached=cached,
                     call_type=call_type, cost=cost)
        except Exception:
            pass


def _catalog():
    cp = "/tmp/openrouter_models_cache.json"
    try:
        return json.load(open(cp, encoding="utf-8"))
    except Exception:
        req = Request("https://openrouter.ai/api/v1/models",
                      headers={"Authorization": f"Bearer {KEY}"})
        with urlopen(req, timeout=60) as r:  # nosec B310
            data = json.loads(r.read().decode()).get("data", [])
        json.dump(data, open(cp, "w", encoding="utf-8"))
        return data


def get_model_max_tokens(model, default=8000):
    """Return the model's max_tokens capped at 16384; requesting the entire context length can cause HTTP 400 for short JSON requests."""
    for m in _catalog():
        if m.get("id") == model or m.get("canonical_slug") == model:
            tp = m.get("top_provider") or {}
            mc = tp.get("max_completion_tokens") or 0
            if mc > 0:
                return min(mc, 16384)
            return min(m.get("context_length") or default, 16384)
    return min(default, 16384)


def get_pricing():
    out = {}
    for m in _catalog():
        p = m.get("pricing") or {}
        try:
            out[m.get("id")] = {"prompt": float(p.get("prompt", 0)),
                                "completion": float(p.get("completion", 0))}
        except (TypeError, ValueError):
            pass
    return out


def report_cost():
    try:
        pricing = get_pricing()
    except Exception:
        pricing = {}
    print("\n" + "=" * 60)
    print("💰 Compute cost (tokens / USD):")
    tp = tc = total_usd = 0
    for model, (pt, ct) in sorted(USAGE.items()):
        p = pricing.get(model, {"prompt": 0, "completion": 0})
        usd = pt * p["prompt"] + ct * p["completion"]
        tp += pt; tc += ct; total_usd += usd
        print(f"   {model}: {pt} prompt + {ct} completion = ${usd:.4f}")
    if WEB_COST["llamadas"]:
        print(f"   🌐 web search: {WEB_COST['llamadas']} call(s) "
              f"({WEB_COST['cache_hits']} cached) = ${WEB_COST['usd']:.4f}")
        total_usd += WEB_COST["usd"]
    print(f"   TOTAL: {tp + tc} tokens = ${total_usd:.4f} USD")


def _llm_conn():
    """Return (base_url, api_key, provider): panel configuration, then KEY/environment, then OpenRouter. Read on each call so panel changes take effect without restarting."""
    base = "https://openrouter.ai/api/v1"
    key = KEY
    provider = "openrouter"
    try:
        import llm_config as _lc
        c = _lc.load()
        if c.get("base_url"):
            base = str(c["base_url"]).rstrip("/")
        if c.get("api_key"):
            key = c["api_key"]
        if c.get("provider"):
            provider = str(c["provider"])
    except Exception:
        pass
    return base, key, provider


def _openai_request(base_url, api_key, model, prompt, system, max_tokens, json_mode):
    """Request OpenAI-compatible (/chat/completions)."""
    msgs = ([{"role": "system", "content": system}] if system else [])
    msgs.append({"role": "user", "content": prompt})
    body = {"model": model, "messages": msgs, "temperature": 0.0, "max_tokens": max_tokens}
    if json_mode:
        body["response_format"] = {"type": "json_object"}
    headers = {"Authorization": "Bearer " + api_key, "Content-Type": "application/json"}
    if "openrouter.ai" in base_url:
        headers["HTTP-Referer"] = "https://osf.io/vqx95"
        headers["X-Title"] = "HCMA architecture"
    return Request(base_url + "/chat/completions", data=json.dumps(body).encode(),
                   headers=headers, method="POST")


def _anthropic_request(base_url, api_key, model, prompt, system, max_tokens):
    """Request del API de Mensajes de Anthropic (/messages; NO es OpenAI-compatible)."""
    body = {"model": model, "max_tokens": max_tokens,
            "messages": [{"role": "user", "content": prompt}]}
    if system:
        body["system"] = system
    headers = {"x-api-key": api_key, "anthropic-version": "2023-06-01",
               "Content-Type": "application/json"}
    return Request(base_url + "/messages", data=json.dumps(body).encode(),
                   headers=headers, method="POST")


def call_llm(prompt, model, system=None, max_tokens=None, json_mode=True):
    key = hashlib.sha256(json.dumps({"p": prompt, "s": system, "m": model}).encode()).hexdigest()
    cp = os.path.join(CACHE_DIR, key + ".json")
    if os.path.exists(cp):
        try:
            d = json.load(open(cp, encoding="utf-8"))
            _add_usage(model, d.get("prompt_tokens", 0), d.get("completion_tokens", 0))
            _record_llm(model, d.get("prompt_tokens", 0), d.get("completion_tokens", 0), cached=True)
            return d["content"]
        except Exception:
            pass
    # Resolve max_tokens only on a cache miss, so a catalog failure cannot break a cache hit
    # or trigger a network request before checking the cache.
    if max_tokens is None:
        try:
            max_tokens = get_model_max_tokens(model)
        except Exception:
            max_tokens = 8000
    base_url, api_key, provider = _llm_conn()
    anthropic = (provider == "anthropic") or ("anthropic.com" in base_url)
    if anthropic:
        req = _anthropic_request(base_url, api_key, model, prompt, system, max_tokens)
    else:
        req = _openai_request(base_url, api_key, model, prompt, system, max_tokens, json_mode)
    content = None
    pt = ct = 0
    t0 = time.perf_counter()
    for attempt in range(4):
        try:
            with urlopen(req, timeout=600) as r:  # nosec B310
                d = json.loads(r.read().decode())
            if anthropic:
                content = "".join(b.get("text", "") for b in d.get("content", [])
                                  if isinstance(b, dict) and b.get("type") == "text")
                u = d.get("usage", {})
                pt = u.get("input_tokens", 0)
                ct = u.get("output_tokens", 0)
            else:
                content = d["choices"][0]["message"].get("content")
                if content is None:
                    content = d["choices"][0]["message"].get("reasoning") or ""
                u = d.get("usage", {})
                pt = u.get("prompt_tokens", 0)
                ct = u.get("completion_tokens", 0)
            break
        except Exception:
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
            else:
                raise
    os.makedirs(CACHE_DIR, exist_ok=True)
    # Do not cache empty or invalid responses; they poison the cache and retrigger the frontier.
    cacheable = bool((content or "").strip())
    if json_mode:
        cacheable = cacheable and bool(parse_json(content))
    if cacheable:
        json.dump({"content": content, "prompt_tokens": pt, "completion_tokens": ct},
                  open(cp, "w", encoding="utf-8"))
    _add_usage(model, pt, ct)
    _record_llm(model, pt, ct, latency_ms=(time.perf_counter() - t0) * 1000.0, cached=False)
    return content


def parse_json(text):
    if not text:
        return {}
    text = re.sub(r"```(?:json)?", "", text)
    s, e = text.find("{"), text.rfind("}")
    if s == -1 or e <= s:
        return {}
    try:
        return json.loads(text[s:e+1])
    except Exception:
        return {}


def call_vision(prompt, images_b64, model=None, max_tokens=None):
    """Send images to a multimodal LLM through OpenRouter and return text. Cache by prompt, images and model hash, with retries as in call_llm."""
    model = model or os.environ.get("ARQ_VISION_MODEL", "openai/gpt-4o-mini")
    key = hashlib.sha256(json.dumps({"p": prompt, "imgs": images_b64, "m": model}).encode()).hexdigest()
    cp = os.path.join(CACHE_DIR, "vis_" + key + ".json")
    if os.path.exists(cp):
        try:
            d = json.load(open(cp, encoding="utf-8"))
            _add_usage(model, d.get("prompt_tokens", 0), d.get("completion_tokens", 0))
            _record_llm(model, d.get("prompt_tokens", 0), d.get("completion_tokens", 0),
                        cached=True, call_type="vision")
            return d["content"]
        except Exception:
            pass
    if max_tokens is None:
        try:
            max_tokens = get_model_max_tokens(model)
        except Exception:
            max_tokens = 8000
    content = [{"type": "text", "text": prompt}]
    for b64 in images_b64:
        content.append({"type": "image_url",
                        "image_url": {"url": f"data:image/png;base64,{b64}"}})
    payload = json.dumps({"model": model, "messages": [{"role": "user", "content": content}],
                          "temperature": 0.0, "max_tokens": max_tokens}).encode()
    req = Request("https://openrouter.ai/api/v1/chat/completions", data=payload,
                  headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json",
                           "HTTP-Referer": "https://osf.io/vqx95", "X-Title": "HCMA architecture"},
                  method="POST")
    content_out = None
    pt = ct = 0
    t0 = time.perf_counter()
    for attempt in range(4):
        try:
            with urlopen(req, timeout=600) as r:  # nosec B310
                d = json.loads(r.read().decode())
            content_out = d.get("choices", [{}])[0].get("message", {}).get("content") or ""
            u = d.get("usage", {})
            pt = u.get("prompt_tokens", 0)
            ct = u.get("completion_tokens", 0)
            break
        except Exception:
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
            else:
                raise
    os.makedirs(CACHE_DIR, exist_ok=True)
    if (content_out or "").strip():
        json.dump({"content": content_out, "prompt_tokens": pt, "completion_tokens": ct},
                  open(cp, "w", encoding="utf-8"))
    _add_usage(model, pt, ct)
    _record_llm(model, pt, ct, latency_ms=(time.perf_counter() - t0) * 1000.0,
                cached=False, call_type="vision")
    return content_out


def search_model(query):
    """Search the model's internal knowledge without the web. Return facts marked 'estable' or 'drift_temporal'; time-sensitive facts remain unverified until an engineer validates them."""
    return parse_json(call_llm(query, MODEL, system=SYS_SEARCH_MODEL))


def _safe_max_tokens(model, default=8000):
    try:
        return get_model_max_tokens(model, default)
    except Exception:
        return default


def web_search(query, max_results=3):
    """Use the OpenRouter web plugin to retrieve structured facts and source URLs for time-sensitive data. Facts remain unverified. Cache by query and record actual usage.cost, including web retrieval."""
    key = hashlib.sha256(query.encode()).hexdigest()
    cp = os.path.join(CACHE_DIR, "web_" + key + ".json")
    if os.path.exists(cp):
        try:
            d = json.load(open(cp, encoding="utf-8"))
            WEB_COST["cache_hits"] += 1
            _record_llm(MODEL, 0, 0, cached=True, call_type="web")
            return d
        except Exception:
            pass
    payload = json.dumps({
        "model": MODEL,
        "messages": [
            {"role": "system", "content": SYS_SEARCH_WEB},
            {"role": "user", "content": query},
        ],
        "temperature": 0.0,
        "max_tokens": _safe_max_tokens(MODEL),
        "response_format": {"type": "json_object"},
        "plugins": [{"id": "web", "max_results": max_results}],
    }).encode()
    req = Request("https://openrouter.ai/api/v1/chat/completions", data=payload,
                  headers={"Authorization": f"Bearer {KEY}", "Content-Type": "application/json",
                           "HTTP-Referer": "https://osf.io/vqx95", "X-Title": "HCMA architecture"},
                  method="POST")
    msg = None
    t0 = time.perf_counter()
    for attempt in range(4):
        try:
            with urlopen(req, timeout=180) as r:  # nosec B310
                d = json.loads(r.read().decode())
            msg = d.get("choices", [{}])[0].get("message", {})
            u = d.get("usage", {})
            _add_usage(MODEL, u.get("prompt_tokens", 0), u.get("completion_tokens", 0))
            WEB_COST["usd"] += float(u.get("cost", 0) or 0)
            WEB_COST["llamadas"] += 1
            _record_llm(MODEL, u.get("prompt_tokens", 0), u.get("completion_tokens", 0),
                        latency_ms=(time.perf_counter() - t0) * 1000.0,
                        cached=False, call_type="web", cost=float(u.get("cost", 0) or 0))
            break
        except Exception:
            if attempt < 3:
                time.sleep(2 * (attempt + 1))
            else:
                # Graceful degradation: a web failure must not abort the run (E2).
                return {"hechos": {}, "fuentes": [], "via": "web", "nota": "web search failed"}
    out = parse_json(msg.get("content") or "") if msg is not None else {}
    if not isinstance(out, dict):
        out = {}
    sources = []
    for a in (msg.get("annotations", []) if msg is not None else []):
        c = a.get("url_citation", {})
        if c.get("url"):
            sources.append({"url": c["url"], "title": c.get("title", "")})
    out["fuentes"] = sources
    out["via"] = "web"
    # Do not cache empty results; failed lookups must not persist indefinitely.
    if out.get("hechos"):
        os.makedirs(CACHE_DIR, exist_ok=True)
        json.dump(out, open(cp, "w", encoding="utf-8"))
    return out

