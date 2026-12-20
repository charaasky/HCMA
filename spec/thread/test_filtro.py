#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del filtro determinista (offline). El juez LLM se prueba en `run_filtro.py`."""
import json as _json
import os
import sys
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import filtro as F  # noqa: E402

# dashboard path para las primitivas del gateway (test offline del juez LLM)
_DASH = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "..", "..", "architecture", "dashboard"))
if _DASH not in sys.path:
    sys.path.insert(0, _DASH)
import llm_config as _LC  # noqa: E402
import llm_gateway as _LG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def test_exacto_accept():
    r = F.evaluate("La capital de Francia es París", "La capital de Francia es París")
    check("exacto -> accept", r["verdict"] == "accept" and r["score"] == 1.0, str(r))


def test_no_overlap_reject():
    r = F.evaluate("El cielo es azul", "La capital de Francia es París")
    check("sin solape -> reject", r["verdict"] == "reject", str(r))


def test_parcial_quarantine():
    r = F.evaluate("París es una ciudad francesa", "La capital de Francia es París")
    check("parcial -> quarantine", r["verdict"] == "quarantine", str(r))


def test_normalizacion():
    r = F.evaluate("  la CAPITAL de Francia  es París ", "La capital de Francia es París")
    check("normaliza mayúsculas/espacios -> accept", r["verdict"] == "accept", str(r))


def test_variant_desconocida():
    try:
        F.evaluate("x", "x", variant="nope")
        check("variant desconocida lanza ValueError", False)
    except ValueError:
        check("variant desconocida lanza ValueError", True)


def _set_llm_config(base_url, key="fake-key-123"):
    _LC.api_key_for = lambda prov: key
    _LC.load = lambda: {"base_url": base_url}


def test_juez_http_bloqueado():
    _set_llm_config("http://openrouter.ai/api/v1")
    r = F._llm_judge("claim", "ground truth")
    check("juez base_url http -> quarantine", r.get("verdict") == "quarantine", str(r))
    check("juez http -> error esquema-inseguro", r.get("error") == "esquema-inseguro", str(r))


def test_juez_302_bloqueado():
    _set_llm_config("https://openrouter.ai/api/v1")
    orig_ssrf = _LG._ssrf_target_allowed
    _LG._ssrf_target_allowed = lambda url, resolve=True: True
    captured = {}

    class _FakeOpener:
        def open(self, req, timeout=None):
            raise urllib.error.HTTPError("https://evil.example/", 302, "Found", None, None)

    def _fake_build(*handlers):
        captured["has_noredirect"] = any(isinstance(h, _LG._NoRedirect) for h in handlers)
        captured["has_noproxy"] = any(
            isinstance(h, urllib.request.ProxyHandler) and not h.proxies for h in handlers)
        return _FakeOpener()

    orig_build = urllib.request.build_opener
    urllib.request.build_opener = _fake_build
    try:
        r = F._llm_judge("claim", "ground truth")
    finally:
        urllib.request.build_opener = orig_build
        _LG._ssrf_target_allowed = orig_ssrf
    check("juez 302 -> quarantine (sin seguir redirect)", r.get("verdict") == "quarantine", str(r))
    check("juez opener incluye _NoRedirect", captured.get("has_noredirect") is True, str(captured))
    check("juez opener incluye ProxyHandler({})", captured.get("has_noproxy") is True, str(captured))
    check("juez error no expone la key", "fake-key-123" not in _json.dumps(r), str(r))


def test_juez_origen_ajeno_bloqueado():
    _set_llm_config("https://api.deepseek.com/v1")
    r = F._llm_judge("claim", "ground truth")
    check("juez base_url otro proveedor -> quarantine (key no viaja)",
          r.get("verdict") == "quarantine", str(r))
    check("juez otro proveedor -> error origen-no-openrouter",
          r.get("error") == "origen-no-openrouter", str(r))


if __name__ == "__main__":
    test_exacto_accept()
    test_no_overlap_reject()
    test_parcial_quarantine()
    test_normalizacion()
    test_variant_desconocida()
    test_juez_http_bloqueado()
    test_juez_302_bloqueado()
    test_juez_origen_ajeno_bloqueado()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
