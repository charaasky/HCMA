#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""egress_metrics.py — métricas y trazas del egreso del gateway LLM (GET/POST), para el dashboard.

Un evento por llamada saliente (nunca prompts, bodies ni keys):
  {ts, trace_id, via(proxy|direct|local), method, kind(chat|models|otro), host, path, model,
   status, ok, ms_total, ms_dns, ms_connect, ms_tls, ms_ttfb, bytes_out, bytes_in,
   error_stage, error}

Guarda un ring buffer en memoria (N=2000) y lo persiste en JSONL (rotado) para sobrevivir a los
reinicios del dashboard. Los errores además se vuelcan al ledger común (/api/errores) para que
aparezcan en "Errores recientes" del Resumen, con el trace_id en el contexto.

Todas las funciones son fail-open: observar no puede romper lo observado.
"""
import json
import os
import re
import threading
import time
import uuid
from collections import deque

RING = 2000
LOG_MAX_BYTES = 8 << 20
ERROR_STAGES = ("bloqueado", "proxy_down", "dns", "connect", "tls", "timeout", "http_4xx",
                "http_5xx", "protocolo", "excede_tope", "io", "interno", "saturado")

_LOCK = threading.Lock()
_EVENTS = deque(maxlen=RING)
_CFG = {"log": "", "error_ledger": "", "loaded": False}

_RE_SECRETOS = [
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}"), r"\1***"),
    (re.compile(r"(?i)((?:api[_-]?key|key|token|x-api-key)[\"']?\s*[=:]\s*[\"']?)[A-Za-z0-9._~+/=-]{8,}"), r"\1***"),
    (re.compile(r"\b(sk|rk|pk|gsk|AIza)[-_A-Za-z0-9]{12,}"), "***"),
]


def nuevo_trace_id():
    return uuid.uuid4().hex[:16]


def redactar(texto, maxlen=240):
    t = str(texto or "")
    for rx, rep in _RE_SECRETOS:
        t = rx.sub(rep, t)
    return t[:maxlen]


def _sanitizar_evento(v, key=None):
    if isinstance(v, dict):
        return {k: _sanitizar_evento(val, k) for k, val in v.items()}
    if isinstance(v, list):
        return [_sanitizar_evento(x, key) for x in v]
    if isinstance(v, str):
        t = redactar(v)
        if key == "path":
            t = t.split("?", 1)[0].split("#", 1)[0]
        return t
    return v


def clasificar_status(status):
    if status is None:
        return None
    if 400 <= status < 500:
        return "http_4xx"
    if status >= 500:
        return "http_5xx"
    return None


def kind_de(path):
    p = path or ""
    if p.endswith("/chat/completions") or p.endswith("/messages") or p.endswith(":generateContent"):
        return "chat"
    if p.endswith("/models") or "/models" in p:
        return "models"
    return "otro"


def configure(log=None, error_ledger=None):
    """Configura rutas (idempotente) y recarga el ring desde el JSONL."""
    with _LOCK:
        if log is not None:
            _CFG["log"] = log
        if error_ledger is not None:
            _CFG["error_ledger"] = error_ledger
        _EVENTS.clear()
        _CFG["loaded"] = False
    _cargar()


def _cargar():
    path = _CFG.get("log")
    if not path or not os.path.exists(path):
        _CFG["loaded"] = True
        return
    try:
        with open(path, "rb") as f:
            f.seek(0, os.SEEK_END)
            size = f.tell()
            f.seek(max(0, size - (1 << 20)))          # último MiB alcanza de sobra para N=2000
            data = f.read().decode("utf-8", "replace")
        out = []
        for ln in data.splitlines()[-RING:]:
            try:
                out.append(json.loads(ln))
            except ValueError:
                continue
        with _LOCK:
            _EVENTS.extend(out)
    except Exception:
        pass
    _CFG["loaded"] = True


def registrar(ev):
    """Registra un evento (dict). Fail-open."""
    try:
        ev = dict(ev)
        ev.setdefault("ts", round(time.time(), 3))
        sev = _sanitizar_evento(ev)
        with _LOCK:
            _EVENTS.append(sev)
            path = _CFG.get("log")
            if path:
                try:
                    if os.path.getsize(path) > LOG_MAX_BYTES:
                        os.replace(path, path + ".1")
                except OSError:
                    pass
                with open(path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(sev, ensure_ascii=False) + "\n")
        if not sev.get("ok") and _CFG.get("error_ledger"):
            import observabilidad as OB
            OB.registrar_error(
                "llm-egress", "%s: %s" % (sev.get("error_stage"), sev.get("error") or ""),
                contexto="trace=%s via=%s %s %s%s" % (sev.get("trace_id"), sev.get("via"),
                                                     sev.get("method"), sev.get("host"), sev.get("path")),
                ledger=_CFG["error_ledger"])
    except Exception:
        pass


def _pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    k = max(0, min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1)))))
    return round(s[k], 1)


def snapshot(window_s=3600, last=40, now=None):
    """Agregados sobre la ventana + últimas llamadas + serie por minuto. JSON-serializable."""
    now = now if now is not None else time.time()
    with _LOCK:
        evs = list(_EVENTS)
    win = [e for e in evs if now - (e.get("ts") or 0) <= window_s]
    ok = [e for e in win if e.get("ok")]
    err = [e for e in win if not e.get("ok")]
    lat = [e["ms_total"] for e in win if isinstance(e.get("ms_total"), (int, float))]
    lat_chat = [e["ms_total"] for e in win if e.get("kind") == "chat" and e.get("ok")
                and isinstance(e.get("ms_total"), (int, float))]

    def cuenta(clave, evs_):
        d = {}
        for e in evs_:
            k = e.get(clave) or "—"
            d[k] = d.get(k, 0) + 1
        return d

    por_status = {}
    for e in win:
        st = e.get("status")
        k = ("%dxx" % (st // 100)) if isinstance(st, int) else "sin respuesta"
        por_status[k] = por_status.get(k, 0) + 1

    grupos = {}
    for e in win:
        g = grupos.setdefault((e.get("host") or "—", e.get("model") or "—"),
                              {"n": 0, "err": 0, "lat": []})
        g["n"] += 1
        g["err"] += 0 if e.get("ok") else 1
        if isinstance(e.get("ms_total"), (int, float)):
            g["lat"].append(e["ms_total"])
    por_destino = sorted(
        ({"host": h, "model": m, "n": g["n"], "err": g["err"], "p50_ms": _pct(g["lat"], 50),
          "p95_ms": _pct(g["lat"], 95)} for (h, m), g in grupos.items()),
        key=lambda x: (-x["err"], -x["n"]))[:12]

    # serie por minuto (últimos 60 min, relleno de huecos con 0)
    minuto_ahora = int(now // 60)
    buckets = {}
    for e in evs:
        mnt = int((e.get("ts") or 0) // 60)
        if minuto_ahora - mnt < 60:
            b = buckets.setdefault(mnt, {"n": 0, "err": 0, "lat": []})
            b["n"] += 1
            b["err"] += 0 if e.get("ok") else 1
            if isinstance(e.get("ms_total"), (int, float)):
                b["lat"].append(e["ms_total"])
    serie = [{"t": (minuto_ahora - i) * 60,
              "n": buckets.get(minuto_ahora - i, {}).get("n", 0),
              "err": buckets.get(minuto_ahora - i, {}).get("err", 0),
              "p95_ms": _pct(buckets.get(minuto_ahora - i, {}).get("lat", []), 95)}
             for i in range(59, -1, -1)]

    return {
        "ventana_s": window_s,
        "total": len(win), "ok": len(ok), "errores": len(err),
        "tasa_error_pct": round(100.0 * len(err) / len(win), 1) if win else 0.0,
        "por_metodo": cuenta("method", win),
        "por_via": cuenta("via", win),
        "por_tipo": cuenta("kind", win),
        "por_status": por_status,
        "errores_por_etapa": cuenta("error_stage", err),
        "latencia_ms": {"p50": _pct(lat, 50), "p95": _pct(lat, 95), "max": round(max(lat), 1) if lat else None,
                        "chat_p50": _pct(lat_chat, 50), "chat_p95": _pct(lat_chat, 95)},
        "bytes": {"out": sum(e.get("bytes_out") or 0 for e in win),
                  "in": sum(e.get("bytes_in") or 0 for e in win)},
        "por_destino": por_destino,
        "serie_1m": serie,
        "ultimas": list(reversed(evs[-last:])),
        "buffer": {"n": len(evs), "max": RING},
    }
