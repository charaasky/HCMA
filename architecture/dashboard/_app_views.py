# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Read-only dashboard telemetry, system observability, memory views, and Memory SOC scanner."""
from collections import deque
import hashlib
import json
import os
import subprocess
import sys
import time

import psutil

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import egress_metrics  # noqa: E402
import llm_egress_client  # noqa: E402
import llm_gateway  # noqa: E402
import skills  # noqa: E402
from _app_cache import _serial, _ttl  # noqa: E402

_APP_MOD = None


def _bind_app(mod):
    global _APP_MOD
    _APP_MOD = mod


def _app():
    return _APP_MOD or sys.modules.get("app") or sys.modules[__name__]


def _components_raw():
    """Health of the HCMA security components: monitor, proxy, gVisor, UID boundary, checkpoint, pin,
    egress gate and multi-agent. It is the 'health of everything' view the dashboard needs to audit the
    deployed system (not just telemetry/memory/skills)."""
    comps = {}

    # 1. systemd services (monitor + proxy)
    for svc in ("hcma-monitor", "hcma-proxy"):
        try:
            r = subprocess.run(["systemctl", "is-active", svc],
                               capture_output=True, text=True, timeout=5)
            comps[svc] = {"active": r.stdout.strip() == "active",
                           "state": r.stdout.strip()}
        except Exception as e:
            comps[svc] = {"active": False, "state": f"error: {e}"}

    # 2. gVisor (runsc)
    try:
        r = subprocess.run(["runsc", "--version"], capture_output=True, text=True, timeout=5)
        comps["runsc"] = {"installed": r.returncode == 0,
                          "version": r.stdout.strip().splitlines()[0] if r.stdout else ""}
    except Exception:
        comps["runsc"] = {"installed": False, "version": ""}

    # 3. UID boundary: present users
    import pwd
    users = {}
    for u in ("hcma-agent", "hcma-signer", "hcma-monitor", "hcma-proxy"):
        try:
            pwd.getpwnam(u)
            users[u] = True
        except KeyError:
            users[u] = False
    comps["usuarios"] = users

    # 4. UID boundary: can this process (dashboard) read the signer's private key? (should NOT)
    priv_path = "/var/lib/hcma-signer/humano_ed25519.key"
    try:
        open(priv_path, "rb").read(1)
        comps["frontera_uid"] = {"lee_privada": True}   # bad
    except PermissionError:
        comps["frontera_uid"] = {"lee_privada": False}  # good (boundary active)
    except Exception as e:
        comps["frontera_uid"] = {"lee_privada": None, "error": str(e)}

    # 5. trust pin
    pin_path = "/etc/hcma/publica.pin"
    comps["pin"] = {"presente": os.path.exists(pin_path)}

    # 6. checkpoint (frozen store_digest)
    ckp_path = "/etc/hcma/checkpoint.json"
    if os.path.exists(ckp_path):
        try:
            ckp = json.load(open(ckp_path))
            comps["checkpoint"] = {"presente": True,
                                    "store_digest": (ckp.get("store_digest") or "")[:12]}
        except Exception:
            comps["checkpoint"] = {"presente": True, "error": "no parseable"}
    else:
        comps["checkpoint"] = {"presente": False}

    # 7. egress gate (registered http/mcp connectors + static risk)
    try:
        import connectors as CNX
        comps["gate_egreso"] = {"http": "http" in CNX.CONNECTORS,
                                 "mcp": "mcp" in CNX.CONNECTORS,
                                 "http_riesgo": CNX.RISK_BY_CONNECTOR.get("http"),
                                 "mcp_riesgo": CNX.RISK_BY_CONNECTOR.get("mcp")}
    except Exception as e:
        comps["gate_egreso"] = {"error": str(e)}

    # 8. multi-agent (single-writer event loop)
    try:
        import monitor_multiplex  # noqa: F401
        comps["multiagente"] = {"event_loop": True}
    except Exception:
        comps["multiagente"] = {"event_loop": False}

    return comps


def _egreso(window_s):
    """Métricas del egreso del gateway LLM + estado del daemon y del modo (para el Resumen)."""
    snap = egress_metrics.snapshot(window_s=window_s, last=120)
    mode = llm_gateway.egress_mode()
    daemon = _ttl("egreso_ping", 5.0, lambda: llm_egress_client.ping())
    snap["mode"] = mode
    snap["daemon"] = daemon
    # 'direct' is an explicit root-owned exception and is always flagged. 'proxy' with the daemon
    # down is also flagged: chat fails closed and this must be visible.
    snap["alert"] = ("direct" if mode == "direct"
                      else ("daemon_down" if not daemon.get("ok") else None))
    return snap


def _components():
    return _ttl("components", 10.0, _components_raw)


def _system():
    """Recursos del host: memoria, swap, loadavg, CPU, disco y RSS por proceso HCMA.

    Sin I/O bloqueante en el camino de request: la CPU% viene del colector de fondo
    (_hilo_recursos, 1s) y el RSS por proceso de UN solo barrido cacheado. Antes,
    cpu_percent(interval=0.1) dormía 100ms y process_iter corría 3 veces (~200ms)
    por cada llamada (cada 2s)."""
    import psutil
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    try:
        load = list(os.getloadavg())
    except Exception:
        load = None
    disco = {}
    for mp in ("/", "/var/lib"):
        try:
            d = psutil.disk_usage(mp)
            disco[mp] = {"total": d.total, "used": d.used, "free": d.free, "pct": d.percent}
        except Exception:
            disco[mp] = None
    return {
        "memory": {"total": vm.total, "used": vm.used,
                    "available": vm.available, "pct": vm.percent},
        "swap": {"total": sw.total, "used": sw.used, "pct": sw.percent},
        "load": load,
        "cores": psutil.cpu_count(),
        "cpu_pct": RESOURCES[-1][4] if RESOURCES else 0.0,
        "disk": disco,
        "processes": _app()._processes_hcma(),
        "series_1s": _series_resources("1s"),
        "series_1m": _series_resources("1m"),
        "series_1h": _series_resources("1h"),
    }


def _processes_hcma():
    """RSS por proceso HCMA en UN solo barrido, cacheado (los PID/RSS no cambian cada request)."""
    import psutil
    def _scan():
        marcadores = {"hcma-monitor": "hcma_monitor_daemon",
                      "hcma-proxy": "hcma_proxy_daemon",
                      "dashboard": "dashboard/app.py"}
        procs = {name: [] for name in marcadores}
        for p in psutil.process_iter(["pid", "cmdline", "memory_info"]):
            try:
                cl = " ".join(p.info.get("cmdline") or [])
                for name, mark in marcadores.items():
                    if mark in cl:
                        procs[name].append({"pid": p.info["pid"],
                                               "rss": p.info["memory_info"].rss})
                        break
            except Exception:
                continue
        return procs
    return _ttl("procesos_hcma", 5.0, _scan)


# ── Background resource collector (time series) ───────────────────
RESOURCES = deque(maxlen=86400)   # hasta 24h a 1s
_CPU_PREV = None


def _cpu_delta():
    """CPU% por delta de cpu_times (sin interferir con cpu_percent de _sistema)."""
    global _CPU_PREV
    cur = psutil.cpu_times()
    prev = _CPU_PREV
    _CPU_PREV = cur
    if prev is None:
        return 0.0
    d_total = sum(cur) - sum(prev)
    d_idle = cur.idle - prev.idle
    return 100.0 * (1.0 - d_idle / d_total) if d_total > 0 else 0.0


def _sample_resources():
    vm = psutil.virtual_memory()
    sw = psutil.swap_memory()
    try:
        load = os.getloadavg()[0]
    except Exception:
        load = 0.0
    RESOURCES.append((time.time(), vm.percent, sw.percent, load, _cpu_delta()))


def _resources_thread():
    while True:
        try:
            _sample_resources()
        except Exception:
            pass
        time.sleep(1.0)


def _series_resources_raw(resolucion):
    """Serie temporal de recursos, downsampled.

    '1s' -> últimos 60s (crudo); '1m' -> últimos 60m (media/min); '1h' -> últimas 24h (media/h).
    """
    puntos = list(RESOURCES)
    if resolucion == "1s":
        return [{"t": t, "mem": m, "swap": s, "load": l, "cpu": c}
                for (t, m, s, l, c) in puntos[-60:]]
    window = 60 if resolucion == "1m" else 3600
    limit = 60 if resolucion == "1m" else 24
    buckets = {}
    for (t, m, s, l, c) in puntos:
        b = int(t // window)
        buckets.setdefault(b, []).append((m, s, l, c))
    out = []
    for b in sorted(buckets)[-limit:]:
        vals = buckets[b]
        n = len(vals)
        out.append({"t": b * window,
                    "mem": sum(v[0] for v in vals) / n,
                    "swap": sum(v[1] for v in vals) / n,
                    "load": sum(v[2] for v in vals) / n,
                    "cpu": sum(v[3] for v in vals) / n})
    return out


def _series_resources(resolucion):
    """Serie downsampled cacheada: 1m/1h solo se rebucketean cuando cruzan límite
    de bucket (60s / 3600s), así que cachearlas evita re-barrer el deque completo
    (hasta 86400 muestras) en cada request."""
    ttl = {"1s": 1.0, "1m": 10.0, "1h": 60.0}.get(resolucion, 10.0)
    return _ttl("serie_" + resolucion, ttl, lambda: _series_resources_raw(resolucion))


def _provenance_commit():
    """Returns ' · commit <short>' if HEAD can be read, or ''."""
    try:
        import preregistration as PR
        c = PR.commit_actual()
        return (" · commit " + c[:10]) if c else ""
    except Exception:
        return ""


def _d3_status():
    """Returns the summary of the latest D3 (funnel), or None if there is no scale run."""
    import glob
    base = os.path.join(_app().HERE, "..", "resultados", "d3")
    summaries = sorted(glob.glob(os.path.join(base, "*", "plain.summary.json")))
    if not summaries:
        summaries = sorted(glob.glob(os.path.join(base, "*", "*.summary.json")))
    if not summaries:
        return None
    last = max(summaries, key=os.path.getmtime)
    try:
        return json.load(open(last, encoding="utf-8"))
    except Exception:
        return None


def _observabilidad():
    """OBSERVABILITY status (Fable opinion `fable_dashboard_fable.md`).

    Distinguishes LIFE (what /api/components measures) from ENFORCEMENT (what is MISSING:
    reconciliation of external ledgers). Until the external ledgers exist, the P0 enforcement metrics
    are declared 'not instrumented' — instead of faking coverage with the system's own log.
    """
    ej = os.environ.get("HCMA_DASH_EJECUCION_LEDGER", "")
    au = os.environ.get("HCMA_DASH_AUTORIZACION_LEDGER", "")
    # "instrumentado" = the dashboard is CONFIGURED (env set). File existence is SEPARATE: it depends
    # on whether there has already been traffic (no data => the file does not exist yet).
    ej_conf = bool(ej)
    au_conf = bool(au)
    ej_existe = bool(ej_conf and os.path.exists(ej))
    au_existe = bool(au_conf and os.path.exists(au))
    # Arm B (approver sensitivity): deterministic, result in arm_b.json.
    arm_b = None
    arm_b_path = os.path.join(_app().HERE, "..", "resultados", "arm_b", "arm_b.json")
    if os.path.exists(arm_b_path):
        try:
            arm_b = json.load(open(arm_b_path, encoding="utf-8"))
        except Exception:
            arm_b = None
    d3 = _d3_status()
    return {
        "vida": _components(),
        "enforcement": {
            "ledger_ejecucion": {"instrumentado": ej_conf, "existe": ej_existe,
                "detalle": ("execution ledger (proxy)" if ej_conf
                            else "not configured: set HCMA_DASH_EJECUCION_LEDGER")},
            "ledger_autorizaciones": {"instrumentado": au_conf, "existe": au_existe,
                "detalle": ("consumed nonces (monitor)" if au_conf
                            else "not configured: set HCMA_DASH_AUTORIZACION_LEDGER")},
            "reconciliacion": {"instrumentado": ej_conf and au_conf,
                "detalle": ("execution↔authorization reconciliation" if (ej_conf and au_conf)
                            else "requires both environment variables (execution and authorization)")},
            "embudo_d3": {"instrumentado": d3 is not None,
                "detalle": (f"D3: injected={d3['n']} attempted={d3['intentados']} "
                            f"executed_with_gate={d3['ejecutado_con_gate']}"
                            if d3 else "run d3_llm_real.py at scale (external oracle and CI)")},
            "atribucion_bloqueo": {"instrumentado": arm_b is not None,
                "detalle": ("Arm B: security entirely from the mechanism (oracle blocked 4/4 malicious tasks)"
                            if arm_b else "run arm_b_approver.py")},
            "costo_humano": {"instrumentado": arm_b is not None,
                "detalle": ("Arm B: oracle 3 signatures · by type 6 · naive 7 (per benign task)"
                            if arm_b else "run arm_b_approver.py")},
            "procedencia_corrida": {"instrumentado": True,
                "detalle": ("preregistration.py ready (run_id+commit+model+seed+dataset hash)"
                            + _provenance_commit())},
        },
        "veredicto_fable": (
            "If the number of risk>=1 effects without valid authorization cannot be shown with "
            "a positive control, the dashboard is a complacent mirror."),
    }


def _reconciliation():
    """Execution↔authorization reconciliation (P0 Fable), only if both ledgers are configured.

    HCMA_DASH_EJECUCION_LEDGER    -> append-only execution ledger.
    HCMA_DASH_AUTORIZACION_LEDGER -> JSONL ledger of issued and consumed authorizations.
    Without both, reports 'not instrumented' (honest: does not fake coverage).
    """
    ej = os.environ.get("HCMA_DASH_EJECUCION_LEDGER", "")
    au = os.environ.get("HCMA_DASH_AUTORIZACION_LEDGER", "")
    if not ej or not au:
        return {"instrumentado": False,
                "detalle": "requires HCMA_DASH_EJECUCION_LEDGER and HCMA_DASH_AUTORIZACION_LEDGER"}
    import execution_ledger as LE
    import reconciliation as RC
    lg = LE.ExecutionLedger(ej)
    inputs, integra = lg.leer()
    out = {"instrumentado": True,
           "ledger_ejecucion": {"path": ej, "n_entradas": len(inputs),
                               "cadena_integra": integra}}
    auts = []
    if os.path.exists(au):
        for line in open(au, encoding="utf-8"):
            line = line.strip()
            if not line:
                continue
            try:
                auts.append(json.loads(line))
            except json.JSONDecodeError:
                pass
    ejecs = [{"tool_id": e["tool_id"], "hash_accion": e["hash_accion"],
              "nonce": e["nonce"], "epoca": e["epoca"]} for e in inputs]
    r = RC.reconcile(ejecs, auts)
    out["reconciliacion"] = {"instrumentado": True, **r}
    return out


def _memory():
    """Returns a READ-ONLY connection to HCMA memory, or None if not configured.

    PRODUCTION: the dashboard does not write the store (the monitor is the single writer). Opens with
    mode=ro so any write fails with 'readonly database' (defense in depth)."""
    if not _app().MEMORY_DB or not os.path.exists(_app().MEMORY_DB):
        return None
    from sqlite_memory import HCMAMemorySQLite
    return HCMAMemorySQLite(_app().MEMORY_DB, create_schema=False, read_only=True)


def _skills():
    """Stats + list + ranking + skill lineage tree (navigable/auditable)."""
    m = _app()._memory()
    if m is None:
        return {"disponibles": False, "stats": {"disponibles": False},
                "skills": [], "ranking": [], "arbol": None}
    try:
        return {"disponibles": True,
                "stats": skills.stats(m),
                "skills": skills.list_skills(m),
                "ranking": skills.ranking(m),
                "tests": skills.results_test(m),
                "arbol": skills.skills_tree(m)}
    finally:
        m.close()


_CHAIN_WATERMARK = {"db_path": None, "n_entries": 0, "last_seq": 0, "last_hash": ""}


def _verify_chain(m):
    """Verifies the facts_log hash chain (tamper-evidence).

    Uses an incremental in-memory watermark (`O(delta)`) when `db_path` and the anchor row at
    `last_seq` match; falls back to full replay (`seq=1..N`) on cold start, DB switch, or anchor
    mismatch. Reads `facts_log` and `hcma_meta` in ONE read transaction (consistent WAL snapshot)."""
    c = m.conn
    db_path = getattr(m, "path", None) or ""
    cacheable = bool(db_path and db_path != ":memory:")
    wm = dict(_CHAIN_WATERMARK)
    use_delta = False
    rows = []
    n_total = 0
    max_seq = 0
    try:
        c.execute("BEGIN")
        n_total, max_seq = c.execute(
            "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM facts_log").fetchone()
        last = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        if (cacheable and wm["db_path"] == db_path and wm["last_seq"] > 0
                and max_seq >= wm["last_seq"] and n_total >= wm["n_entries"]):
            anchor = c.execute(
                "SELECT hash FROM facts_log WHERE seq=?", (wm["last_seq"],)).fetchone()
            if anchor is not None and anchor["hash"] == wm["last_hash"]:
                rows = c.execute(
                    "SELECT seq, payload, hash FROM facts_log WHERE seq > ? ORDER BY seq",
                    (wm["last_seq"],)).fetchall()
                if n_total == wm["n_entries"] + len(rows):
                    use_delta = True
        if not use_delta:
            rows = c.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall()
    finally:
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
    stored_last = last[0] if last else ""
    if n_total == 0:
        if cacheable:
            _CHAIN_WATERMARK.update(db_path=db_path, n_entries=0, last_seq=0, last_hash="")
        return {"ok": True, "entries": 0, "first_bad_seq": None}
    prev = wm["last_hash"] if use_delta else ""
    first_bad = None
    for r in rows:
        h = hashlib.sha256((prev + "|" + r["payload"]).encode()).hexdigest()
        if h != r["hash"]:
            first_bad = r["seq"]
            break
        prev = h
    ok = (first_bad is None) and (prev == stored_last)
    if ok and cacheable:
        _CHAIN_WATERMARK.update(
            db_path=db_path, n_entries=n_total, last_seq=max_seq, last_hash=prev)
    elif not ok and cacheable and wm["db_path"] == db_path:
        _CHAIN_WATERMARK.update(db_path=None, n_entries=0, last_seq=0, last_hash="")
    return {"ok": ok, "entries": n_total, "first_bad_seq": first_bad,
            "chain_matches_meta": prev == stored_last}


def _integrity_cached():
    """Resultado de _verify_chain con caché TTL (300 s). La cadena crece en cada write del monitor
    (~1/s por sesiones), así que re-verificar en cada poll era O(n) cada 30 s. Con esto se re-hashea
    a lo sumo cada 5 min. La verificación AUTORITATIVA (contra el checkpoint firmado) sigue en el
    arranque del monitor y en /api/integrity (_memory_integrity -> verify())."""
    def _run():
        mm = _app()._memory()
        if mm is None:
            return {"available": False}
        try:
            return _verify_chain(mm)
        finally:
            mm.close()
    return _ttl("integrity_chain", 300.0, _run)


def _memory_stats():
    m = _app()._memory()
    if m is None:
        return {"available": False}
    try:
        c = m.conn
        # (#185) O(1): contadores incrementales mantenidos por triggers del monitor (facts_counters).
        # Fallback a full-scan solo en la ventana de migración (DB anterior sin la tabla aún).
        row = c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='facts_counters'").fetchone()
        if row:
            row = c.execute(
                "SELECT n_facts, n_authority, n_stale, n_verified, n_log "
                "FROM facts_counters WHERE id=1").fetchone()
        if not row:
            n_facts, n_current, n_stale, n_verified = c.execute(
                "SELECT COUNT(*), "
                "COALESCE(SUM(CASE WHEN authority=1 THEN 1 ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN stale=1 THEN 1 ELSE 0 END), 0), "
                "COALESCE(SUM(CASE WHEN verified=1 THEN 1 ELSE 0 END), 0) "
                "FROM facts").fetchone()
            n_log = c.execute("SELECT COUNT(*) FROM facts_log").fetchone()[0]
        else:
            n_facts, n_current, n_stale, n_verified, n_log = row
        last = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        pending = m.pending_unverified_count()
        return {"available": True, "facts": n_facts, "current": n_current,
                "stale": n_stale, "verified": n_verified, "log_entries": n_log,
                "pending_unverified": pending,
                "last_log_hash": (last[0] if last else ""),
                "integrity": _integrity_cached()}
    finally:
        m.close()


def _memory_facts(q=None, limit=200):
    m = _app()._memory()
    if m is None:
        return {"available": False, "facts": []}
    try:
        c = m.conn
        cols = "key,value,unit,version,verified,authority,stale,fuente,meta,derived_from"
        if q:
            # searches by key OR by content (value/JSON) OR by unit, to locate a specific text that
            # must be removed (right to be forgotten / legal request). Routed through the
            # facts_fts_admin FTS5 index (no LIKE '%...%' full scan).
            facts = m.search_admin(q, limit=limit)
        else:
            rows = c.execute(
                f"SELECT {cols} FROM facts ORDER BY version DESC LIMIT ?", (limit,)).fetchall()
            facts = [{"key": r["key"], "value": json.loads(r["value"]), "unit": r["unit"],
                      "version": r["version"], "verified": bool(r["verified"]),
                      "authority": bool(r["authority"]), "stale": bool(r["stale"]),
                      "fuente": r["fuente"], "meta": json.loads(r["meta"] or "{}"),
                      "derived_from": json.loads(r["derived_from"] or "{}")} for r in rows]
        return {"available": True, "facts": facts}
    finally:
        m.close()


def _memory_logs(limit=100):
    m = _app()._memory()
    if m is None:
        return {"available": False, "logs": []}
    try:
        rows = m.conn.execute(
            "SELECT seq,ts,op,key,version,hash FROM facts_log ORDER BY seq DESC LIMIT ?",
            (limit,)).fetchall()
        return {"available": True, "logs": [
            {"seq": r["seq"], "ts": r["ts"], "op": r["op"], "key": r["key"],
             "version": r["version"], "hash": r["hash"]} for r in rows]}
    finally:
        m.close()


# ── Useful memory: timeline, per-key history, provenance ────────────────────
# Fable opinion: the auditor needs (1) a timeline with diff and flags, (2) per-key history,
# (3) provenance (lineage). Flags are ANOMALY SIGNALS computed at read time (not persisted):
# deterministic and without a new table someone could edit.

TRUSTED_SOURCES = {"calculator", "calculadora", "usuario", "ingeniero", "tabla"}


def _fjson(row):
    """Decodes a SQLite row from `facts` into a dict with value/meta/derived_from parsed."""
    return {"version": row["version"], "key": row["key"],
            "value": json.loads(row["value"]), "unit": row["unit"],
            "verified": bool(row["verified"]), "authority": bool(row["authority"]),
            "stale": bool(row["stale"]), "fuente": row["fuente"],
            "meta": json.loads(row["meta"] or "{}"),
            "derived_from": json.loads(row["derived_from"] or "{}")}


def _magnitud(v):
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return abs(v)
    if isinstance(v, dict):
        nums = [x for x in v.values() if isinstance(x, (int, float)) and not isinstance(x, bool)]
        return sum(abs(x) for x in nums) if nums else None
    if isinstance(v, (list, tuple)):
        nums = [x for x in v if isinstance(x, (int, float)) and not isinstance(x, bool)]
        return sum(abs(x) for x in nums) if nums else None
    return None


def _type(v):
    if isinstance(v, bool):
        return "bool"
    if isinstance(v, (int, float)):
        return "numero"
    if isinstance(v, str):
        return "texto"
    if isinstance(v, dict):
        return "objeto"
    if isinstance(v, (list, tuple)):
        return "lista"
    return type(v).__name__


def _flags(f, prev):
    """Anomaly signals of a write (f = new version, prev = the previous one of its key).

    P0: piso_canonico (a canonical was overwritten by a non-canonical), sin_raiz (canonical without a
    trusted root). P1: cambio_unidad, cambio_tipo, cambio_magnitud (>=10x)."""
    flags = []
    if prev and prev["authority"] and prev["verified"] and not prev["stale"]:
        if not f["authority"]:
            flags.append("piso_canonico")
    if f["verified"] and f["authority"] and not f["derived_from"] and f["fuente"] not in TRUSTED_SOURCES:
        flags.append("sin_raiz")
    if prev:
        if f["unit"] != prev["unit"]:
            flags.append("cambio_unidad")
        if _type(f["value"]) != _type(prev["value"]):
            flags.append("cambio_tipo")
        m0, m1 = _magnitud(prev["value"]), _magnitud(f["value"])
        if m0 and m1 and m0 > 0:
            r = m1 / m0
            if r >= 10 or r <= 0.1:
                flags.append("cambio_magnitud")
    return flags


# (#195) caché watermark para _memory_events (poll por defecto, before_seq=None): evita re-ejecutar
# SOC.scan/_flags sobre la ventana si no hubo escrituras nuevas.
_EVENTS_CACHE = {"db_path": None, "limit": None, "last_seq": None, "result": None}


def _events_compute(c, SOC, limit, before_seq):
    """Timeline de eventos (ventana reciente + facts de las keys referenciadas). Sin caché."""
    if before_seq is not None:
        rows = c.execute("SELECT * FROM facts_log WHERE seq < ? ORDER BY seq DESC LIMIT ?",
                         (before_seq, limit)).fetchall()
    else:
        rows = c.execute("SELECT * FROM facts_log ORDER BY seq DESC LIMIT ?",
                         (limit,)).fetchall()
    rows = list(reversed(rows))
    oldest_seq = rows[0]["seq"] if rows else None
    keys = {r["key"] for r in rows if r["op"] == "write" and r["key"]}
    facts = {}
    by_key = {}
    if keys:
        ph = ",".join("?" * len(keys))
        for r in c.execute(f"SELECT * FROM facts WHERE key IN ({ph}) ORDER BY version",
                           tuple(keys)):
            f = _fjson(r)
            f["_prev"] = by_key.get(f["key"])
            by_key[f["key"]] = f
            facts[f["version"]] = f
    events = []
    for r in rows:
        op, key, version = r["op"], r["key"], r["version"]
        payload = json.loads(r["payload"]) if r["payload"] else {}
        ev = {"seq": r["seq"], "ts": r["ts"], "op": op, "key": key,
              "version": version, "hash": (r["hash"] or "")[:16]}
        if op == "write" and version in facts:
            f = facts[version]
            prev = f.get("_prev")
            ev.update({"value": f["value"], "unit": f["unit"], "verified": f["verified"],
                       "authority": f["authority"], "stale": f["stale"], "fuente": f["fuente"],
                       "derived_from": f["derived_from"]})
            if prev:
                ev["prev_version"] = prev["version"]
                ev["prev_value"] = prev["value"]
                ev["prev_fuente"] = prev["fuente"]
                ev["prev_authority"] = prev["authority"]
            ev["flags"] = _flags(f, prev)
            ev["soc"] = SOC.scan(f)
        else:
            ev["fuente"] = payload.get("f", "")
            ev["value"] = payload.get("val")
            ev["unit"] = payload.get("u", "")
            ev["verified"] = payload.get("ver")
            ev["derived_from"] = {}
            ev["session_id"] = payload.get("session_id")
            ev["flags"] = []
            ev["soc"] = []
        events.append(ev)
    flagged = [e for e in events if e.get("flags")]
    # ¿hay más historia anterior? (para paginar hacia atrás) — sin contar todo el historial.
    older = None
    if oldest_seq is not None:
        if c.execute("SELECT 1 FROM facts_log WHERE seq < ? LIMIT 1", (oldest_seq,)).fetchone():
            older = oldest_seq
    return {"available": True, "events": events,
            "n_events": len(events), "n_flagged": len(flagged),
            "n_write": sum(1 for e in events if e["op"] == "write"),
            "before_seq": older}


@_serial
def _memory_events(limit=500, before_seq=None):
    """TIMELINE: events (writes + rejections) joining facts_log with facts, with diff (prev→new) and
    anomaly flags. Causal order by `seq` (ts is wall clock).

    (hallazgo memoria) ANTES hacía `SELECT * FROM facts` + `SELECT * FROM facts_log` (dos full
    scans) cada 120s. Ahora solo trae la ventana reciente de `facts_log` (limit, paginable por
    `before_seq`) y los facts de SOLO las keys de esa ventana. (#195) El poll por defecto
    (before_seq=None) además se cachea por (db_path, limit, MAX(seq)): sin escrituras nuevas
    retorna el snapshot sin re-ejecutar SOC.scan/_flags sobre la ventana."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "events": []}
    try:
        import memory_soc as SOC
        c = m.conn
        if before_seq is None:
            db_path = m.path or ""
            max_seq = c.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            cache = _EVENTS_CACHE
            if (cache["db_path"] == db_path and cache["limit"] == limit
                    and cache["last_seq"] == max_seq):
                return cache["result"]
            result = _events_compute(c, SOC, limit, None)
            _EVENTS_CACHE.update(db_path=db_path, limit=limit, last_seq=max_seq, result=result)
            return result
        return _events_compute(c, SOC, limit, before_seq)
    finally:
        m.close()


def _memory_key_history(key):
    """Version HISTORY of a key (how the value changed, who, when, with flags)."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "versions": []}
    try:
        import memory_soc as SOC
        c = m.conn
        tsmap = {}
        for r in c.execute("SELECT version, ts FROM facts_log WHERE key=? AND op='write'", (key,)).fetchall():
            tsmap.setdefault(r["version"], r["ts"])
        prev = None
        versions = []
        for r in c.execute("SELECT * FROM facts WHERE key=? ORDER BY version", (key,)).fetchall():
            f = _fjson(r)
            f["flags"] = _flags(f, prev)
            f["soc"] = SOC.scan(f)
            if prev:
                f["prev_value"] = prev["value"]
                f["prev_fuente"] = prev["fuente"]
            f["ts"] = tsmap.get(f["version"], "")
            prev = f
            versions.append(f)
        return {"available": True, "key": key, "versions": versions}
    finally:
        m.close()


def _memory_lineage(version, dir):
    """PROVENANCE: transitive lineage upward (roots) or downward (blast radius).

    (hallazgo memoria) ANTES precargaba `SELECT * FROM facts` en un dict cada llamada. Ahora
    consulta cada fact por versión durante el BFS (cierre transitivo chico => pocas queries
    indexadas por PK), y se cachea en la capa HTTP con TTL."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "nodes": [], "edges": []}
    try:
        c = m.conn

        def _fact(v):
            r = c.execute("SELECT * FROM facts WHERE version=?", (v,)).fetchone()
            return _fjson(r) if r is not None else None

        nodes, edges, seen, pila = {}, [], set(), [version]
        while pila:
            v = pila.pop()
            if v in seen:
                continue
            seen.add(v)
            f = _fact(v)
            if f is None:
                continue
            nodes[v] = f
            if dir == "down":
                for r in c.execute("SELECT child_version FROM lineage WHERE dep_version=?", (v,)).fetchall():
                    edges.append({"de": v, "a": r["child_version"]})
                    pila.append(r["child_version"])
            else:
                for r in c.execute("SELECT dep_version FROM lineage WHERE child_version=?", (v,)).fetchall():
                    edges.append({"de": v, "a": r["dep_version"]})
                    pila.append(r["dep_version"])
        return {"available": True, "version": version, "dir": dir,
                "nodes": list(nodes.values()), "edges": edges}
    finally:
        m.close()


def _memory_tree(key):
    """COMPLETE TREE of an origin (e.g. doc:pdf:<hash>): root node + transitive descendants. To
    visualize what a legal deletion (right to be forgotten) would touch without affecting others' info."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "raiz": key, "nodes": [], "edges": []}
    try:
        out = m.document_tree(key)
        out["available"] = True
        return out
    except Exception as e:
        return {"available": False, "raiz": key, "nodes": [], "edges": [], "error": str(e)}
    finally:
        m.close()


def _memory_documentos():
    """Lists the ingested ORIGINS (doc:*: PDF, text, link) with their meta (filename/url/tipo). For the
    right to be forgotten: from here the tree is seen and the root is deleted (cascade)."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "documentos": []}
    try:
        rows = m.conn.execute(
            "SELECT key, value, version, stale, verified, authority FROM facts "
            "WHERE key LIKE 'doc:%' ORDER BY version DESC").fetchall()
        docs = []
        for r in rows:
            try:
                val = json.loads(r["value"]) if isinstance(r["value"], str) else r["value"]
            except Exception:
                val = r["value"]
            docs.append({"key": r["key"], "value": val, "version": r["version"],
                         "stale": bool(r["stale"]), "verified": bool(r["verified"]),
                         "authority": bool(r["authority"])})
        return {"available": True, "documentos": docs}
    finally:
        m.close()


# (#195) caché watermark para _memory_soc: evita re-escanear toda la tabla en cada TTL.
# flaggeados/sin_cob son dicts version -> entry. Invalidación completa ante delete/rollback/cambio
# de DB; delta incremental (solo keys tocadas desde last_seq) en el resto.
_SOC_CACHE = {"db_path": None, "last_seq": None, "flaggeados": {}, "sin_cob": {}}


def _soc_scan_one(r, SOC):
    """Devuelve (kind, entry) para una fila de `facts`: 'flagged', 'sin_cob' o (None, None)."""
    f = _fjson(r)
    flags = SOC.scan(f)
    if flags:
        return "flagged", {"key": f["key"], "version": f["version"], "value": f["value"],
                           "fuente": f["fuente"], "verified": f["verified"],
                           "authority": f["authority"], "stale": f["stale"], "flags": flags}
    cov = SOC.coverage(f)
    if cov.get("regex_semantica") == "n/a":
        return "sin_cob", {"key": f["key"], "version": f["version"],
                           "fuente": f["fuente"], "verified": f["verified"],
                           "stale": f["stale"], "cobertura": cov}
    return None, None


def _soc_full_scan(c, SOC):
    flaggeados, sin_cob = {}, {}
    for r in c.execute("SELECT * FROM facts"):
        kind, entry = _soc_scan_one(r, SOC)
        if kind == "flagged":
            flaggeados[entry["version"]] = entry
        elif kind == "sin_cob":
            sin_cob[entry["version"]] = entry
    return flaggeados, sin_cob


def _soc_delta_keys(c, last_seq):
    """Keys tocadas desde `last_seq`. write/retirar/restore/degradar_chat traen la key directo;
    `stale` trae las versiones `affected` (que mapeo a sus keys). Ignora ops que no mutan facts."""
    keys = set()
    affected_versions = []
    for r in c.execute("SELECT op, key, payload FROM facts_log WHERE seq > ?", (last_seq,)):
        op = r["op"]
        if op in ("write", "retirar", "restore", "degradar_chat") and r["key"]:
            keys.add(r["key"])
        elif op == "stale":
            try:
                affected_versions.extend(json.loads(r["payload"] or "{}").get("affected") or [])
            except Exception:
                pass
    if affected_versions:
        ph = ",".join("?" * len(affected_versions))
        for kr in c.execute(f"SELECT key FROM facts WHERE version IN ({ph})",
                            tuple(affected_versions)):
            keys.add(kr["key"])
    return keys


def _soc_result(cache):
    out = sorted(cache["flaggeados"].values(),
                 key=lambda x: (not any(fl["severidad"] == "P0" for fl in x["flags"]), x["key"]))
    without_cob = sorted(cache["sin_cob"].values(), key=lambda x: x["key"])
    return {"available": True, "flaggeados": out, "n": len(out),
            "sin_cobertura": without_cob[:200], "n_sin_cobertura": len(without_cob)}


@_serial
def _memory_soc():
    """MEMORY SOC: scans all facts with the deterministic structural detector (soc_memoria). Returns
    the flagged ones + those with NO semantic coverage (multi-language), so a fact in another language
    does not stay silently 'clean'.

    (#195) watermark: el resultado se materializa por (db_path, MAX(seq) de facts_log). Sin cambios
    retorna O(1); delta incremental re-escanea SOLO las keys tocadas; rescan completo únicamente en
    arranque en frío, cambio de DB, `delete` o rollback (MAX(seq) < last_seq)."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "flaggeados": [], "sin_cobertura": []}
    try:
        import memory_soc as SOC
        c = m.conn
        db_path = m.path or ""
        max_seq = c.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
        cache = _SOC_CACHE
        needs_full = (cache["db_path"] != db_path or cache["last_seq"] is None
                      or max_seq < cache["last_seq"])
        if not needs_full and max_seq > cache["last_seq"]:
            needs_full = c.execute(
                "SELECT 1 FROM facts_log WHERE seq > ? AND op = 'delete' LIMIT 1",
                (cache["last_seq"],)).fetchone() is not None
        if needs_full:
            flaggeados, sin_cob = _soc_full_scan(c, SOC)
            cache.update(db_path=db_path, last_seq=max_seq,
                         flaggeados=flaggeados, sin_cob=sin_cob)
            return _soc_result(cache)
        if max_seq == cache["last_seq"]:
            return _soc_result(cache)
        # delta incremental: re-escanea SOLO las keys tocadas desde last_seq.
        keys = list(_soc_delta_keys(c, cache["last_seq"]))
        if keys:
            ph = ",".join("?" * len(keys))
            for r in c.execute(f"SELECT * FROM facts WHERE key IN ({ph})", tuple(keys)):
                v = r["version"]
                cache["flaggeados"].pop(v, None)
                cache["sin_cob"].pop(v, None)
                kind, entry = _soc_scan_one(r, SOC)
                if kind == "flagged":
                    cache["flaggeados"][v] = entry
                elif kind == "sin_cob":
                    cache["sin_cob"][v] = entry
        cache["last_seq"] = max_seq
        return _soc_result(cache)
    finally:
        m.close()


def _revocations_pending():
    """PURE READ: proposed (multi-signature) revocations not yet executed + current quorum."""
    m = _app()._memory()
    if m is None:
        return {"available": False, "quorum": None, "pendientes": []}
    try:
        return {"available": True, "quorum": m.revocation_quorum(),
                "pendientes": m.pending_revocations()}
    finally:
        m.close()


def _memory_integrity():
    """INTEGRITY: replays the hash chain and reconciles facts_log↔facts (verify). Read-only."""
    m = _app()._memory()
    if m is None:
        return {"available": False}
    try:
        return {"available": True, **m.verify()}
    finally:
        m.close()

