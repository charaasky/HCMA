#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Estado read-only de los servicios HCMA (systemd) + control de ciclo de vida.

Dos responsabilidades separadas y con privilegios distintos:

1. `service_status()` — READ-ONLY, sin root. Responde tres preguntas sin abrir
   shell:
     - "¿está vivo?"            -> ActiveState / SubState / Result / NRestarts
     - "¿por qué falló?"        -> ExecMainStatus (código de salida) + Result
     - "¿está trabajando o quieto?" -> CPU% sobre la última ventana de sampleo
       (delta de CPU por proceso, psutil) + memoria actual/pico (crecimiento => posible fuga).
   Usa `systemctl show` (legible por cualquier usuario) y NO requiere sudo.

   El journal del sistema (el texto del traceback) NO es legible sin el grupo
   `systemd-journal`/`adm`. Si no se puede leer, se declara `journal_legible=False`
   en vez de inventar errores. Solo se intenta leer el journal de servicios NO
   sanos (Result != success, inactivos o con reinicios), para no pagar el costo
   en los sanos.

2. `service_action(service, action)` — ÚNICA entrada con efecto. Delega en
   `/usr/local/sbin/hcma-ctl` vía `sudo -n` (NOPASSWD con allowlist cerrado).
   El allowlist se valida AQUÍ también (defensa en profundidad): nunca se lanza
   `systemctl` arbitrario desde el dashboard. Sin el helper instalado, falla
   cerrado con mensaje claro.

`service_status` nunca lanza (fail-open: observar no puede romper lo observado).
`service_action` devuelve un dict {ok, error|detalle} y nunca lanza.
"""
import os
import subprocess
import sys
import threading
import time

SERVICES = [
    "hcma-monitor",
    "hcma-proxy",
    "hcma-firecracker",
    "hcma-px-motor",
    "hcma-px-watcher",
    "hcma-llm-egress",
    "hcma-audit-watcher",
    "hcma-dashboard",
    # (issue #225) servicios faltantes en el panel de salud (read-only):
    "hcma-signer",
    "hcma-mcp-egress",
    "hcma-dense",
    "hcma-cloud-hypervisor",
    "hcma-llm-vsock-forward",
]

# Servicios cuyo ciclo de vida el dashboard puede controlar (excluye el dashboard,
# que ya tiene su propio /api/restart de auto-reinicio).
CONTROLLABLE_SERVICES = [
    "hcma-monitor",
    "hcma-proxy",
    "hcma-firecracker",
    "hcma-px-motor",
    "hcma-px-watcher",
    "hcma-llm-egress",
    "hcma-audit-watcher",
]

# Servicios cuyo CICLO DE VIDA (stop/restart/start) degrada la DETECCIÓN (la capa que vigila al
# agente). No es una acción de un solo admin: exige quórum firmado (acciones gobernadas
# `detener_servicio`/`reiniciar_servicio`/`iniciar_servicio`). #132: `restart` repetido agota el
# StartLimit de systemd y deja la unidad en `failed` (DoS). La defensa real está en `hcma-ctl`
# (root) + sudoers; esta lista es la misma clasificación, en profundidad.
DETECTION_SERVICES = {
    "hcma-monitor",
    "hcma-px-motor",
    "hcma-px-watcher",
    "hcma-audit-watcher",
}

ACTIONS = {"restart", "start", "stop"}

_PROPS = [
    "ActiveState", "SubState", "Result", "ExecMainStatus", "NRestarts",
    "ActiveEnterTimestamp", "MainPID", "MemoryCurrent", "MemoryPeak",
    "CPUUsageNSec", "WatchdogUSec", "UnitFileState", "LoadState",
]

# Cache del CPU% (delta entre dos muestras). Protegido: el dashboard es
# ThreadingHTTPServer, así que /api/services puede correr en paralelo.
_CPU_CACHE = {}
_CPU_LOCK = threading.Lock()


def _show(svc):
    """systemctl show de un servicio -> dict de propiedades. {} si falla."""
    try:
        r = subprocess.run(
            ["systemctl", "show", svc, "--property=" + ",".join(_PROPS)],
            capture_output=True, text=True, timeout=5)
    except Exception:
        return {}
    if r.returncode != 0:
        return {}
    out = {}
    for line in r.stdout.splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            out[k] = v
    return out


_SHOW_CACHE = {}
_SHOW_LOCK = threading.Lock()
_SHOW_TTL = 15.0
# (#230) single-flight por servicio: N requests simultáneos a /api/services ejecutan UN solo
# `systemctl show` por unidad (no N subprocesos).
_SHOW_LOCKS = {}
_SHOW_LOCKS_LOCK = threading.Lock()


def _show_cached(svc):
    """systemctl show cacheado con single-flight (el estado no cambia cada request; TTL 15s).

    (issue #225) NO se cachea el `{}` de un fallo/timeout transitorio de `systemctl show`: un
    servicio sano no debe reportarse caído durante toda la ventana por UN timeout aislado.
    (issue #230) el `systemctl show` se ejecuta BAJO un lock por servicio, no en paralelo."""
    now = time.monotonic()
    with _SHOW_LOCK:
        ent = _SHOW_CACHE.get(svc)
        if ent is not None and now - ent[0] < _SHOW_TTL:
            return ent[1]
    with _SHOW_LOCKS_LOCK:
        lk = _SHOW_LOCKS.get(svc)
        if lk is None:
            lk = _SHOW_LOCKS[svc] = threading.Lock()
    with lk:
        # doble chequeo bajo el lock por servicio: otro hilo pudo haber completado el show.
        now = time.monotonic()
        with _SHOW_LOCK:
            ent = _SHOW_CACHE.get(svc)
            if ent is not None and now - ent[0] < _SHOW_TTL:
                return ent[1]
        s = _show(svc)
        if s:
            with _SHOW_LOCK:
                _SHOW_CACHE[svc] = (now, s)
        return s


def _to_int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _cpu_delta_pid(svc, pid):
    """CPU% sobre la ventana entre dos muestras, vía psutil sobre el MainPID (fresco)."""
    if not pid:
        return None
    try:
        import psutil
        t = psutil.Process(pid).cpu_times()
        sec = t.user + t.system
    except Exception:
        return None
    now = time.monotonic()
    with _CPU_LOCK:
        prev = _CPU_CACHE.get(svc)
        _CPU_CACHE[svc] = (now, sec)
        if prev is None:
            return None
        p_now, p_sec = prev
        dt = now - p_now
        if dt <= 0 or sec < p_sec:  # reinicio: el acumulado bajó
            return None
        return round(max(0.0, (sec - p_sec) / dt * 100.0), 2)


def _can_read_journal():
    """¿Este proceso puede leer el journal del sistema (otros usuarios)?"""
    try:
        import grp
        want = {g.gr_gid for g in (grp.getgrnam("systemd-journal"), grp.getgrnam("adm"))
                if g is not None}
        return bool(want & set(os.getgroups()))
    except Exception:
        return False


def _journal_tail(svc, limit=40):
    """Últimas líneas del journal de un servicio (por qué falló/está muerto).

    Intenta leer directo (si el proceso está en adm/systemd-journal); si no, por el helper
    privilegiado hcma-ctl (sudo NOPASSWD + allowlist). [] si ninguna vía está disponible.
    """
    if _can_read_journal():
        try:
            r = subprocess.run(
                ["journalctl", "-u", svc, "-n", str(limit), "--no-pager", "-o", "short"],
                capture_output=True, text=True, timeout=5)
            if r.returncode == 0:
                return [l for l in r.stdout.splitlines() if l.strip()]
        except Exception:
            pass
    helper = "/usr/local/sbin/hcma-ctl"
    if os.path.exists(helper):
        try:
            r = subprocess.run(["sudo", "-n", helper, "journal", svc],
                               capture_output=True, text=True, timeout=10)
            if r.returncode == 0:
                return [l for l in r.stdout.splitlines() if l.strip()]
        except Exception:
            pass
    return []


def _parse_active_since(ts):
    """'Thu 2026-11-26 18:25:10 -03' -> epoch; None si no se puede parsear."""
    if not ts or ts == "n/a":
        return None
    try:
        from email.utils import parsedate_to_datetime
        return parsedate_to_datetime(ts).timestamp()
    except Exception:
        return None


def service_status():
    """Estado read-only de todos los servicios HCMA. Nunca lanza."""
    services = []
    journal_legible = _can_read_journal()
    for svc in SERVICES:
        s = _show_cached(svc)
        active = s.get("ActiveState") == "active"
        sub = s.get("SubState") or s.get("ActiveState") or "?"
        result = s.get("Result") or "?"
        exit_status = _to_int(s.get("ExecMainStatus"))
        restarts = _to_int(s.get("NRestarts")) or 0
        mem_mb = round((_to_int(s.get("MemoryCurrent")) or 0) / 1024 / 1024, 1)
        mem_peak_mb = round((_to_int(s.get("MemoryPeak")) or 0) / 1024 / 1024, 1)
        active_since = _parse_active_since(s.get("ActiveEnterTimestamp"))
        uptime_s = None
        if active_since is not None:
            uptime_s = max(0, int(time.time() - active_since))
        sano = active and result == "success" and restarts == 0
        journal = []
        # (issue #225) unidades no instaladas (LoadState=not-found) no disparan `journalctl` en cada
        # poll: no hay journal que leer y es un subproceso inútil por servicio ausente.
        if not sano and s.get("LoadState") != "not-found":
            journal = _journal_tail(svc)
        services.append({
            "service": svc,
            "active": active,
            "sub": sub,
            "result": result,
            "exit_status": exit_status,
            "restarts": restarts,
            "active_since": s.get("ActiveEnterTimestamp"),
            "uptime_s": uptime_s,
            "main_pid": _to_int(s.get("MainPID")),
            "mem_mb": mem_mb,
            "mem_peak_mb": mem_peak_mb,
            "cpu_pct": _cpu_delta_pid(svc, _to_int(s.get("MainPID"))),
            "watchdog": (_to_int(s.get("WatchdogUSec")) or 0) > 0,
            "unit_state": s.get("UnitFileState") or s.get("LoadState"),
            "journal": journal,
        })
    return {"services": services, "journal_readable": journal_legible,
            "journal_helper": os.path.exists("/usr/local/sbin/hcma-ctl")}


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'gobernado': 'governed'}


def _accept_legacy_api_keywords(function):
    """Accept historical keyword names without changing serialized fields."""
    @_api_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_API_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_api_keywords
def service_action(service, action, governed=False):
    """Relanza/mata un servicio HCMA vía helper privilegiado (allowlist cerrado).

    `gobernado=True` indica que la llamada proviene del ejecutor de una ACCIÓN GOBERNADA
    (`detener_servicio`/`reiniciar_servicio`/`iniciar_servicio`) que ya alcanzó quórum firmado; el
    dashboard (gobernado=False) NO puede tocar el ciclo de vida de servicios de DETECCIÓN
    directamente (H4/#129 + #132: un solo admin/XSS no apaga ni reinicia la detección).

    Devuelve {ok: bool, error|detalle: str}. Nunca lanza. Falla cerrado si el helper o el sudoers
    no están instalados.
    """
    if action not in ACTIONS:
        return {"ok": False, "error": f"acción inválida: {action}"}
    if service not in CONTROLLABLE_SERVICES:
        return {"ok": False, "error": f"servicio no controlable: {service}"}
    # H4 (#129) + #132: el ciclo de vida (stop/restart/start) de un servicio de DETECCIÓN exige
    # quórum firmado. Sin la señal gobernada, se rechaza en el dashboard (la frontera real es
    # hcma-ctl + sudoers, defensa en profundidad).
    if service in DETECTION_SERVICES and not governed:
        return {"ok": False, "error":
                f"{action} {service} (detección) exige quórum firmado (acción gobernada)"}
    helper = "/usr/local/sbin/hcma-ctl"
    if not os.path.exists(helper):
        return {"ok": False, "error":
                "control de servicios no instalado: falta /usr/local/sbin/hcma-ctl "
                "(ver architecture/deploy/)"}
    try:
        r = subprocess.run(
            ["sudo", "-n", helper, action, service],
            capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout al controlar el servicio"}
    except Exception as e:
        return {"ok": False, "error": f"no se pudo ejecutar sudo: {e}"}
    if r.returncode != 0:
        msg = (r.stderr or r.stdout or f"exit {r.returncode}").strip()[:500]
        print(f"[servicio] {action} {service} FALLÓ: {msg}", file=sys.stderr, flush=True)
        return {"ok": False, "error": msg}
    detail = (r.stdout or "ok").strip()[:500]
    print(f"[servicio] {action} {service} ok", file=sys.stderr, flush=True)
    return {"ok": True, "detail": detail}


# Historical function names remain available.
_puede_leer_journal = _can_read_journal
_legacy_puede_leer_journal = _puede_leer_journal
