#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""vm_config.py — parámetros de la microVM Firecracker (lectura + escritura vía helper).

GET (lectura): lee /var/lib/hcma-firecracker/config.json directamente (es 0644, legible por el
dashboard) y computa las cotas para UX. No requiere sudo ni el helper.

POST (escritura): delega en `/usr/local/sbin/hcma-ctl vm-set <vcpu> <mem_mib> <smt>` vía sudo -n.
El helper es la FRONTERA DE CONFIANZA (valida + escribe atómico + regenera drop-in + reinicia + hace
rollback). El dashboard solo valida tipos para dar un error temprano; sin helper instalado, falla
cerrado.

Cotas (duplicadas del helper por diseño, para UX; la autoridad es el helper):
  vcpu ∈ [1, min(32, nproc)]; mem ∈ [256, MemTotal-2GiB] múltiplo de 64; smt ∈ {true,false}.
"""
import json
import os
import subprocess

CONFIG = "/var/lib/hcma-firecracker/config.json"
HELPER = "/usr/local/sbin/hcma-ctl"


def _memtotal_mib():
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) // 1024
    except Exception:
        pass
    return 0


def _limites():
    return {
        "vcpu_max": min(32, os.cpu_count() or 1),
        "mem_min": 256,
        "mem_max": max(256, _memtotal_mib() - 2048),
    }


def vm_config_actual():
    """Estado actual de la VM + cotas para el dashboard. Nunca lanza."""
    out = {"disponible": False, "limites": _limites()}
    if not os.path.exists(CONFIG):
        return out
    try:
        with open(CONFIG, encoding="utf-8") as f:
            cfg = json.load(f)
        mc = cfg.get("machine-config") or {}
        out.update({
            "disponible": True,
            "vcpu_count": mc.get("vcpu_count"),
            "mem_size_mib": mc.get("mem_size_mib"),
            "smt": bool(mc.get("smt", False)),
        })
    except Exception:
        out["disponible"] = False
    return out


def vm_config_set(vcpu, mem, smt):
    """Actualiza vcpu/mem/smt vía helper privilegiado. Devuelve {ok, error|detalle}. Nunca lanza."""
    # validación temprana de tipos (UX); la autoridad es el helper
    for name, v in (("vcpu_count", vcpu), ("mem_size_mib", mem)):
        if not isinstance(v, int) or isinstance(v, bool) or v < 0:
            return {"ok": False, "error": f"{name} debe ser entero no negativo"}
    if not isinstance(smt, bool):
        return {"ok": False, "error": "smt debe ser booleano"}
    if not os.path.exists(HELPER):
        return {"ok": False, "error":
                "control de VM no instalado: falta /usr/local/sbin/hcma-ctl (ver arquitectura/deploy/)"}
    smt_s = "true" if smt else "false"
    try:
        r = subprocess.run(
            ["sudo", "-n", HELPER, "vm-set", str(vcpu), str(mem), smt_s],
            capture_output=True, text=True, timeout=60)
    except subprocess.TimeoutExpired:
        return {"ok": False, "error": "timeout al aplicar la configuración de la VM"}
    except Exception as e:
        return {"ok": False, "error": f"no se pudo ejecutar sudo: {e}"}
    if r.returncode != 0:
        msg = (r.stderr or r.stdout or f"exit {r.returncode}").strip()[:500]
        return {"ok": False, "error": msg}
    try:
        detalle = json.loads(r.stdout.strip())
        return {"ok": True, "detalle": detalle}
    except Exception:
        return {"ok": True, "detalle": (r.stdout or "ok").strip()[:200]}
