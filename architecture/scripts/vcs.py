#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""vcs.py — Verified Compute Separation (VCS) v0.1.

Abstracción PORTABLE de aislamiento de recursos microarquitectónicos (caché/LLC; futuro ancho de
banda) entre dominios de seguridad. NO es un wrapper de CAT: el contrato es independiente del
fabricante. Ver `docs/vcs_spec.md`.

Principio rector: VCS declara lo **VERIFICADO**, no lo que el hardware **PROMETE**. Un backend nunca
puede elevar el nivel de aislamiento declarado sin evidencia (`verified` solo pasa a True tras
`verify_isolation()`).

Garantías (por garantía, no una sola bandera):
  - CAPACITY_ISOLATION: un dominio no desaloja las líneas de otro. Backend: CAT (AMD QoS / Intel RDT).
  - TIMING_ISOLATION: un dominio no produce perturbación temporal observable en otro. NO la da CAT.
  - VERIFIED: estado de evidencia POR GARANTÍA (requested/available/verified), no una 3.ª modalidad.

Backend inicial: CAT (partición de vías de L3 vía /sys/fs/resctrl). MBA queda como backend
experimental (hipótesis, no garantía — ver docs/vcs_spec.md §6).
"""
import os

RESCTRL = "/sys/fs/resctrl"

CAPACITY_ISOLATION = "CAPACITY_ISOLATION"
TIMING_ISOLATION = "TIMING_ISOLATION"
GUARANTEES = (CAPACITY_ISOLATION, TIMING_ISOLATION)

BACKEND_CAT = "cat"
BACKEND_MBA = "mba"

# estados globales del reporte
ISOLATED = "ISOLATED"
PARTIAL = "PARTIAL"
NOT_ISOLATED = "NOT_ISOLATED"


class VCSUnavailable(RuntimeError):
    """El backend solicitado no está operativo. Fail-closed: no se crea un espacio falso."""


def _read(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except OSError:
        return None


def _resctrl_mounted():
    return os.path.ismount(RESCTRL)


def capability_discovery():
    """Detecta qué backends están OPERATIVOS (no solo anunciados por flags de CPU).

    La presencia de `cat_l3`/`mba` en /proc/cpuinfo NO alcanza: hay que confirmar `resctrl` montado
    y leer las capacidades reales (cbm_mask, num_closids). Sin root, solo lectura.
    """
    caps = {"resctrl_mounted": _resctrl_mounted(), "l3": {}, "mba": {},
            "backends": {BACKEND_CAT: {"available": False, "detail": "resctrl no montado"},
                         BACKEND_MBA: {"available": False, "detail": "resctrl no montado"}}}
    if not caps["resctrl_mounted"]:
        return caps
    l3 = {}
    for k in ("cbm_mask", "min_cbm_bits", "num_closids", "shareable_bits", "sparse_masks"):
        v = _read(f"{RESCTRL}/info/L3/{k}")
        if v is not None:
            l3[k] = v
    caps["l3"] = l3
    mba = {}
    for k in ("num_closids", "bandwidth_gran", "min_bandwidth"):
        v = _read(f"{RESCTRL}/info/MB/{k}")
        if v is not None:
            mba[k] = v
    caps["mba"] = mba
    cat_ok = int(l3.get("num_closids", "0") or "0") >= 2 and bool(l3.get("cbm_mask"))
    caps["backends"][BACKEND_CAT] = {
        "available": cat_ok,
        "detail": f"L3 cbm={l3.get('cbm_mask')} closids={l3.get('num_closids')}",
    }
    mba_ok = int(mba.get("num_closids", "0") or "0") >= 2
    caps["backends"][BACKEND_MBA] = {
        "available": mba_ok,
        "detail": f"MB closids={mba.get('num_closids')} gran={mba.get('bandwidth_gran')}",
    }
    return caps


class CacheSpace:
    """Un espacio de caché (grupo resctrl) ligado a un dominio."""

    def __init__(self, name, domain, levels, policy, backend, group_path):
        self.name = name
        self.domain = domain
        self.levels = list(levels)
        self.policy = policy
        self.backend = backend
        self.group_path = group_path
        # evidencia: garantía -> True SOLO tras verify_isolation() exitoso.
        self._verified = {g: False for g in GUARANTEES}

    def mark_verified(self, garantia):
        if garantia in self._verified:
            self._verified[garantia] = True


def create(domain, *, name=None, cache_levels=("LLC",), policy="partitioned", mask=None):
    """Crea un cache_space (grupo resctrl) para `domain`.

    Fail-closed: sin CAT operativo, lanza VCSUnavailable (no crea un espacio falso). `mask` = máscara
    de vías L3 (hex); por defecto usa el cbm completo (sin partición — el caller debe partir).
    """
    caps = capability_discovery()
    cat = caps["backends"][BACKEND_CAT]
    if not cat["available"]:
        raise VCSUnavailable(f"CAT no operativo: {cat['detail']}")
    name = name or domain
    group = f"{RESCTRL}/{name}"
    os.makedirs(group, exist_ok=True)
    cbm = mask or caps["l3"].get("cbm_mask", "ffff")
    with open(f"{group}/schemata", "w", encoding="utf-8") as f:
        f.write(f"L3:0={cbm}\n")
    return CacheSpace(name, domain, cache_levels, policy, BACKEND_CAT, group)


def assign(space, pid):
    """Asigna un proceso (PID) al cache_space. Devuelve True si se pudo escribir tasks."""
    try:
        with open(f"{space.group_path}/tasks", "w", encoding="utf-8") as f:
            f.write(f"{pid}\n")
        return True
    except OSError:
        return False


def _available(garantia, caps):
    if garantia == CAPACITY_ISOLATION:
        return caps["backends"][BACKEND_CAT]["available"]
    if garantia == TIMING_ISOLATION:
        # CAT no la provee (evidencia: residual +114 ciclos). MBA sin verificar.
        return False
    return False


def _overall(guarantees):
    requested = [g for g, st in guarantees.items() if st["requested"]]
    if not requested:
        return NOT_ISOLATED
    verified = [g for g in requested if guarantees[g]["verified"]]
    if len(verified) == len(requested):
        return ISOLATED
    if verified:
        return PARTIAL
    return NOT_ISOLATED


def audit(space, *, requested=(CAPACITY_ISOLATION,)):
    """VCS_ISOLATION_REPORT: `requested/available/verified` por garantía + estado global.

    `verified` es False salvo que `verify_isolation()` lo haya marcado (fail-closed: un espacio recién
    creado NUNCA se reporta verificado, aunque el backend esté disponible).
    """
    caps = capability_discovery()
    guarantees = {}
    for g in GUARANTEES:
        guarantees[g] = {
            "requested": g in requested,
            "available": _available(g, caps),
            "verified": bool(space._verified.get(g)),
        }
    return {
        "domain": space.domain,
        "backend": space.backend,
        "levels": space.levels,
        "policy": space.policy,
        "guarantees": guarantees,
        "overall_status": _overall(guarantees),
    }


def verify_isolation(space_a, space_b, *, garantia=CAPACITY_ISOLATION):
    """Protocolo de verificación (docs/vcs_spec.md §8, §12): 4 condiciones (idle/control/particionado/
    baseline) con probe+hammer. NO implementado todavía — devuelve evidencia vacía, sin elevar
    `verified` (fail-closed). Es el próximo paso 5 del plan (tests de conformidad automatizados).
    """
    # Placeholder honesto: no se finge verificación. La medición (probe_sz + hammer + resctrl) se
    # cableará acá como el primer conformance test de CAPACITY_ISOLATION.
    return {"verified": False, "detail": "verificación no implementada (fail-closed)", "garantia": garantia}
