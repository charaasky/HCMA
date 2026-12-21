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
import math
import shutil
import statistics
import subprocess
import tempfile
import time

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


def _finite_number(x):
    """Un número finito real (rechaza `bool`, que en Python es `isinstance(True, (int, float))`)."""
    return (not isinstance(x, bool)) and isinstance(x, (int, float)) and math.isfinite(x)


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
        # evidencia: garantía -> True SOLO tras verify_isolation() exitoso con evidencia válida.
        self._verified = {g: False for g in GUARANTEES}
        # evidencia estructurada por garantía (auditable): la corrida experimental que la produjo.
        self._evidence = {}

    def mark_verified(self, garantia, evidence=None):
        """Marca una garantía verificada SOLO con evidencia estructurada válida.

        `evidence` debe ser un dict con `measurement` (que incluya `residual_partitioned >= 0` y
        `reduction >= threshold`) y `threshold`. Sin evidencia (booleano desnudo) o con evidencia
        inválida NO eleva a `verified=True` — elimina la elevación accidental y ata `audit()` a la
        corrida que la produjo. No reemplaza atestación criptográfica frente a código con acceso al
        mismo proceso, pero hace auditable el origen del `verified`.
        """
        if garantia not in self._verified:
            return False
        if not isinstance(evidence, dict):
            return False
        measurement = evidence.get("measurement")
        if not isinstance(measurement, dict):
            return False
        rp = measurement.get("residual_partitioned", -1)
        if not _finite_number(rp) or rp < 0:
            return False
        threshold = evidence.get("threshold")
        reduction = measurement.get("reduction")
        if not _finite_number(reduction):
            return False
        if threshold is not None and (not _finite_number(threshold) or reduction < threshold):
            return False
        self._verified[garantia] = True
        self._evidence[garantia] = evidence
        return True


def create(domain, *, name=None, cache_levels=("LLC",), policy="partitioned",
           backend=BACKEND_CAT, mask=None, mba_value=None):
    """Crea un cache_space (grupo resctrl) para `domain`.

    - `backend=BACKEND_CAT`: partición de vías de L3 (`mask` hex). Da CAPACITY_ISOLATION.
    - `backend=BACKEND_MBA`: throttle de ancho de banda (`mba_value`, vendor-specific).
      **Experimental**: NO eleva ninguna garantía (TIMING_ISOLATION sigue sin verificar).

    Fail-closed: sin backend operativo, lanza VCSUnavailable (no crea un espacio falso).
    """
    caps = capability_discovery()
    name = name or domain
    group = f"{RESCTRL}/{name}"
    if backend == BACKEND_CAT:
        cat = caps["backends"][BACKEND_CAT]
        if not cat["available"]:
            raise VCSUnavailable(f"CAT no operativo: {cat['detail']}")
        os.makedirs(group, exist_ok=True)
        cbm = mask or caps["l3"].get("cbm_mask", "ffff")
        # Solo se escribe el recurso que existe: en HW con CAT sin MBA, "MB:0=..." sería EINVAL.
        lines = [f"L3:0={cbm}"]
        if caps["backends"][BACKEND_MBA]["available"]:
            lines.append("MB:0=2048")
        with open(f"{group}/schemata", "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return CacheSpace(name, domain, cache_levels, policy, BACKEND_CAT, group)
    if backend == BACKEND_MBA:
        mba = caps["backends"][BACKEND_MBA]
        if not mba["available"]:
            raise VCSUnavailable(f"MBA no operativo: {mba['detail']}")
        if mba_value is None:
            raise ValueError("backend MBA requiere mba_value (throttle de ancho de banda)")
        os.makedirs(group, exist_ok=True)
        lines = [f"MB:0={mba_value}"]
        if caps["backends"][BACKEND_CAT]["available"]:
            lines.insert(0, "L3:0=ffff")
        with open(f"{group}/schemata", "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + "\n")
        return CacheSpace(name, domain, cache_levels, policy, BACKEND_MBA, group)
    raise ValueError(f"backend desconocido: {backend}")


def assign(space, pid):
    """Asigna un proceso (PID) al cache_space. Devuelve True si se pudo escribir tasks."""
    try:
        with open(f"{space.group_path}/tasks", "w", encoding="utf-8") as f:
            f.write(f"{pid}\n")
        return True
    except OSError:
        return False


def _available(garantia, space, caps):
    if garantia == CAPACITY_ISOLATION:
        # solo CAT particiona capacidad; MBA es throttle de ancho de banda, no da capacidad.
        return space.backend == BACKEND_CAT and caps["backends"][BACKEND_CAT]["available"]
    if garantia == TIMING_ISOLATION:
        # CAT no la provee (evidencia: residual +114 ciclos); MBA sin verificar (hipótesis).
        return False
    return False


def _overall(guarantees):
    # ISOLATED requiere TODAS las garantías verificadas (capacidad Y timing), no solo las
    # `requested`. Un sistema nunca informa ISOLATED por haber conseguido solo CAPACITY_ISOLATION.
    verified = [g for g in GUARANTEES if guarantees[g].get("verified")]
    if len(verified) == len(GUARANTEES):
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
        avail = _available(g, space, caps)
        entry = {
            "requested": g in requested,
            "available": avail,
            # `verified` IMPLICA `available`: una garantía no disponible nunca se reporta verificada,
            # aunque alguien llame mark_verified() directamente (fail-closed del reporte).
            "verified": avail and bool(space._verified.get(g)),
        }
        # la evidencia solo se expone cuando `verified` queda en True (no en MBA ni con available=False).
        if entry["verified"]:
            ev = space._evidence.get(g)
            if ev:
                entry["evidence"] = ev
        guarantees[g] = entry
    return {
        "domain": space.domain,
        "backend": space.backend,
        "levels": space.levels,
        "policy": space.policy,
        "guarantees": guarantees,
        "overall_status": _overall(guarantees),
    }


# ── verificación experimental (paso 5) ─────────────────────────────────────────

# probe: latencia de caché (rdtsc) de un buffer de <size_kb> KB, acceso aleatorio. args: <size_kb> <iters> <cpu>
_PROBE_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <x86intrin.h>
static uint8_t *buf;
static inline uint64_t rd(void *p){ unsigned aux; uint64_t t0,t1; _mm_mfence(); t0=__rdtscp(&aux); asm volatile("lfence":::"memory"); volatile uint8_t v=*(volatile uint8_t*)p; asm volatile("lfence":::"memory"); t1=__rdtscp(&aux); (void)v; return t1-t0; }
int main(int argc, char**argv){
    /* barrera (#264): el padre asigna el PID al CLOS y recién entonces escribe 1 byte; si el
       read falla (padre muerto / pipe cerrado), salir sin medir en el grupo equivocado. */
    { char b; if (read(0, &b, 1) <= 0) return 1; }
    int size_kb=(argc>1)?atoi(argv[1]):1024, iters=(argc>2)?atoi(argv[2]):1000000, cpu=(argc>3)?atoi(argv[3]):0;
    cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu,&s); sched_setaffinity(0,sizeof(s),&s);
    size_t sz=(size_t)size_kb*1024; buf=malloc(sz);
    for(size_t i=0;i<sz;i++) buf[i]=(uint8_t)i;
    uint64_t sum=0; size_t x=12345; size_t n=sz/64;
    for(int i=0;i<iters;i++){ x=x*6364136223846793005ULL+1442695040888963407ULL; size_t idx=(x>>32)%n; sum+=rd(&buf[idx*64]); }
    printf("size=%dKB avg=%lu\n", size_kb, (unsigned long)(sum/iters));
    return 0;
}
'''

# hammer: tritura <mb> MB (thrash L3 + DRAM). args: <mb> <secs> <cpu>
_HAMMER_C = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <sched.h>
#include <unistd.h>
#include <time.h>
int main(int argc, char**argv){
    /* barrera (#264): igual que el probe — arrancar a triturar recién al ser liberado. */
    { char b; if (read(0, &b, 1) <= 0) return 1; }
    int mb=(argc>1)?atoi(argv[1]):32, secs=(argc>2)?atoi(argv[2]):3, cpu=(argc>3)?atoi(argv[3]):1;
    cpu_set_t s; CPU_ZERO(&s); CPU_SET(cpu,&s); sched_setaffinity(0,sizeof(s),&s);
    size_t sz=(size_t)mb*1024*1024; volatile char *b=malloc(sz);
    for(size_t i=0;i<sz;i++) b[i]=(char)i;
    time_t end=time(NULL)+secs; long acc=0;
    while(time(NULL)<end){ for(size_t i=0;i<sz;i+=64) acc+=b[i]; }
    printf("hammer done acc=%ld\n", acc);
    return 0;
}
'''


def _compile(gcc, tmp, name, src):
    path = os.path.join(tmp, name)
    with open(path + ".c", "w", encoding="utf-8") as f:
        f.write(src)
    rc = subprocess.run([gcc, "-O2", "-o", path, path + ".c"], capture_output=True, text=True)
    return path if rc.returncode == 0 else None


def _assign_pid(group_path, pid):
    """Asigna un PID al grupo resctrl (o al default si group_path == RESCTRL). Best-effort.

    Devuelve True si se pudo escribir `tasks`. La carrera Popen↔tasks se cierra con la barrera de
    `stdin` en los binarios C (#264): el hijo bloquea en `read(0,...)` hasta que el padre escribe
    1 byte YA con su PID dentro del CLOS asignado. Si `_assign_pid` falla, el padre cierra `stdin`
    (EOF) y el hijo sale sin medir.
    """
    try:
        with open(f"{group_path}/tasks", "w", encoding="utf-8") as f:
            f.write(f"{pid}\n")
        return True
    except OSError:
        return False


def _parse_l3_masks(text):
    """Parsea la línea `L3:` de un `schemata` en un dict `{dominio: máscara}` (int).

    Acepta dominio único (`L3:0=00ff`) y multi-dominio/socket separado por `;`
    (`L3:0=00ff;1=0f00`). Lanza ValueError si falta `L3:`, el hex es inválido, una máscara es 0,
    un dominio se repite (`L3:0=00ff;0=ff00`) o el dominio no es numérico. NO confunde con CDP:
    `L3CODE:`/`L3DATA:` no empiezan con `L3:`, así que se ignoran (=> ValueError por falta de `L3:`).
    """
    masks = {}
    for line in (text or "").splitlines():
        line = line.strip()
        if line.startswith("L3:"):
            for part in line[3:].split(";"):
                part = part.strip()
                if not part:
                    continue
                if "=" not in part:
                    raise ValueError(f"L3 malformado: {part!r}")
                dom, val = part.split("=", 1)
                dom = dom.strip()
                val = val.strip()
                if not dom.isdigit():
                    raise ValueError(f"L3 dominio no numérico: {dom!r}")
                try:
                    mask = int(val, 16)
                except ValueError:
                    raise ValueError(f"L3 máscara no-hex: {val!r}")
                if mask == 0:
                    raise ValueError(f"L3 máscara 0: {val!r}")
                if dom in masks:
                    raise ValueError(f"L3 dominio repetido: {dom!r}")
                masks[dom] = mask
            break
    if not masks:
        raise ValueError("schemata sin línea L3:")
    return masks


def _probe_sample(probe_exe, size_kb, iters, cpu, group_path):
    p = subprocess.Popen([probe_exe, str(size_kb), str(iters), str(cpu)],
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    if group_path:
        if not _assign_pid(group_path, p.pid):
            if p.stdin:
                p.stdin.close()  # EOF -> el hijo sale del read(0,...) sin medir
            p.terminate()
            p.wait()
            if p.stdout:
                p.stdout.close()
            raise VCSUnavailable(f"no se pudo asignar el probe al grupo {group_path}")
    # barrera: liberar la medición YA con el PID dentro del CLOS asignado (#264). `communicate`
    # escribe el byte, cierra stdin y lee stdout de forma atómica; si el hijo murió antes de leer
    # (BrokenPipeError/EPIPE) lo ignora y la muestra queda None sin colgarse.
    out, _ = p.communicate(input="1")
    for t in out.split():
        if t.startswith("avg="):
            try:
                return float(t[4:])
            except ValueError:
                return None
    return None


def _run_condition(probe_exe, hammer_exe, probe_group, hammer_group, reps, size_kb, iters,
                   probe_cpu, hammer_cpu):
    hammer = None
    if hammer_exe:
        hammer = subprocess.Popen([hammer_exe, "32", "40", str(hammer_cpu)],
                                  stdin=subprocess.PIPE)
        if hammer_group:
            if not _assign_pid(hammer_group, hammer.pid):
                if hammer.stdin:
                    hammer.stdin.close()  # EOF -> el hijo sale del read(0,...)
                hammer.terminate()
                hammer.wait()
                raise VCSUnavailable(f"no se pudo asignar el hammer al grupo {hammer_group}")
        # liberar primero el hammer (ya satura memoria antes de medir; mismo margen 0.6s). Si el
        # hijo murió antes de leer (BrokenPipeError), se ignora: no deja huérfano (el finally lo
        # termina) ni omite el wait().
        try:
            hammer.stdin.write(b"1")
            hammer.stdin.flush()
        except (BrokenPipeError, OSError, ValueError):
            pass
        finally:
            try:
                hammer.stdin.close()
            except (OSError, ValueError):
                pass
        time.sleep(0.6)
    vals = []
    try:
        for _ in range(reps):
            v = _probe_sample(probe_exe, size_kb, iters, probe_cpu, probe_group)
            if v is not None:
                vals.append(v)
    finally:
        # nunca dejar un hammer huérfano quemando CPU (aun si una asignación falla a mitad).
        if hammer:
            hammer.terminate()
            hammer.wait()
    return vals


def _validity_conditions():
    cond = {}
    for path, key in (("/proc/cpuinfo", "cpuinfo"),):
        try:
            with open(path) as f:
                txt = f.read()
        except OSError:
            txt = ""
        for line in txt.splitlines():
            if line.startswith("model name"):
                cond["cpu"] = line.split(":", 1)[1].strip()
            if line.startswith("microcode"):
                cond["microcode"] = line.split(":", 1)[1].strip()
    cond["kernel"] = _read("/proc/sys/kernel/osrelease")
    caps = capability_discovery()
    cond["l3_cbm"] = caps["l3"].get("cbm_mask")
    cond["l3_closids"] = caps["l3"].get("num_closids")
    return cond


def verify_isolation(space_a, space_b, *, garantia=CAPACITY_ISOLATION, reps=15, threshold=1.5,
                     probe_kb=1024, probe_iters=2000000, probe_cpu=0, hammer_cpu=1):
    """Protocolo de verificación (docs/vcs_spec.md §8, §12): 4 condiciones + criterio RELACIONAL.

    IDLE (probe solo, default) · CONTROL (probe en space_a, sin hammer) · PARTITIONED (probe en
    space_a + hammer en space_b) · BASELINE (ambos en default). Criterio de CAPACITY_ISOLATION:
    reducción = (baseline-idle)/(partitioned-control) >= threshold. Es RELACIONAL (no exige valores
    absolutos de una CPU concreta). Devuelve evidencia auditable y, si pasa, marca `verified` en
    space_a. TIMING_ISOLATION queda sin verificar (CAT no la da).

    Inconcluso (sin gcc / sin root / precondiciones CAT·grupos·máscaras no cumplidas / asignación de
    grupo fallida / sin muestras) => verified=False, sin elevar el nivel. La evidencia que produjo
    `verified=True` queda adjunta a `space_a` (ver `CacheSpace.mark_verified`).
    """
    gcc = shutil.which("gcc")
    if gcc is None:
        return {"verified": False, "detail": "inconcluso: gcc ausente", "garantia": garantia}
    if os.geteuid() != 0:
        return {"verified": False, "detail": "inconcluso: requiere root (escribir resctrl/tasks)",
                "garantia": garantia}

    # Precondiciones (validar ANTES de compilar/ejecutar, fail-closed): el protocolo solo tiene
    # sentido sobre CAT, con espacios distintos y máscaras L3 disjuntas. Sin estas condiciones el
    # "reduction" medido no demuestra aislamiento.
    if space_a.backend != BACKEND_CAT or space_b.backend != BACKEND_CAT:
        return {"verified": False, "detail": "inconcluso: ambos espacios deben ser CAT",
                "garantia": garantia}
    if os.path.realpath(space_a.group_path) == os.path.realpath(space_b.group_path):
        return {"verified": False, "detail": "inconcluso: group_path idéntico (space_a == space_b)",
                "garantia": garantia}
    if (os.path.realpath(space_a.group_path) == os.path.realpath(RESCTRL)
            or os.path.realpath(space_b.group_path) == os.path.realpath(RESCTRL)):
        return {"verified": False, "detail": "inconcluso: un espacio es el grupo default (baseline)",
                "garantia": garantia}
    try:
        masks_a = _parse_l3_masks(_read(f"{space_a.group_path}/schemata"))
        masks_b = _parse_l3_masks(_read(f"{space_b.group_path}/schemata"))
    except ValueError as e:
        return {"verified": False, "detail": f"inconcluso: schemata inválido ({e})",
                "garantia": garantia}
    if set(masks_a) != set(masks_b):
        return {"verified": False, "detail": "inconcluso: dominios L3 no coinciden entre espacios",
                "garantia": garantia}
    if any(masks_a[d] & masks_b[d] != 0 for d in masks_a):
        return {"verified": False, "detail": "inconcluso: máscaras L3 solapadas (no disjuntas)",
                "garantia": garantia}

    tmp = tempfile.mkdtemp(prefix="vcs_verify_")
    try:
        probe_exe = _compile(gcc, tmp, "probe", _PROBE_C)
        hammer_exe = _compile(gcc, tmp, "hammer", _HAMMER_C)
        if not probe_exe or not hammer_exe:
            return {"verified": False, "detail": "inconcluso: compile fail", "garantia": garantia}

        default_group = RESCTRL  # /sys/fs/resctrl/tasks es el grupo default
        try:
            idle = _run_condition(probe_exe, None, None, None, reps, probe_kb, probe_iters, probe_cpu, hammer_cpu)
            control = _run_condition(probe_exe, None, space_a.group_path, None, reps, probe_kb, probe_iters, probe_cpu, hammer_cpu)
            partitioned = _run_condition(probe_exe, hammer_exe, space_a.group_path, space_b.group_path, reps, probe_kb, probe_iters, probe_cpu, hammer_cpu)
            baseline = _run_condition(probe_exe, hammer_exe, default_group, default_group, reps, probe_kb, probe_iters, probe_cpu, hammer_cpu)
        except VCSUnavailable as e:
            return {"verified": False, "detail": f"inconcluso: {e}", "garantia": garantia}
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    def _med(xs):
        return statistics.median(xs) if xs else None
    m_idle, m_control, m_part, m_base = _med(idle), _med(control), _med(partitioned), _med(baseline)
    if any(m is None for m in (m_idle, m_control, m_part, m_base)):
        return {"verified": False, "detail": "inconcluso: sin muestras", "garantia": garantia}

    contention_unpartitioned = m_base - m_idle
    residual_partitioned = m_part - m_control
    reduction = contention_unpartitioned / residual_partitioned if residual_partitioned > 0 else 0.0
    verified = residual_partitioned >= 0 and reduction >= threshold
    conditions = _validity_conditions()
    measurement = {
        "idle": m_idle, "control": m_control, "partitioned": m_part, "baseline": m_base,
        "contention_unpartitioned": contention_unpartitioned,
        "residual_partitioned": residual_partitioned,
        # criterio y evidencia usan el MISMO valor (precisión completa, no redondeado): evita que
        # un `round(reduction, 2) < threshold` discrepe de `verified=True` calculado sin redondear.
        "reduction": reduction, "threshold": threshold,
    }

    if verified:
        space_a.mark_verified(CAPACITY_ISOLATION, evidence={
            "measurement": measurement,
            "conditions": conditions,
            "masks": [format(masks_a[d], "x") for d in sorted(masks_a, key=int)],
            "threshold": threshold,
            "ts": time.time(),
        })

    return {
        "garantia": garantia,
        "verified": verified,
        "measurement": measurement,
        "conditions": conditions,
        "guarantees": {
            CAPACITY_ISOLATION: {"verified": verified, "available": True},
            TIMING_ISOLATION: {"verified": False, "available": False},
        },
        "overall_status": PARTIAL if verified else NOT_ISOLATED,
    }


def verify_bandwidth(space_a, space_b, *, mba_values=(2048, 1024, 512), reps=12,
                     probe_kb=1024, probe_iters=2000000, probe_cpu=0, hammer_cpu=1):
    """Mide el efecto del throttle MBA sobre el residual de timing (hipótesis §6, paso 4).

    Para cada `mba_value`, setea el throttle de `space_b` (escribe MB en su schemata, sin tocar
    L3) y mide `residual = partitioned - control`. Si el residual **baja** al subir el throttle,
    MBA contribuye a la interferencia (el ancho de banda es parte del mecanismo). Si **no baja**,
    la interferencia viene de otro recurso compartido (interconexión/coherencia).

    Devuelve evidencia; NO eleva garantías (MBA sigue sin verificar para TIMING). Requiere root.
    """
    gcc = shutil.which("gcc")
    if gcc is None:
        return {"error": "gcc ausente"}
    if os.geteuid() != 0:
        return {"error": "requiere root (escribir resctrl/schemata)"}
    tmp = tempfile.mkdtemp(prefix="vcs_mba_")
    try:
        probe_exe = _compile(gcc, tmp, "probe", _PROBE_C)
        hammer_exe = _compile(gcc, tmp, "hammer", _HAMMER_C)
        if not probe_exe or not hammer_exe:
            return {"error": "compile fail"}

        results = {}
        for mv in mba_values:
            try:
                with open(f"{space_b.group_path}/schemata", "w", encoding="utf-8") as f:
                    f.write(f"MB:0={mv}\n")   # resctrl: escribir solo MB deja L3 intacto
                control = _run_condition(probe_exe, None, space_a.group_path, None, reps,
                                         probe_kb, probe_iters, probe_cpu, hammer_cpu)
                partitioned = _run_condition(probe_exe, hammer_exe, space_a.group_path,
                                             space_b.group_path, reps, probe_kb, probe_iters,
                                             probe_cpu, hammer_cpu)
            except VCSUnavailable as e:
                return {"error": f"asignación de proceso al grupo falló: {e}"}
            mc = statistics.median(control) if control else None
            mp = statistics.median(partitioned) if partitioned else None
            results[str(mv)] = {
                "control": mc,
                "partitioned": mp,
                "residual": round(mp - mc, 1) if (mc is not None and mp is not None) else None,
            }
        return {"conditions": _validity_conditions(), "results": results}
    finally:
        # restaurar el throttle default (2048 = sin throttle) y limpiar tmp, aun si una asignación
        # falló a mitad de la corrida (no dejar space_b con throttle puesto ni archivos temporales).
        try:
            with open(f"{space_b.group_path}/schemata", "w", encoding="utf-8") as f:
                f.write("MB:0=2048\n")
        except OSError:
            pass
        shutil.rmtree(tmp, ignore_errors=True)


# ── política de ejecución (integración con HCMA / #179 objetivo 2) ─────────────────

MODE_COMPATIBLE = "COMPATIBLE"
MODE_STRICT = "STRICT"
DECISION_CONTINUE = "CONTINUE"
DECISION_REJECT = "REJECT"
ON_UNVERIFIED_CONTINUE = "CONTINUE_WITH_REPORT"
ON_UNVERIFIED_REJECT = "REJECT"
DECL_BLOCKED = "BLOCKED"
DECL_UNKNOWN = "UNKNOWN"


class ExecutionPolicy:
    """Política de ejecución: qué hace HCMA ante el reporte VCS de una carga.

    - `mode=COMPATIBLE` (default): continúa SIEMPRE; declara honestamente (nunca presenta parcial
      como completo). `required_guarantees` vacío, `on_unverified=CONTINUE_WITH_REPORT`.
    - `mode=STRICT`: rechaza (`BLOCKED`) si alguna `required_guarantees` no está `verified`.

    La decisión se toma en UN punto (`enforce_execution_policy`), antes de ejecutar la tool; ningún
    adaptador individual debe saltársela.
    """

    def __init__(self, *, mode=MODE_COMPATIBLE, required_guarantees=(), on_unverified=None):
        if mode not in (MODE_COMPATIBLE, MODE_STRICT):
            raise ValueError(f"mode desconocido: {mode}")
        required_guarantees = tuple(required_guarantees)
        for g in required_guarantees:
            if g not in GUARANTEES:
                raise ValueError(f"garantía desconocida: {g}")
        if on_unverified is None:
            on_unverified = (ON_UNVERIFIED_CONTINUE if mode == MODE_COMPATIBLE
                             else ON_UNVERIFIED_REJECT)
        if on_unverified not in (ON_UNVERIFIED_CONTINUE, ON_UNVERIFIED_REJECT):
            raise ValueError(f"on_unverified desconocido: {on_unverified}")
        self.mode = mode
        self.required_guarantees = required_guarantees
        self.on_unverified = on_unverified


def _decision(decision, declaration, missing, report, timing_isolated):
    return {
        "decision": decision,
        "declaration": declaration,
        "timing_isolated": timing_isolated,
        "missing": missing,
        "report": report,
    }


def enforce_execution_policy(policy, audit_report):
    """Punto único de decisión de ejecución (fail-closed).

    Regla rectora: NUNCA declara aislamiento completo a partir de aislamiento parcial. `declaration`
    es `CAPACITY_ISOLATION` solo si CAPACITY está `verified`; si no, `NOT_ISOLATED`; si VCS es
    inaccesible (reporte inválido), `UNKNOWN`. `timing_isolated` refleja `TIMING_ISOLATION` verificado
    (siempre `false` en v0.1: ningún backend lo provee).
    """
    if not isinstance(audit_report, dict) or "guarantees" not in audit_report:
        decision = (DECISION_REJECT if policy.on_unverified == ON_UNVERIFIED_REJECT
                    else DECISION_CONTINUE)
        return _decision(decision, DECL_UNKNOWN, list(policy.required_guarantees),
                         audit_report, False)

    guarantees = audit_report.get("guarantees", {})

    def _is_verified(g):
        entry = guarantees.get(g) or {}
        # `verified` cuenta solo si no está explícitamente NO disponible: un reporte forjado con
        # verified=True + available=False nunca declara aislamiento (defensa en profundidad).
        return bool(entry.get("verified")) and entry.get("available", True) is not False

    missing = [g for g in policy.required_guarantees if not _is_verified(g)]

    if policy.on_unverified == ON_UNVERIFIED_REJECT and missing:
        return _decision(DECISION_REJECT, DECL_BLOCKED, missing, audit_report, False)

    decl = CAPACITY_ISOLATION if _is_verified(CAPACITY_ISOLATION) else NOT_ISOLATED
    timing_isolated = _is_verified(TIMING_ISOLATION)
    return _decision(DECISION_CONTINUE, decl, missing, audit_report, timing_isolated)


# ── cableado: gate central de ejecución (punto único) ──────────────────────────────

DEFAULT_EXECUTION_DOMAIN = "sandbox"


class ExecutionBlocked(RuntimeError):
    """La política de ejecución (VCS) rechazó la ejecución (fail-closed: la tool NO corre)."""


def policy_from_env(env=None):
    """Resuelve la ExecutionPolicy desde el entorno (rechazo configurable).

    - `HCMA_VCS_MODE`: `COMPATIBLE` (default: continúa y declara honesto) | `STRICT`.
    - `HCMA_VCS_REQUIRED`: garantías exigidas, separadas por coma (p.ej. `CAPACITY_ISOLATION`).
      En STRICT, si no se especifica, exige `CAPACITY_ISOLATION`.
    Config inválida => ValueError (fail-closed: no degrada silenciosamente a COMPATIBLE).
    """
    env = os.environ if env is None else env
    mode = (env.get("HCMA_VCS_MODE") or MODE_COMPATIBLE).strip().upper()
    if mode not in (MODE_COMPATIBLE, MODE_STRICT):
        raise ValueError(f"HCMA_VCS_MODE inválido: {mode!r} (esperado COMPATIBLE|STRICT)")
    raw = env.get("HCMA_VCS_REQUIRED") or ""
    required = tuple(g.strip().upper() for g in raw.split(",") if g.strip())
    if mode == MODE_STRICT and not required:
        required = (CAPACITY_ISOLATION,)
    return ExecutionPolicy(mode=mode, required_guarantees=required)


def report_for_execution(space=None, domain=DEFAULT_EXECUTION_DOMAIN):
    """Reporte VCS honesto del dominio de ejecución.

    Sin un `space` verificado el reporte es NOT_ISOLATED (available según HW, verified False):
    VCS declara lo VERIFICADO, no lo prometido. Cualquier fallo inesperado => None (UNKNOWN).
    """
    try:
        if space is None:
            space = CacheSpace(domain, domain, ("LLC",), "shared", BACKEND_CAT,
                               f"{RESCTRL}/{domain}")
        return audit(space, requested=(CAPACITY_ISOLATION,))
    except Exception:
        return None


def execution_gate(policy=None, space=None, env=None):
    """Punto ÚNICO de decisión VCS antes de ejecutar una tool (fail-closed).

    - Política: explícita o `policy_from_env(env)` (default COMPATIBLE => continúa y declara).
    - Reporte: `report_for_execution(space)` (sin space verificado => NOT_ISOLATED / UNKNOWN).
    - Si la decisión es REJECT, lanza `ExecutionBlocked` (la tool NO se ejecuta).
    Devuelve el dict de decisión (decision/declaration/timing_isolated/missing/report).
    """
    if policy is None:
        policy = policy_from_env(env)
    decision = enforce_execution_policy(policy, report_for_execution(space))
    if decision["decision"] == DECISION_REJECT:
        raise ExecutionBlocked(
            "VCS bloqueó la ejecución: declaration=%s missing=%s"
            % (decision["declaration"], decision["missing"]))
    return decision
