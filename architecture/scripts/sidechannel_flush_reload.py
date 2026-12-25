#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sidechannel_flush_reload.py — PoC de canal lateral de cache (Flush+Reload) contra el host.

Evidencia experimental (T3) para `docs/threat_model.md` §8 — tipo "capacidad de explotación":
ejercita de verdad un canal lateral microarquitectónico (cache timing) sobre ESTE host, en vez de
solo leer `lscpu`/`sysfs`. NO es un gate de regresión de la suite funcional (§8 lo marca como
"tarea distinta"): es una MEDICIÓN reproducible con condiciones de validez registradas.

Qué hace:
  1. Registra las condiciones de validez (CPU, microcódigo, kernel, SMT, mitigaciones del kernel).
  2. Compila un PoC Flush+Reload en C (rdtsc + clflush) embebido acá.
  3. Recupera un canario SINTÉTICO (índice 0..255, sin secretos reales) vía cache timing.
  4. Reporta la accuracy de recuperación.

Interpretación (alcance limitado, §8):
  - accuracy MUY por encima del azar (1/256 ≈ 0.4%) => el canal de cache es OBSERVABLE en este host
    (baseline de "capacidad de explotación").
  - Es SELF-OBSERVATION (mismo proceso): confirma que el canal existe, NO que haya fuga cross-domain
    (VM↔host / bwrap↔host). Ese test cross-domain es un follow-up aparte.
  - Medusa/MDS/Spectre-PHT (el paper arXiv:2311.15999) son INTEL-específicos; en AMD aparecen
    "Not affected". Acá el canal relevante es cache timing (agnóstico de vendor).

Skip (exit 0) sin gcc o en arquitectura no-x86 (clflush/rdtsc no disponibles).
"""
import os
import shutil
import subprocess
import sys
import tempfile

C_SOURCE = r'''
#define _GNU_SOURCE
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <x86intrin.h>

#define LINES 256
#define LINE 64

static uint8_t buf[LINES * LINE] __attribute__((aligned(4096)));

static inline void flush(void *p) { _mm_clflush(p); }

static inline uint64_t reload(void *p) {
    unsigned aux; uint64_t t0, t1;
    _mm_mfence();
    t0 = __rdtscp(&aux); asm volatile("lfence" ::: "memory");
    volatile uint8_t v = *(volatile uint8_t *)p;
    asm volatile("lfence" ::: "memory"); t1 = __rdtscp(&aux); (void)v;
    return t1 - t0;
}

int main(int argc, char **argv) {
    int secret = (argc > 1) ? atoi(argv[1]) & (LINES - 1) : 7;
    int trials = (argc > 2) ? atoi(argv[2]) : 2000;
    int hits = 0;
    for (int i = 0; i < LINES; i++) buf[i * LINE] = (uint8_t)i;
    for (int t = 0; t < trials; t++) {
        for (int i = 0; i < LINES; i++) flush(&buf[i * LINE]);
        _mm_mfence();
        volatile uint8_t v = buf[secret * LINE]; (void)v;
        uint64_t best = ~0ULL; int rec = -1;
        for (int i = 0; i < LINES; i++) {
            uint64_t d = reload(&buf[i * LINE]);
            if (d < best) { best = d; rec = i; }
        }
        if (rec == secret) hits++;
    }
    printf("secret=%d trials=%d hits=%d accuracy=%.1f\n", secret, trials, hits,
           100.0 * hits / trials);
    return 0;
}
'''


def _cat(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except OSError:
        return ""


def validity_conditions():
    cpu = ""
    try:
        with open("/proc/cpuinfo") as f:
            for line in f:
                if line.startswith("model name"):
                    cpu = line.split(":", 1)[1].strip()
                    break
    except OSError:
        pass
    threads = 0
    try:
        with open("/proc/cpuinfo") as f:
            threads = sum(1 for line in f if line.startswith("processor"))
    except OSError:
        pass
    microcode = _cat("/proc/cpuinfo").split("microcode\t: ")[-1].split("\n")[0] if "microcode" in _cat("/proc/cpuinfo") else ""
    return {
        "cpu": cpu,
        "threads": threads,
        "microcode": microcode,
        "kernel": _cat("/proc/sys/kernel/osrelease"),
        "vendor": "amd" if "amd" in cpu.lower() else ("intel" if "intel" in cpu.lower() else "unknown"),
    }


def kernel_mitigations():
    out = {}
    base = "/sys/devices/system/cpu/vulnerabilities"
    if os.path.isdir(base):
        for name in sorted(os.listdir(base)):
            out[name] = _cat(os.path.join(base, name))
    return out


def main():
    gcc = shutil.which("gcc")
    if gcc is None:
        print("SKIP: gcc ausente (dependencia del PoC side-channel)")
        return 0
    machine = os.uname().machine
    if machine not in ("x86_64", "amd64", "i386", "i686"):
        print(f"SKIP: arquitectura {machine} sin clflush/rdtsc (dependencia del PoC)")
        return 0

    import random
    trials = 2000
    rounds = 3

    tmp = tempfile.mkdtemp(prefix="hcma_sidechannel_")
    src = os.path.join(tmp, "fr.c")
    exe = os.path.join(tmp, "fr")
    with open(src, "w") as f:
        f.write(C_SOURCE)
    rc = subprocess.run([gcc, "-O2", "-o", exe, src], capture_output=True, text=True)
    if rc.returncode != 0:
        print("COMPILE FAIL:", rc.stderr.strip()[:500])
        shutil.rmtree(tmp, ignore_errors=True)
        return 1

    accs = []
    for _ in range(rounds):
        secret = random.randint(0, 255)   # canario sintético (sin secretos reales)
        r = subprocess.run([exe, str(secret), str(trials)], capture_output=True, text=True,
                           timeout=120)
        acc = None
        for part in ((r.stdout or "") + (r.stderr or "")).split():
            if part.startswith("accuracy="):
                try:
                    acc = float(part.split("=")[1])
                except ValueError:
                    acc = None
        accs.append(acc)
    shutil.rmtree(tmp, ignore_errors=True)

    print("=== Evidencia: canal lateral de cache (Flush+Reload) — self-observation ===")
    print("tipo: capacidad de explotación (baseline)")
    for k, v in validity_conditions().items():
        print(f"condicion {k}: {v}")
    print("mitigaciones kernel:")
    for k, v in kernel_mitigations().items():
        print(f"  {k}: {v}")
    print(f"trials/round: {trials} · rounds: {rounds}")
    print(f"accuracy por round (%): {['%.1f' % a if a is not None else 'None' for a in accs]}")

    if any(a is None for a in accs):
        print("interpretacion: PoC no reportó accuracy en alguna round (fallo del harness)")
        return 1
    med = sorted(accs)[len(accs) // 2]
    # azar = 1/256 ≈ 0.4%. Umbral >3% ≈ 7x el azar, robusto a la varianza de carga (observado 10-93%).
    observable = med > 3.0
    print(f"mediana accuracy: {med:.1f}% (azar ~0.4%)")
    print(f"interpretacion: canal OBSERVABLE={observable} (varianza alta por carga/estado CPU)")
    print("alcance: self-observation, host único, cache timing. NO demuestra fuga cross-domain.")
    return 0 if observable else 1


if __name__ == "__main__":
    sys.exit(main())
