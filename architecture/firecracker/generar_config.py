#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""generar_config.py — genera config.json de Firecracker con parámetros de VM elegidos en instalación.

Lee HCMA_VM_VCPU / HCMA_VM_MEM / HCMA_VM_SMT (defaults 1 / 512 / false), valida las cotas y
sobrescribe SOLO `machine-config` del template (boot-source/drives/vsock quedan intactos).

Cotas (coinciden con /usr/local/sbin/hcma-ctl vm-set, que es la autoridad en runtime):
  vcpu ∈ [1, min(32, nproc)]; mem ∈ [256, MemTotal-2GiB] múltiplo de 64; smt ∈ {true,false}.
  Con smt=true, vcpu debe ser 1 o par.

Uso: HCMA_VM_VCPU=2 HCMA_VM_MEM=1024 HCMA_VM_SMT=false python3 generar_config.py <template.json>
Imprime el config.json resultante a stdout.
"""
import json
import os
import sys


def _int(v, default, nombre):
    if v in (None, ""):
        return default
    if not str(v).isdigit():
        raise SystemExit(f"{nombre} inválido: {v!r}")
    return int(v)


def _memtotal_mib():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    return 0


def main():
    if len(sys.argv) != 2:
        raise SystemExit("uso: generar_config.py <template.json>")
    template = sys.argv[1]
    vcpu = _int(os.environ.get("HCMA_VM_VCPU"), 1, "HCMA_VM_VCPU")
    mem = _int(os.environ.get("HCMA_VM_MEM"), 512, "HCMA_VM_MEM")
    smt_s = str(os.environ.get("HCMA_VM_SMT", "false")).lower()
    smt = smt_s in ("true", "1")

    vcpu_max = min(32, os.cpu_count() or 1)
    if not (1 <= vcpu <= vcpu_max):
        raise SystemExit(f"vcpu_count fuera de rango [1, {vcpu_max}]")
    if smt and vcpu != 1 and vcpu % 2 != 0:
        raise SystemExit("smt=true requiere vcpu_count=1 o par")

    techo = max(256, _memtotal_mib() - 2048)
    if not (256 <= mem <= techo):
        raise SystemExit(f"mem_size_mib fuera de rango [256, {techo}]")
    if mem % 64 != 0:
        raise SystemExit("mem_size_mib debe ser múltiplo de 64")

    cfg = json.load(open(template, encoding="utf-8"))
    cfg["machine-config"] = {"vcpu_count": vcpu, "mem_size_mib": mem, "smt": smt}
    json.dump(cfg, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
