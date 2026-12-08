#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""generate_config.py — generate Firecracker config.json with installation VM parameters.

Read HCMA_VM_VCPU / HCMA_VM_MEM / HCMA_VM_SMT (defaults 1 / 512 / false), validate bounds,
and replace ONLY the template's machine-config (boot-source/drives/vsock stay unchanged).
Bounds match /usr/local/sbin/hcma-ctl vm-set, the runtime authority: vcpu is in
[1, min(32, nproc)], memory is in [256, MemTotal-2GiB] and a multiple of 64, and
smt is true or false. With smt=true, vcpu must be 1 or even.

Con HCMA_LLM_WEIGHTS=<path> se agrega un SEGUNDO drive read-only ('weights') para el modelo del
LLM local (Fase 3.5): el guest lo ve como /dev/vdb y lo monta en /mnt/weights.

Usage: HCMA_VM_VCPU=2 HCMA_VM_MEM=1024 HCMA_VM_SMT=false HCMA_LLM_WEIGHTS=/path/weights.ext4 \
         python3 generate_config.py <template.json>
Print the resulting config.json to stdout.
"""
import json
import os
import sys


def add_weights_drive(cfg, weights_path):
    """Agrega (o reemplaza) el drive read-only de pesos del LLM (segundo disco).

    Idempotente: quita cualquier drive previo con drive_id='weights' y agrega el nuevo como
    no-root y read-only. Con weights_path vacío, no modifica el config."""
    weights_path = (weights_path or "").strip()
    if not weights_path:
        return cfg
    drives = [d for d in (cfg.get("drives") or []) if d.get("drive_id") != "weights"]
    drives.append({"drive_id": "weights", "path_on_host": weights_path,
                   "is_root_device": False, "is_read_only": True})
    cfg["drives"] = drives
    return cfg


def _int(v, default, name):
    if v in (None, ""):
        return default
    if not str(v).isdigit():
        raise SystemExit(f"{name} invalid: {v!r}")
    return int(v)


def _memtotal_mib():
    with open("/proc/meminfo") as f:
        for line in f:
            if line.startswith("MemTotal:"):
                return int(line.split()[1]) // 1024
    return 0


def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: generate_config.py <template.json>")
    template = sys.argv[1]
    vcpu = _int(os.environ.get("HCMA_VM_VCPU"), 1, "HCMA_VM_VCPU")
    mem = _int(os.environ.get("HCMA_VM_MEM"), 512, "HCMA_VM_MEM")
    smt_s = str(os.environ.get("HCMA_VM_SMT", "false")).lower()
    smt = smt_s in ("true", "1")

    vcpu_max = min(32, os.cpu_count() or 1)
    if not (1 <= vcpu <= vcpu_max):
        raise SystemExit(f"vcpu_count out of range [1, {vcpu_max}]")
    if smt and vcpu != 1 and vcpu % 2 != 0:
        raise SystemExit("smt=true requires vcpu_count=1 or an even number")

    techo = max(256, _memtotal_mib() - 2048)
    if not (256 <= mem <= techo):
        raise SystemExit(f"mem_size_mib out of range [256, {techo}]")
    if mem % 64 != 0:
        raise SystemExit("mem_size_mib must be a multiple of 64")

    cfg = json.load(open(template, encoding="utf-8"))
    cfg["machine-config"] = {"vcpu_count": vcpu, "mem_size_mib": mem, "smt": smt}
    cfg = add_weights_drive(cfg, os.environ.get("HCMA_LLM_WEIGHTS", ""))
    json.dump(cfg, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()
