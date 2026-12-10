#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_generate_config.py — unit tests de generate_config (machine-config + segundo disco).

Cubre `add_weights_drive` (puro: agrega el drive read-only 'weights', idempotente, vacío) y el
camino completo de `main()` vía subproceso con un template temporal.

Uso:  python3 architecture/firecracker/test_generate_config.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GEN = os.path.join(HERE, "generate_config.py")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


spec = importlib.util.spec_from_file_location("generate_config_t", GEN)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

print("== test_generate_config (segundo disco weights + machine-config) ==")

# --- add_weights_drive: agrega el drive ---
cfg = {"drives": [{"drive_id": "rootfs", "path_on_host": "/x/rootfs.ext4",
                   "is_root_device": True, "is_read_only": True}]}
m.add_weights_drive(cfg, "/x/weights.ext4")
w = [d for d in cfg["drives"] if d["drive_id"] == "weights"]
check(len(w) == 1, "add_weights_drive: agrega un segundo drive 'weights'")
check(w and w[0]["path_on_host"] == "/x/weights.ext4" and w[0]["is_read_only"] is True
      and w[0]["is_root_device"] is False, "add_weights_drive: read-only, no-root, path correcto")
check(len(cfg["drives"]) == 2, "add_weights_drive: no toca el drive rootfs")

# --- idempotente ---
m.add_weights_drive(cfg, "/x/weights.ext4")
check(len([d for d in cfg["drives"] if d["drive_id"] == "weights"]) == 1,
      "add_weights_drive: idempotente (no duplica)")

# --- vacío no agrega nada ---
cfg2 = {"drives": [{"drive_id": "rootfs", "path_on_host": "/x/rootfs.ext4"}]}
m.add_weights_drive(cfg2, "")
check(all(d.get("drive_id") != "weights" for d in cfg2["drives"]),
      "add_weights_drive: vacío no agrega drive")

# --- sin 'drives' crea la lista ---
cfg3 = {}
m.add_weights_drive(cfg3, "/x/weights.ext4")
check(len(cfg3["drives"]) == 1, "add_weights_drive: crea 'drives' si no existe")

# --- end-to-end main() ---
tmp = tempfile.mkdtemp(prefix="gencfg_")
tmpl = os.path.join(tmp, "config.json")
with open(tmpl, "w") as f:
    json.dump({
        "boot-source": {"kernel_image_path": "/k", "boot_args": "x"},
        "drives": [{"drive_id": "rootfs", "path_on_host": "/r",
                    "is_root_device": True, "is_read_only": True}],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 512, "smt": False},
        "vsock": {"guest_cid": 3},
    }, f)

# (host-independent) usa los MÍNIMOS siempre válidos: en una máquina de 1 CPU o poca RAM,
# vcpu=2/mem=1024 caían fuera del rango [1,nproc] / [256, MemTotal-2GiB] y el test fallaba
# por el host, no por el producto.
env = dict(os.environ, HCMA_VM_VCPU="1", HCMA_VM_MEM="256", HCMA_VM_SMT="false",
           HCMA_LLM_WEIGHTS="/var/lib/hcma-firecracker/weights.ext4")
out = subprocess.run([sys.executable, GEN, tmpl], capture_output=True, text=True, env=env)
check(out.returncode == 0, "main: exit 0")
cfg = json.loads(out.stdout)
check(cfg["machine-config"]["vcpu_count"] == 1, "main: vcpu=1 aplicado")
check(cfg["machine-config"]["mem_size_mib"] == 256, "main: mem=256 aplicado")
check(any(d.get("drive_id") == "weights" for d in cfg["drives"]), "main: incluye drive 'weights'")

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
