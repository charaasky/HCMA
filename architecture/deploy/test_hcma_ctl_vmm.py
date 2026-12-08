#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hcma_ctl_vmm.py — unit test de la resolución de VMM en hcma-ctl (Fase 1.6).

Verifica que `hcma-ctl` deriva SERVICIO_VM/DROPIN_DIR del VMM activo (cloud-hypervisor vs
firecracker). No ejecuta vm-set; solo importa el módulo con HCMA_VMM controlado.

Uso:  python3 architecture/deploy/test_hcma_ctl_vmm.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import os
import sys
import tempfile
from importlib.machinery import SourceFileLoader

HERE = os.path.dirname(os.path.abspath(__file__))
CTL = os.path.join(HERE, "hcma-ctl")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def _load(vmm):
    """Importa hcma-ctl con HCMA_VMM controlado (vmm.env inexistente). Devuelve el módulo."""
    saved = {k: os.environ.get(k) for k in ("HCMA_VMM_ENV", "HCMA_VMM")}
    os.environ["HCMA_VMM_ENV"] = os.path.join(tempfile.mkdtemp(), "nonexistent.env")
    os.environ["HCMA_VMM"] = vmm
    try:
        loader = SourceFileLoader("hcma_ctl_t", CTL)
        spec = importlib.util.spec_from_loader("hcma_ctl_t", loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod
    finally:
        for k, v in saved.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v


print("== test_hcma_ctl_vmm (resolución de VMM) ==")

m = _load("cloud-hypervisor")
check(m.SERVICIO_VM == "hcma-cloud-hypervisor.service",
      "cloud-hypervisor: SERVICIO_VM = hcma-cloud-hypervisor.service")
check(m.DROPIN_DIR == "/etc/systemd/system/hcma-cloud-hypervisor.service.d",
      "cloud-hypervisor: DROPIN_DIR correcto")

m = _load("firecracker")
check(m.SERVICIO_VM == "hcma-firecracker.service",
      "firecracker: SERVICIO_VM = hcma-firecracker.service")
check(m.DROPIN_DIR == "/etc/systemd/system/hcma-firecracker.service.d",
      "firecracker: DROPIN_DIR correcto")

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
