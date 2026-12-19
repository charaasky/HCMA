#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_generate_policy.py — unit tests de la política de px-motor parametrizada por VMM.

Verifica que `generate_policy.py` refleja `PXMOTOR_EXE`/`PXMOTOR_CGROUP`/`PXMOTOR_UID` en el
`subject` de la política (Fase 1.5). No firma ni toca el sistema.

Uso:  python3 architecture/px-motor/test_generate_policy.py
Exit 0 = OK, 1 = FAIL.
"""
import json
import os
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
GEN = os.path.join(HERE, "generate_policy.py")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def _run(env_overrides):
    env = dict(os.environ)
    env.update({
        "PXMOTOR_PIN_FINGERPRINT": "0",
        "PXMOTOR_STATE": os.path.join(tempfile.mkdtemp(), "policy.serial"),  # inexistente → serial 0
    })
    env.update(env_overrides)
    r = subprocess.run([sys.executable, GEN], capture_output=True, text=True, env=env)
    return json.loads(r.stdout)


print("== test_generate_policy (subject parametrizado por VMM) ==")

# Cloud Hypervisor
p = _run({"PXMOTOR_EXE": "cloud-hypervisor",
          "PXMOTOR_CGROUP": "system.slice/hcma-cloud-hypervisor.service",
          "PXMOTOR_UID": "995"})
check(p["subject"]["exe"] == "cloud-hypervisor", "exe = cloud-hypervisor")
check(p["subject"]["cgroup"] == "system.slice/hcma-cloud-hypervisor.service", "cgroup = hcma-cloud-hypervisor")
check(p["subject"]["uid"] == 995, "uid = 995")

# Firecracker (defaults). En CI `hcma-firecracker` NO existe, así que se pasa PXMOTOR_UID explícito
# para no depender de la resolución de UID (que ahora es fail-closed).
p = _run({"PXMOTOR_UID": "995"})
check(p["subject"]["exe"] == "firecracker", "default exe = firecracker")
check(p["subject"]["cgroup"] == "system.slice/hcma-firecracker.service", "default cgroup = hcma-firecracker")

# Fail-closed negativo: sin PXMOTOR_UID y sin el usuario hcma-firecracker, generate_policy DEBE
# fallar cerrado (nunca pinear un UID inventado como 995). En CI `hcma-firecracker` no existe, así
# que se ejerce la rama real; en un host con HCMA instalado se omite (no se puede simular la
# ausencia del usuario).
import pwd
try:
    pwd.getpwnam("hcma-firecracker")
    _firecracker_present = True
except KeyError:
    _firecracker_present = False

if not _firecracker_present:
    env = dict(os.environ)
    env.update({
        "PXMOTOR_PIN_FINGERPRINT": "0",
        "PXMOTOR_STATE": os.path.join(tempfile.mkdtemp(), "policy.serial"),
    })
    r = subprocess.run([sys.executable, GEN], capture_output=True, text=True, env=env)
    check(r.returncode != 0 and "PXMOTOR_UID" in (r.stderr or ""),
          "fail-closed sin PXMOTOR_UID ni hcma-firecracker")
else:
    print("  (omitido) hcma-firecracker presente; no se puede ejercer la rama fail-closed")

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
