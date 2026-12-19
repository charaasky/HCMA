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

# Fail-closed negativo DETERMINISTA: sin PXMOTOR_UID y con la resolución de usuario rota,
# generate_policy.main() DEBE fallar cerrado (nunca pinear un UID inventado como 995). Se importa
# el módulo y se parchea `_uid_firecracker` para que lance KeyError, de modo que el caso se ejerza
# SIEMPRE (independiente de si `hcma-firecracker` existe en el host que corre el test).
import importlib.util as _iu
_spec = _iu.spec_from_file_location("_gen_policy", GEN)
_gen = _iu.module_from_spec(_spec)
_spec.loader.exec_module(_gen)


def _sin_firecracker():
    raise KeyError("hcma-firecracker")


_gen._uid_firecracker = _sin_firecracker
_saved_uid = os.environ.pop("PXMOTOR_UID", None)
try:
    rc = _gen.main()
finally:
    if _saved_uid is not None:
        os.environ["PXMOTOR_UID"] = _saved_uid
check(rc != 0, "fail-closed determinista: main() sin PXMOTOR_UID y sin hcma-firecracker")

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
