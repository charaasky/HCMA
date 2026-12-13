#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_gpu_mode_sign.py — unit tests del firmante del modo GPU (sin tocar /sys ni /etc real).

Cubre: (1) proyección estable `_stable`, (2) firma válida/forjada/ausente, (3) verificación fresca
que rechaza evidencia obsoleta (boot_id/grupo/dispositivos/bindings distintos).

Uso:  python3 architecture/firecracker/test_gpu_mode_sign.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import json
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SIGNER = os.path.join(HERE, "gpu_mode_sign.py")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def _payload(boot="boot-1"):
    return {
        "status": "ok",
        "gpu": "0000:07:00.0",
        "boot_id": boot,
        "ok": True,
        "checks": {
            "group_isolation": {
                "pass": True,
                "group": "14",
                "devices": [
                    {"bdf": "0000:07:00.0", "vendor": "0x1002", "device": "0x15e7",
                     "desc": "VGA compatible controller ..."},
                ],
            },
            "vfio_binding": {
                "pass": True,
                "devices": [{"bdf": "0000:07:00.0", "driver": "vfio-pci"}],
            },
        },
    }


def load(anchor, priv):
    os.environ["HCMA_GPU_ANCHOR_DIR"] = anchor
    os.environ["HCMA_GPU_MODE_PRIVADA"] = priv
    spec = importlib.util.spec_from_file_location("gpu_sign_t", SIGNER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


print("== test_gpu_mode_sign (firma + verificación fresca) ==")

root = tempfile.mkdtemp(prefix="gpu_sign_")
anchor = os.path.join(root, "anchor")
priv = os.path.join(root, "privada.key")
os.makedirs(anchor, exist_ok=True)
m = load(anchor, priv)
check(m.generar_clave is m.generate_key and m.firmar is m.sign and m.verificar is m.verify,
      "legacy Python API aliases remain available")

# ---- _stable ignora campos volátiles ----
p1 = _payload()
p2 = _payload()
p2["status"] = "fail"
p2["checks"]["group_isolation"]["desc"] = "otro"
p2["checks"]["group_isolation"]["devices"][0]["desc"] = "cambió lspci"
p2["checks"]["group_isolation"]["problems"] = ["x"]
check(m._stable(p1) == m._stable(p2), "_stable: ignora status/desc/problems")

# ---- generar clave + firmar payload ----
priv_pem, pub_hex = m.generate_key()
sig = m.FA.sign(m.DOMAIN, p1, private_key_bytes=priv_pem)
with open(m.GPU_PUB, "w") as f:
    f.write(pub_hex + "\n")
with open(m.GPU_SIG, "w") as f:
    f.write(sig + "\n")
with open(m.GPU_JSON, "w") as f:
    f.write(json.dumps(p1, sort_keys=True, ensure_ascii=False) + "\n")

# ---- verificar firma válida ----
r = m.verify()
check(r["ok"] is True, "verificar: firma válida + ok=true pasa")

# ---- verificar --fresh con evidencia idéntica ----
r = m.verify(fresh=True, fresh_check=_payload())
check(r["ok"] is True, "verificar --fresh: evidencia idéntica pasa")

# ---- verificar --fresh con boot_id distinto ----
r = m.verify(fresh=True, fresh_check=_payload(boot="boot-2"))
check(r["ok"] is False, "verificar --fresh: boot_id distinto falla")

# ---- verificar --fresh con grupo distinto ----
pf = _payload()
pf["checks"]["group_isolation"]["group"] = "99"
r = m.verify(fresh=True, fresh_check=pf)
check(r["ok"] is False, "verificar --fresh: grupo distinto falla")

# ---- verificar --fresh con binding distinto ----
pf = _payload()
pf["checks"]["vfio_binding"]["devices"][0]["driver"] = "amdgpu"
r = m.verify(fresh=True, fresh_check=pf)
check(r["ok"] is False, "verificar --fresh: binding distinto falla")

# ---- firma forjada ----
with open(m.GPU_SIG, "w") as f:
    f.write("0" * 128 + "\n")
r = m.verify()
check(r["ok"] is False, "verificar: firma forjada falla")

# ---- evidencia ausente ----
shutil.rmtree(anchor, ignore_errors=True)
r = m.verify()
check(r["ok"] is False, "verificar: evidencia ausente falla")

shutil.rmtree(root, ignore_errors=True)
print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
