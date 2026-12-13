#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""gpu_mode_sign.py — firma la evidencia de aislamiento VFIO en la cadena HCMA (modo GPU).

El modo GPU (Cloud Hypervisor) debilita el boundary de hardware: el guest accede a la GPU por VFIO.
Por eso, ANTES de habilitarlo, `gpu_passthrough_check.py` emite un JSON con 4 chequeos de aislamiento.
Ese JSON se FIRMA con una clave distinta (dominio `gpu_mode`) y se registra en la cadena HCMA como
evidencia: `/etc/hcma/gpu_mode.{json,sig,pub}`.

La clave del modo GPU es DISTINTA de la del checkpoint (`sign_checkpoint.py`), del firmante humano y de
la autorización. La privada vive FUERA del repo (por defecto `~/.config/hcma/gpu_mode_privada.key`, 600).

Uso (como root o con sudo):
  sudo python3 gpu_mode_sign.py generar-clave
  sudo python3 gpu_mode_sign.py firmar
  sudo python3 gpu_mode_sign.py verificar

`verificar` es fail-closed: además de validar la firma, exige que el chequeo haya dado `ok == true`.
Con `verificar --fresh` re-ejecuta el checker y compara boot_id/grupo/dispositivos/bindings contra el
JSON firmado (rechaza evidencia obsoleta tras un reboot o un cambio de configuración VFIO).
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))          # architecture/firecracker/
ARCH = os.path.abspath(os.path.join(HERE, "..", "scripts"))  # architecture/scripts/
REPO = os.path.abspath(os.path.join(HERE, "..", ".."))       # repo raíz
DEP = os.path.join(REPO, ".deps")
for p in (ARCH, DEP):
    if p not in sys.path and os.path.isdir(p):
        sys.path.insert(0, p)

import asymmetric_signature as FA  # noqa: E402
import signature_scheme as SS  # noqa: E402

ANCHOR_DIR = os.environ.get("HCMA_GPU_ANCHOR_DIR", "/etc/hcma")
GPU_PUB = os.path.join(ANCHOR_DIR, "gpu_mode.pub")
GPU_SIG = os.path.join(ANCHOR_DIR, "gpu_mode.sig")
GPU_JSON = os.path.join(ANCHOR_DIR, "gpu_mode.json")

PRIVATE_PATH = os.environ.get(
    "HCMA_GPU_MODE_PRIVADA",
    os.path.expanduser("~/.config/hcma/gpu_mode_privada.key"))

CHECKER = os.path.join(HERE, "gpu_passthrough_check.py")
DOMAIN = "gpu_mode"


def run_checker():
    """Corre gpu_passthrough_check.py y devuelve el JSON parseado (0=ok, 1=fail, ambos emiten JSON)."""
    out = subprocess.run([sys.executable, CHECKER], capture_output=True, text=True)
    if out.returncode not in (0, 1):
        raise RuntimeError(f"checker falló ({out.returncode}): {out.stderr[:200]}")
    return json.loads(out.stdout)


def generate_key():
    priv_pem, pub_hex = FA.generate_key_pair()
    os.makedirs(os.path.dirname(PRIVATE_PATH), exist_ok=True)
    if os.path.exists(PRIVATE_PATH):
        raise FileExistsError(f"la privada ya existe en {PRIVATE_PATH}. No la regeneres (es UNA).")
    with open(PRIVATE_PATH, "wb") as f:
        f.write(priv_pem)
    os.chmod(PRIVATE_PATH, 0o600)
    return priv_pem, pub_hex


def _load_private():
    if not os.path.exists(PRIVATE_PATH):
        raise FileNotFoundError(f"no existe {PRIVATE_PATH}. Ejecutá 'generar-clave' UNA vez.")
    with open(PRIVATE_PATH, "rb") as f:
        return f.read()


def sign():
    """Corre el chequeo, firma su JSON bajo 'gpu_mode' y escribe /etc/hcma/gpu_mode.*."""
    check = run_checker()
    priv_pem = _load_private()
    canon = json.dumps(check, sort_keys=True, ensure_ascii=False)
    sig = FA.sign(DOMAIN, check, private_key_bytes=priv_pem)
    pub_hex = FA.derive_public_hex(priv_pem)
    os.makedirs(ANCHOR_DIR, exist_ok=True)
    for path, content in ((GPU_PUB, pub_hex + "\n"), (GPU_SIG, sig + "\n"), (GPU_JSON, canon + "\n")):
        with open(path, "w") as f:
            f.write(content)
        os.chmod(path, 0o644)
    return check, sig, pub_hex


def _stable(js):
    """Proyección estable de la evidencia para comparar firmado vs fresco.

    Ignora campos volátiles (`desc` de lspci, `status`, listas `problems`). Si cualquiera de estos
    cambia entre el deploy y el arranque, la evidencia está obsoleta y la VM GPU no debe arrancar."""
    g = (js.get("checks") or {}).get("group_isolation") or {}
    v = (js.get("checks") or {}).get("vfio_binding") or {}
    return {
        "gpu": js.get("gpu"),
        "boot_id": js.get("boot_id"),
        "group": g.get("group"),
        "devices": sorted(
            ({"bdf": d.get("bdf"), "vendor": d.get("vendor"), "device": d.get("device")}
             for d in g.get("devices", [])),
            key=lambda x: x["bdf"]),
        "bindings": sorted(
            ({"bdf": d.get("bdf"), "driver": d.get("driver")}
             for d in v.get("devices", [])),
            key=lambda x: x["bdf"]),
    }


def verify(fresh=False, fresh_check=None):
    """Verifica la firma contra la pública del modo GPU y exige ok==true (fail-closed).

    Con `fresh=True` además re-ejecuta el checker y compara la proyección estable contra el JSON
    firmado: si el boot_id, el grupo, los dispositivos (vendor/device) o los bindings difieren, la
    evidencia está obsoleta y NO habilita GPU."""
    for p in (GPU_PUB, GPU_SIG, GPU_JSON):
        if not os.path.exists(p):
            return {"ok": False, "reason": f"falta {p}"}
    pub_hex = open(GPU_PUB).read().strip()
    sig = open(GPU_SIG).read().strip()
    payload = json.load(open(GPU_JSON))
    try:
        pub = SS.get()["load_public"](bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(sig), FA.action_message(DOMAIN, payload))
    except Exception:
        return {"ok": False, "reason": "firma no verifica (clave/dominio/payload alterados)"}
    if not payload.get("ok"):
        return {"ok": False, "reason": "chequeo ok=false (no habilita GPU)", "check": payload}
    if fresh:
        fresh_js = fresh_check if fresh_check is not None else run_checker()
        if _stable(fresh_js) != _stable(payload):
            return {"ok": False,
                    "reason": "evidencia obsoleta (boot_id/grupo/dispositivos/bindings difieren del firmado)",
                    "signed": _stable(payload), "fresh": _stable(fresh_js)}
        if not fresh_js.get("ok"):
            return {"ok": False, "reason": "chequeo fresco ok=false (no habilita GPU)", "check": fresh_js}
        return {"ok": True, "check": payload, "fresh": fresh_js}
    return {"ok": True, "check": payload}



# Legacy Python API names; command-line verbs stay unchanged.
generar_clave = generate_key
legacy_generar_clave = generar_clave
firmar = sign
legacy_firmar = firmar
verificar = verify
legacy_verificar = verificar

if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("uso: gpu_mode_sign.py generar-clave | firmar | verificar [--fresh]", file=sys.stderr)
        sys.exit(2)
    if args[0] == "generar-clave":
        _priv, pub_hex = generate_key()
        print(f"clave del modo GPU GENERADA y custodiada:")
        print(f"  privada -> {PRIVATE_PATH} (600, FUERA del repo y del agente)")
        print(f"  pública (hex) -> {pub_hex}")
        print("CUSTODIÁ la privada fuera de la máquina. No la regeneres: es UNA.")
        sys.exit(0)
    if args[0] == "firmar":
        check, sig, pub_hex = sign()
        print(f"evidencia firmada:")
        print(f"  chequeo ok={check.get('ok')} gpu={check.get('gpu')}")
        print(f"  pública -> {GPU_PUB}")
        print(f"  firma   -> {GPU_SIG}")
        print(f"  json    -> {GPU_JSON}")
        sys.exit(0 if check.get("ok") else 1)
    if args[0] == "verificar":
        r = verify(fresh="--fresh" in args[1:])
        print(json.dumps(r, ensure_ascii=False, indent=2))
        sys.exit(0 if r["ok"] else 1)
    print(f"comando desconocido: {args[0]}", file=sys.stderr)
    sys.exit(2)
