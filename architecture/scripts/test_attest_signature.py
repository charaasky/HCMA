#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_attest_signature.py — la firma del manifest (hcma_attest --sign / verify_signature).

Fija que:
  - firmar con una clave externa produce un .sig autodescriptivo (pub + firma, dominio `attestacion`).
  - la verificación da valida=True sobre el manifest íntegro.
  - un cambio en el manifest invalida la firma (valida=False), distinto de un cambio de archivo (drift).
  - sin .sig, firmada=False (no se inventa una verificación).
  - una clave AJENA produce una firma válida con SU propia pub: la verificación es correcta, y por eso
    el ancla de confianza es el fingerprint de la pub del autor, comparado OUT-OF-BAND (no desde el repo).

Se saltea (exit 0) si no está disponible cryptography / el paquete hcma (la firma es opcional; la
integridad de archivos de --check sigue siendo stdlib).
"""
import importlib.util
import json
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

FAIL = 0


def check(name, ok, detail=""):
    global FAIL
    print(("  ✅ " if ok else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not ok:
        FAIL += 1


def _load():
    spec = importlib.util.spec_from_file_location(
        "hcma_attest", os.path.join(REPO, "hcma_attest.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _signing():
    try:
        if REPO not in sys.path:
            sys.path.insert(0, REPO)
        from hcma._core import asymmetric_signature as FA
        return FA
    except Exception:
        return None


def main():
    FA = _signing()
    if FA is None:
        print("SKIP: cryptography / paquete hcma no disponible (no se puede firmar acá)")
        return
    mod = _load()

    priv_pem, pub_hex = FA.generate_key_pair()
    with tempfile.TemporaryDirectory() as d:
        key = os.path.join(d, "attest.key")
        with open(key, "wb") as f:
            f.write(priv_pem)
        mf = {"schema": 1, "commit": "abc", "files": {"a.py": "0" * 64, "b.lean": "1" * 64}}
        mp = os.path.join(d, "MANIFEST.sha256")
        with open(mp, "w") as f:
            json.dump(mf, f, sort_keys=True)
        sp = os.path.join(d, "MANIFEST.sha256.sig")

        # 1. firmar
        sig = mod.sign(manifest_path=mp, sig_path=sp, private_key_path=key)
        check("firma autodescriptiva (pub + firma + dominio)",
              sig["pub"] == pub_hex and sig["domain"] == "attestacion"
              and len(sig["firma"]) >= 128)

        # 2. verificar íntegro
        v = mod.verify_signature(mf, sig_path=sp)
        check("verifica sobre manifest íntegro", v["firmada"] and v["valida"] is True,
              v.get("error") or "")

        # 3. fingerprint = sha256(pub bytes)
        check("fingerprint == sha256(pub bytes)", v["fingerprint"] == mod._fingerprint(pub_hex))

        # 4. tamper: cambio un hash del manifest -> inválida (no es drift de archivo, es el manifest)
        tampered = json.loads(json.dumps(mf))
        tampered["files"]["a.py"] = "f" * 64
        v2 = mod.verify_signature(tampered, sig_path=sp)
        check("cambio en el manifest invalida la firma", v2["valida"] is False)

        # 5. sin .sig -> firmada=False
        v3 = mod.verify_signature(mf, sig_path=os.path.join(d, "nope.sig"))
        check("sin .sig: firmada=False", v3["firmada"] is False and v3["valida"] is None)

        # 6. clave ajena: firma válida con SU pub -> el fingerprint difiere (ancla out-of-band)
        priv2, _ = FA.generate_key_pair()
        k2 = os.path.join(d, "other.key")
        with open(k2, "wb") as f:
            f.write(priv2)
        sp2 = os.path.join(d, "other.sig")
        mod.sign(manifest_path=mp, sig_path=sp2, private_key_path=k2)
        v4 = mod.verify_signature(mf, sig_path=sp2)
        check("clave ajena verifica con su propia pub (firma criptográficamente correcta)",
              v4["valida"] is True)
        check("fingerprint de la clave ajena difiere del autor",
              v4["fingerprint"] != v["fingerprint"])

    # 7. --require-signature / --pin (exit codes; auditoría round 2)
    test_check_require_signature_and_pin(FA, mod)

    print(f"\nRESULT: {FAIL} FAIL")
    sys.exit(1 if FAIL else 0)


def test_check_require_signature_and_pin(FA, mod):
    """--require-signature / --pin: ausencia de firma o desajuste de fingerprint deben dar exit
    != 0. Auditoría: antes borrar el .sig degradaba el chequeo a exit 0 (no detectable por CI)."""
    files = mod._scan()
    with tempfile.TemporaryDirectory() as d:
        mf = {"schema": 1, "commit": "x", "files": files}
        mp = os.path.join(d, "MANIFEST.sha256")
        with open(mp, "w") as f:
            json.dump(mf, f, sort_keys=True)
        sp = os.path.join(d, "MANIFEST.sha256.sig")
        priv_pem, pub_hex = FA.generate_key_pair()
        kp = os.path.join(d, "k")
        with open(kp, "wb") as f:
            f.write(priv_pem)
        mod.sign(manifest_path=mp, sig_path=sp, private_key_path=kp)
        fp = mod._fingerprint(pub_hex)
        orig_M, orig_S = mod.MANIFEST, mod.SIG
        try:
            mod.MANIFEST, mod.SIG = mp, sp
            check("check() sin flags => 0", mod.check() == 0)
            check("check(pin correcto) => 0", mod.check(pin=fp) == 0)
            check("check(pin incorrecto) => 3", mod.check(pin="0" * 64) == 3)
            check("check(require_signature, con sig) => 0", mod.check(require_signature=True) == 0)
            mod.MANIFEST, mod.SIG = mp, os.path.join(d, "nope.sig")
            check("check(require_signature, sin sig) => 3", mod.check(require_signature=True) == 3)
            check("check(sin require, sin sig) => 0", mod.check() == 0)
        finally:
            mod.MANIFEST, mod.SIG = orig_M, orig_S


if __name__ == "__main__":
    main()
