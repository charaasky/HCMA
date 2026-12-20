#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión: sign_checkpoint.sign_checkpoint() funciona en TODOS los esquemas.

El refactor post-cuántico dejó `sign_checkpoint.py` usando `FA.serialization` (que
`asymmetric_signature` ya no define) y `_load_ed25519_private`, rompiendo la herramienta que firma
el checkpoint de la ceremonia CORTE. Ningún test la llamaba: los de checkpoint firmaban directo con
`FA.sign`. Acá se cubre el lado SIGN (derive pública desde privada + firma verificable), en ed25519
y en ML-DSA.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sign_checkpoint as SC  # noqa: E402
import asymmetric_signature as FA  # noqa: E402
import signature_scheme as SS  # noqa: E402
import hcma_monitor_daemon as MD  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _run_scheme(scheme):
    os.environ["HCMA_SIGNATURE_SCHEME"] = scheme
    tmp = tempfile.mkdtemp()
    priv_path = os.path.join(tmp, "privada.key")
    os.environ["HCMA_CHECKPOINT_PRIVADA"] = priv_path
    SC.PRIVATE_PATH = priv_path  # sign_checkpoint lee PRIVATE_PATH al vuelo

    priv_pem, pub_hex_gen = FA.generate_key_pair()
    with open(priv_path, "wb") as f:
        f.write(priv_pem)

    ckp = {"n_facts": 3, "n_facts_log": 5, "head_facts_log": "h1", "epoca_vieja": 1}
    sig_hex, pub_hex, canon = SC.sign_checkpoint(ckp)

    # la pública derivada coincide con la generada por el esquema
    ok_deriv = pub_hex == pub_hex_gen
    # la firma verifica contra la pública derivada (mismo contrato que el monitor)
    try:
        pub = SS.get()["load_public"](bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(sig_hex), FA.action_message("manifiesto", {"checkpoint": ckp}))
        ok_verif = True
    except Exception:
        ok_verif = False
    check(f"{scheme}: deriva pública == generada", ok_deriv, f"{pub_hex[:12]} vs {pub_hex_gen[:12]}")
    check(f"{scheme}: firma verifica contra pública derivada", ok_verif)


def _test_generate_key():
    """(issue #224) _generate_key es atómica (O_EXCL 0600) y tolera PRIVATE_PATH sin subdirectorio."""
    old = SC.PRIVATE_PATH
    try:
        tmp = tempfile.mkdtemp()
        priv = os.path.join(tmp, "sub", "privada.key")
        SC.PRIVATE_PATH = priv
        priv_pem, pub_hex = SC._generate_key()
        check("generate_key: privada 0600", (os.stat(priv).st_mode & 0o777) == 0o600)
        check("generate_key: pública derivable", pub_hex == FA.derive_public_hex(priv_pem))
        try:
            SC._generate_key()
            check("generate_key: segunda vez => FileExistsError", False, "no lanzó")
        except FileExistsError:
            check("generate_key: segunda vez => FileExistsError", True)

        # PRIVATE_PATH sin subdirectorio: os.makedirs("") no debe reventar
        SC.PRIVATE_PATH = "checkpoint_sin_dir.key"
        try:
            SC._generate_key()
            check("generate_key: sin subdirectorio funciona", os.path.exists("checkpoint_sin_dir.key"))
        finally:
            if os.path.exists("checkpoint_sin_dir.key"):
                os.remove("checkpoint_sin_dir.key")
    finally:
        SC.PRIVATE_PATH = old


def _test_write_anchor_atomic():
    """(issue #224) write_anchor escribe pub/sig/json de forma atómica (0644)."""
    old = (SC.CHECKPOINT_PUB, SC.CHECKPOINT_SIG, SC.CHECKPOINT_JSON)
    tmp = tempfile.mkdtemp()
    SC.CHECKPOINT_PUB = os.path.join(tmp, "checkpoint.pub")
    SC.CHECKPOINT_SIG = os.path.join(tmp, "checkpoint.sig")
    SC.CHECKPOINT_JSON = os.path.join(tmp, "checkpoint.json")
    try:
        SC.write_anchor("sig", "pub", '{"a":1}')
        check("write_anchor: pub", open(SC.CHECKPOINT_PUB).read() == "pub\n")
        # (issue #253) checkpoint.sig es JSON autodescriptivo {"sig", "scheme"}
        sig_meta = FA.json.loads(open(SC.CHECKPOINT_SIG).read())
        check("write_anchor: sig autodescriptivo (sig + scheme)",
              sig_meta.get("sig") == "sig" and sig_meta.get("scheme") == FA.active_scheme_name())
        check("write_anchor: json", open(SC.CHECKPOINT_JSON).read() == '{"a":1}\n')
        check("write_anchor: pub 0644", (os.stat(SC.CHECKPOINT_PUB).st_mode & 0o777) == 0o644)
        check("write_anchor: sig 0644", (os.stat(SC.CHECKPOINT_SIG).st_mode & 0o777) == 0o644)
    finally:
        SC.CHECKPOINT_PUB, SC.CHECKPOINT_SIG, SC.CHECKPOINT_JSON = old


def main():
    _run_scheme("ed25519")
    if getattr(SS, "mldsa", None) is not None:
        _run_scheme("mldsa44")
    else:
        print("SKIP: mldsa44 (ML-DSA) no disponible (cryptography<45)")
    _test_generate_key()
    _test_write_anchor_atomic()

    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
