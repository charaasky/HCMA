#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_checkpoint_signature.py — regresión del hallazgo #1: la firma del checkpoint se VERIFICA.

Antes `verify_checkpoint()` solo comprobaba que `checkpoint.sig` EXISTIERA (un atacante que
escribe en /etc/hcma podía forjar checkpoint.json + .sig). Ahora se valida la firma del esquema activo del
payload {"checkpoint": <dict>} bajo el dominio 'manifiesto' contra checkpoint.pub.

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import hcma_monitor_daemon as MD  # noqa: E402
import asymmetric_signature as FA  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _write_anchor(tmp, pub_hex, sig_hex, ckp):
    pub = os.path.join(tmp, "checkpoint.pub")
    sig = os.path.join(tmp, "checkpoint.sig")
    js = os.path.join(tmp, "checkpoint.json")
    with open(pub, "w") as f:
        f.write(pub_hex + "\n")
    with open(sig, "w") as f:
        f.write(sig_hex + "\n")
    with open(js, "w") as f:
        f.write(FA.json.dumps(ckp, sort_keys=True, ensure_ascii=False) + "\n")
    MD.CKP_PUB, MD.CKP_SIG, MD.CKP_JSON = pub, sig, js
    return pub, sig, js


def main():
    tmp = tempfile.mkdtemp()
    priv_pem, pub_hex = FA.generate_key_pair()
    ckp = {"store_digest": "abc123", "n_facts": 10, "n_facts_log": 5,
           "head_facts_log": "h1", "epoca_vieja": 1}
    sig = FA.sign("manifiesto", {"checkpoint": ckp}, private_key_bytes=priv_pem)

    # 1) firma válida
    _write_anchor(tmp, pub_hex, sig, ckp)
    check("firma válida verifica", MD._verify_checkpoint_signature(ckp) is True)

    # 2) checkpoint alterado (mismo .sig, contenido distinto)
    ckp_alterado = dict(ckp, n_facts=999)
    check("checkpoint alterado NO verifica", MD._verify_checkpoint_signature(ckp_alterado) is False)

    # 3) firma forjada (clave pública equivocada)
    _, pub_mala = FA.generate_key_pair()
    _write_anchor(tmp, pub_mala, sig, ckp)
    check("clave pública equivocada NO verifica", MD._verify_checkpoint_signature(ckp) is False)

    # 4) firma forjada (firma de otro payload)
    _write_anchor(tmp, pub_hex, sig, ckp)
    sig_mala = FA.sign("manifiesto", {"checkpoint": dict(ckp, n_facts=999)}, private_key_bytes=priv_pem)
    _write_anchor(tmp, pub_hex, sig_mala, ckp)
    check("firma de otro checkpoint NO verifica", MD._verify_checkpoint_signature(ckp) is False)

    # 5) falta de checkpoint.pub
    _write_anchor(tmp, pub_hex, sig, ckp)
    os.remove(MD.CKP_PUB)
    check("sin checkpoint.pub NO verifica (fail-closed)", MD._verify_checkpoint_signature(ckp) is False)

    # 6) (issue #253) formato autodescriptivo (JSON {"sig", "scheme"}) verifica
    _write_anchor(tmp, pub_hex, sig, ckp)
    with open(MD.CKP_SIG, "w") as f:
        f.write(FA.json.dumps({"sig": sig, "scheme": FA.active_scheme_name()}, sort_keys=True) + "\n")
    check("formato JSON autodescriptivo verifica", MD._verify_checkpoint_signature(ckp) is True)

    # 7) (issue #253) anti-downgrade: scheme declarado distinto/null/"" al activo => NO verifica
    for bad in ("ed25519", None, ""):
        with open(MD.CKP_SIG, "w") as f:
            f.write(FA.json.dumps({"sig": sig, "scheme": bad}, sort_keys=True) + "\n")
        check(f"scheme {bad!r} => NO verifica (anti-downgrade)",
              MD._verify_checkpoint_signature(ckp) is False)

    # 8) (issue #253) retrocompatibilidad: hex crudo legacy (sin metadato) verifica
    _write_anchor(tmp, pub_hex, sig, ckp)
    check("hex crudo legacy verifica (retrocompatibilidad)", MD._verify_checkpoint_signature(ckp) is True)

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
