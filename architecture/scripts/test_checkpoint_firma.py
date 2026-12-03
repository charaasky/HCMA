#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_checkpoint_firma.py — regresión del hallazgo #1: la firma del checkpoint se VERIFICA.

Antes `verificar_checkpoint()` solo comprobaba que `checkpoint.sig` EXISTIERA (un atacante que
escribe en /etc/hcma podía forjar checkpoint.json + .sig). Ahora se valida la firma Ed25519 del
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


def check(nombre, cond, detalle=""):
    print(("  ✅ " if cond else "  ❌ ") + nombre + (("  " + detalle) if detalle else ""))
    if not cond:
        FAIL.append(nombre)


def _escribir_ancla(tmp, pub_hex, sig_hex, ckp):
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
    priv_pem, pub_hex = FA.generar_par()
    ckp = {"store_digest": "abc123", "n_facts": 10, "n_facts_log": 5,
           "head_facts_log": "h1", "epoca_vieja": 1}
    sig = FA.firmar("manifiesto", {"checkpoint": ckp}, privada_bytes=priv_pem)

    # 1) firma válida
    _escribir_ancla(tmp, pub_hex, sig, ckp)
    check("firma válida verifica", MD._verificar_firma_checkpoint(ckp) is True)

    # 2) checkpoint alterado (mismo .sig, contenido distinto)
    ckp_alterado = dict(ckp, n_facts=999)
    check("checkpoint alterado NO verifica", MD._verificar_firma_checkpoint(ckp_alterado) is False)

    # 3) firma forjada (clave pública equivocada)
    _, pub_mala = FA.generar_par()
    _escribir_ancla(tmp, pub_mala, sig, ckp)
    check("clave pública equivocada NO verifica", MD._verificar_firma_checkpoint(ckp) is False)

    # 4) firma forjada (firma de otro payload)
    _escribir_ancla(tmp, pub_hex, sig, ckp)
    sig_mala = FA.firmar("manifiesto", {"checkpoint": dict(ckp, n_facts=999)}, privada_bytes=priv_pem)
    _escribir_ancla(tmp, pub_hex, sig_mala, ckp)
    check("firma de otro checkpoint NO verifica", MD._verificar_firma_checkpoint(ckp) is False)

    # 5) falta de checkpoint.pub
    _escribir_ancla(tmp, pub_hex, sig, ckp)
    os.remove(MD.CKP_PUB)
    check("sin checkpoint.pub NO verifica (fail-closed)", MD._verificar_firma_checkpoint(ckp) is False)

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
