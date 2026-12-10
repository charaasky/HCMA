#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_signature_scheme.py — la abstracción de firma (issue #102) es intercambiable.

Verifica que los 4 esquemas (ed25519 + ML-DSA 44/65/87) hacen generate→sign→verify correctamente,
que `asymmetric_signature` despacha por `HCMA_SIGNATURE_SCHEME`, y que el chequeo de longitud de
firma es dependiente del esquema (no un 128 hardcodeado).
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import asymmetric_signature as FA  # noqa: E402
import signature_scheme as SS  # noqa: E402


def check(label, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + label + (f"  [{detail}]" if detail and not cond else ""))
    assert cond, label


def _roundtrip(name):
    scheme = SS.get(name)
    priv_pem, pub = scheme["generate"]()
    msg = b"payload de prueba (issue #102)"
    sig = SS.sign(name, priv_pem, msg)
    check(f"{name}: firma tamaño correcto", len(sig) == scheme["sig_size"], f"{len(sig)} != {scheme['sig_size']}")
    check(f"{name}: pk tamaño correcto", len(pub) == scheme["pub_size"], f"{len(pub)} != {scheme['pub_size']}")
    check(f"{name}: verifica firma válida", SS.verify(name, pub, msg, sig))
    check(f"{name}: rechaza mensaje alterado", not SS.verify(name, pub, b"otro mensaje", sig))
    check(f"{name}: rechaza firma aleatoria", not SS.verify(name, pub, msg, b"\x00" * scheme["sig_size"]))


def main():
    if getattr(SS, "mldsa", None) is None:
        print("SKIP: ML-DSA no disponible (cryptography<45); no se puede probar la intercambiabilidad")
        sys.exit(0)

    # 1) round-trip por esquema (generación → firma → verificación)
    for name in ("ed25519", "mldsa44", "mldsa65", "mldsa87"):
        _roundtrip(name)

    # 2) asymmetric_signature despacha por HCMA_SIGNATURE_SCHEME
    for name in ("ed25519", "mldsa44", "mldsa87"):
        os.environ["HCMA_SIGNATURE_SCHEME"] = name
        priv_pem, pub_hex = FA.generate_key_pair()
        msg = FA.action_message("autorizacion", {"k": "v"})
        sig_hex = FA.sign("autorizacion", {"k": "v"}, private_key_bytes=priv_pem)
        check(f"FA[{name}]: firma hex de longitud correcta", len(sig_hex) == SS.signature_size(name) * 2, f"{len(sig_hex)}")
        # round-trip con la MISMA clave (sin depender del pin: verificamos vía SS)
        ok = SS.verify(name, bytes.fromhex(pub_hex), msg, bytes.fromhex(sig_hex))
        check(f"FA[{name}]: sign/verify round-trip", ok)

    # 3) el chequeo de longitud de FA.verify es dependiente del esquema
    os.environ["HCMA_SIGNATURE_SCHEME"] = "mldsa87"
    check("FA.verify rechaza firma de longitud Ed25519 (128)", not FA.verify("autorizacion", {}, "0" * 128))

    # 4) esquema desconocido → rechazo explícito
    try:
        SS.get("rsa999")
        check("esquema desconocido rechazado", False)
    except SS.SignatureSchemeError:
        check("esquema desconocido rechazado", True)

    # 5) multisignatures (quórum) también despacha por esquema
    import multisignatures as FM
    for name in ("ed25519", "mldsa44", "mldsa87"):
        os.environ["HCMA_SIGNATURE_SCHEME"] = name
        priv_pem, pub_hex = FM.generate_key_pair()
        hp = FM.hash_proposal_revocation("k", "m", "error", 2, "admin", "2026-01-01T00:00:00Z")
        sig = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "u1", 9999999999, priv_pem)
        check(f"FM[{name}]: sign_vote/verify_vote round-trip",
              FM.verify_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "u1", 9999999999, sig, pub_hex))
        check(f"FM[{name}]: rechaza voto forjado",
              not FM.verify_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "u1", 9999999999,
                                 "0" * (SS.signature_size(name) * 2), pub_hex))

    print("\nTEST_SIGNATURE_SCHEME OK")


if __name__ == "__main__":
    main()
