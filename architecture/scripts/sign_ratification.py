#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sign_ratification.py — firma (humano) una ratificación del spec Lean.

El humano tiene la clave privada; el monitor SOLO verifica con la pública registrada
(`pubkey:<autor>`). Genera la firma (esquema activo, default ML-DSA) sobre
(teorema, hash_declaracion, estado, idioma, nota, autor) con dominio `spec_ratificacion`
(`multisignatures`), y emite el op JSON listo para el canal de gobernanza.

Uso:
  # 1) generar un par (una vez) y registrar la pública con registrar_pubkey_hecho
  python3 architecture/scripts/sign_ratification.py --generar-clave
  # 2) firmar (el --hash se lee del manifiesto commiteado si se omite)
  python3 architecture/scripts/sign_ratification.py --priv clave.pem --autor mauro \
      --teorema T6_recall_puro_iff --estado ratificado [--idioma es] [--nota "..."]
"""
import argparse
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LSA  # noqa: E402
import multisignatures as FM  # noqa: E402


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--generar-clave", dest="generate_key", action="store_true",
                    help="generar un par (privada PEM + pública hex) y salir")
    ap.add_argument("--priv", dest="private_key_path", help="ruta de la clave privada (PEM)")
    ap.add_argument("--autor", dest="author", help="usuario validador (debe tener pubkey:<autor> registrada)")
    ap.add_argument("--teorema", dest="theorem")
    ap.add_argument("--estado", dest="state", choices=("ratificado", "ambiguo", "rechazado"))
    ap.add_argument("--hash", dest="declaration_hash", help="hash de la declaración (default: del manifiesto)")
    ap.add_argument("--idioma", dest="language", default="es")
    ap.add_argument("--nota", dest="note", default="")
    a = ap.parse_args(argv)

    if a.generate_key:
        priv_pem, pub_hex = FM.generate_key_pair()
        print("PÚBLICA (hex):", pub_hex)
        print("PRIVADA (PEM — guardala FUERA del repo):")
        print(priv_pem.decode())
        print("\nRegistrá la pública con registrar_pubkey_hecho (pubkey:<autor>).")
        return 0

    for flag, val in (("--teorema", a.theorem), ("--estado", a.state),
                      ("--autor", a.author), ("--priv", a.private_key_path)):
        if not val:
            print(f"ERROR: falta {flag}", file=sys.stderr)
            return 2

    hash_decl = a.declaration_hash
    if not hash_decl:
        decl = LSA.explain_theorem(LSA.load_manifest(), a.theorem)
        if decl is None:
            print(f"ERROR: teorema no existe en el manifiesto: {a.theorem}", file=sys.stderr)
            return 2
        hash_decl = decl["hash"]

    with open(a.private_key_path, "rb") as f:
        priv_pem = f.read()

    signature = FM.sign_ratification(a.theorem, hash_decl, a.state, a.language, a.note,
                                 a.author, priv_pem)
    op = {"tipo": "ratificar_teorema", "teorema": a.theorem, "estado": a.state,
          "hash_lean": hash_decl, "idioma": a.language, "nota": a.note,
          "autor": a.author, "firma": signature}
    print(json.dumps(op, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
