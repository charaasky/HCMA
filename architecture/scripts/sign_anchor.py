#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sign_anchor.py — offline signing of the external anchor head (cierra H1).

Root of H1: the anchor (public_anchor.PublicAnchor) is hash-chained and append-only, but UNSIGNED
and written by the SAME UID as the store. Whoever can write both the store and the anchor file can
recompute both coherently and leave `verify()` green.

This tool adds a SIGNED HEAD. The operator (offline, holding the private key) periodically freezes
the latest anchor head `(seq, head_hash)` with a signature. The monitor only VERIFIES (it holds the
public key at /etc/hcma/ancla.pub), never signs. A store+anchor writer cannot forge a valid head
because it lacks the private key; `verify()` then reports `ancla_firma_invalida` or
`ancla_firma_desvinculada`.

The anchor key is DISTINCT from the checkpoint key (sign_checkpoint.py) and the authorization key.

Usage:
  python3 sign_anchor.py generar-clave
  python3 sign_anchor.py firmar <anchor_path>
"""
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
import asymmetric_signature as FA  # noqa: E402
import public_anchor as PA  # noqa: E402

# The anchor private key lives OUTSIDE the repo and out of the agent's reach, in the operator's
# home (mode 600, not versioned). Distinct from checkpoint/humano keys.
PRIVATE_PATH = os.environ.get(
    "HCMA_ANCLA_PRIVADA",
    os.path.expanduser("~/.config/hcma/ancla_privada.key"))


def _generate_key():
    priv_pem, pub_hex = FA.generate_key_pair()
    os.makedirs(os.path.dirname(PRIVATE_PATH), exist_ok=True)
    if os.path.exists(PRIVATE_PATH):
        raise FileExistsError(f"la privada ya existe en {PRIVATE_PATH}. No la regeneres (es UNA).")
    fd = os.open(PRIVATE_PATH, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)
    os.chmod(PRIVATE_PATH, 0o600)
    return priv_pem, pub_hex


def _load_private():
    if not os.path.exists(PRIVATE_PATH):
        raise FileNotFoundError(
            f"no existe la privada del ancla en {PRIVATE_PATH}. "
            f"Ejecutá 'generar-clave' UNA vez primero.")
    with open(PRIVATE_PATH, "rb") as f:
        return f.read()


def _write_pub(pub_hex):
    """Writes the anchor public key where verify() reads it (get_pub_path(), root-owned in prod)."""
    pub_path = PA.get_pub_path()
    os.makedirs(os.path.dirname(pub_path), exist_ok=True)
    with open(pub_path, "w", encoding="utf-8") as f:
        f.write(pub_hex + "\n")
    os.chmod(pub_path, 0o644)
    return pub_path


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("uso: sign_anchor.py generar-clave | firmar <anchor_path>", file=sys.stderr)
        sys.exit(2)

    if args[0] == "generar-clave":
        priv_pem, pub_hex = _generate_key()
        pub_path = _write_pub(pub_hex)
        print("clave del ancla GENERADA y custodiada:")
        print(f"  privada -> {PRIVATE_PATH} (600, FUERA del repo y del agente)")
        print(f"  pública -> {pub_path}")
        print(f"  pública (hex): {pub_hex}")
        print("CUSTODIÁ la privada fuera de la máquina (Fable: 'privada fuera de la máquina').")
        print("No la regeneres: es UNA clave para congelar el head del ancla.")
        sys.exit(0)

    if args[0] == "firmar":
        anchor_path = args[1] if len(args) > 1 else os.environ.get("HCMA_ANCLA_PATH", "")
        if not anchor_path:
            print("faltó <anchor_path> y HCMA_ANCLA_PATH no está configurado", file=sys.stderr)
            sys.exit(2)
        priv_pem = _load_private()
        a = PA.PublicAnchor(anchor_path)
        signature, pub_hex = a.sign_head(priv_pem)
        _write_pub(pub_hex)
        print(f"ancla firmada:")
        print(f"  archivo  -> {anchor_path}")
        print(f"  firma    -> {PA.get_sig_path()}")
        print(f"  pública  -> {PA.get_pub_path()}")
        print(f"  pública (hex): {pub_hex}")
        print(f"  firma (hex)  : {signature[:32]}...")
        sys.exit(0)

    print(f"comando desconocido: {args[0]}", file=sys.stderr)
    sys.exit(2)
