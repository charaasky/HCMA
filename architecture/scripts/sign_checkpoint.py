#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sign_checkpoint.py — Phase 2 (closure 4): generates/keeps the offline human key for the
checkpoint and signs with it (NOT ephemeral).

Fable ruling: the checkpoint key must be PERSISTED and kept, not ephemeral per
run. An ephemeral key makes the signature "prove nothing between runs". This tool:

  - `generar-clave`: generates ONE key pair for the ACTIVE scheme (default ML-DSA `mldsa44`, FIPS 204;
    Ed25519 via `HCMA_SIGNATURE_SCHEME=ed25519`), stores the PRIVATE key in /var/lib/hcma-monitor/humano
    of the machine? NO — Fable: "private outside the machine". Stores the private key in a FILE
    kept outside the repo and out of the agent's reach (by default
    ~/.config/hcma/checkpoint_privada.key, 600, not versioned), and the PUBLIC one in
    /etc/hcma/checkpoint.pub (root-owned).
  - `firmar`: reads the kept private key (does not regenerate), signs the canonical checkpoint under
    the 'manifiesto' domain, writes the signature to /etc/hcma/checkpoint.sig.

The checkpoint key is DISTINCT from the signer key (102) and from the authorization key. It is used
only to freeze the pre-revocation head of Phase 2.

Usage:
  sudo python3 sign_checkpoint.py generar-clave
  sudo python3 sign_checkpoint.py firmar <store.db> [nonces.log] [epoca]
"""
import json
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPTS)
import asymmetric_signature as FA  # noqa: E402

ANCHOR_DIR = "/etc/hcma"
CHECKPOINT_PUB = os.path.join(ANCHOR_DIR, "checkpoint.pub")
CHECKPOINT_SIG = os.path.join(ANCHOR_DIR, "checkpoint.sig")
CHECKPOINT_JSON = os.path.join(ANCHOR_DIR, "checkpoint.json")

# The checkpoint private key lives OUTSIDE the repo and out of the agent's reach. By default in
# the operator's home (~, via HCMA_CHECKPOINT_PRIVADA), mode 600, NOT versioned. Fable: "private
# outside the machine" is the ideal; here it is kept locally but separate from the agent and signer.
PRIVATE_PATH = os.environ.get(
    "HCMA_CHECKPOINT_PRIVADA",
    os.path.expanduser("~/.config/hcma/checkpoint_privada.key"))


def _generate_key():
    """Generates the checkpoint key pair ONCE. Writes ONLY the private key (600) in the human's
    home, atomically (O_CREAT|O_EXCL con 0600 en la syscall: sin ventana 0644 bajo umask 022 ni
    TOCTOU de os.path.exists). La pública se deriva y se escribe a /etc recién en 'firmar'."""
    priv_pem, pub_hex = FA.generate_key_pair()
    priv_dir = os.path.dirname(PRIVATE_PATH)
    if priv_dir:
        os.makedirs(priv_dir, exist_ok=True)
    try:
        fd = os.open(PRIVATE_PATH, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        raise FileExistsError(f"la privada ya existe en {PRIVATE_PATH}. No la regeneres (es UNA).")
    with os.fdopen(fd, "wb") as f:
        f.write(priv_pem)
        f.flush()
        os.fsync(f.fileno())
    return priv_pem, pub_hex


def _load_private():
    """Reads the kept private key. If it does not exist, raises an error (does not regenerate: the key is ONE)."""
    if not os.path.exists(PRIVATE_PATH):
        raise FileNotFoundError(
            f"no existe la privada del checkpoint en {PRIVATE_PATH}. "
            f"Ejecutá 'generar-clave' UNA vez primero.")
    with open(PRIVATE_PATH, "rb") as f:
        return f.read()


def sign_checkpoint(checkpoint):
    """Signs the checkpoint with the KEPT private key (not ephemeral).

    Returns (firma_hex, publica_hex, checkpoint_canon).
    """
    priv_pem = _load_private()
    check_canon = json.dumps(checkpoint, sort_keys=True, ensure_ascii=False)
    signature = FA.sign("manifiesto", {"checkpoint": checkpoint}, private_key_bytes=priv_pem)
    # derive the public key from the private one (do not trust a file that might be missing)
    pub_hex = FA.derive_public_hex(priv_pem)
    return signature, pub_hex, check_canon


def _atomic_write(path, data, mode=0o644):
    """Escribe `data` atómicamente: temp en el mismo dir + flush + fsync + chmod + os.replace.
    Si falla, limpia el temporal (sin dejar archivos truncados ni parciales)."""
    d = os.path.dirname(path)
    if d:
        os.makedirs(d, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=os.path.basename(path) + ".", dir=d or ".")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_anchor(signature_hex, pub_hex, check_canon):
    """Writes pub/sig/json atómicamente a /etc/hcma (root-owned, 0644).

    `checkpoint.sig` es AUTODESCRIPTIVO (JSON {"sig", "scheme"}, issue #253): el lector valida
    anti-downgrade contra HCMA_SIGNATURE_SCHEME y, para retrocompatibilidad, sigue aceptando el hex
    crudo legacy bajo el esquema activo."""
    sig_meta = json.dumps({"sig": signature_hex, "scheme": FA.active_scheme_name()},
                          sort_keys=True)
    _atomic_write(CHECKPOINT_PUB, pub_hex + "\n")
    _atomic_write(CHECKPOINT_SIG, sig_meta + "\n")
    _atomic_write(CHECKPOINT_JSON, check_canon + "\n")
    return CHECKPOINT_PUB, CHECKPOINT_SIG, CHECKPOINT_JSON


if __name__ == "__main__":
    args = sys.argv[1:]
    if not args:
        print("uso: sign_checkpoint.py generar-clave | firmar <store> [nonces] [epoca]",
              file=sys.stderr)
        sys.exit(2)

    if args[0] == "generar-clave":
        priv_pem, pub_hex = _generate_key()
        print(f"clave del checkpoint GENERADA y custodiada:")
        print(f"  privada -> {PRIVATE_PATH} (600, FUERA del repo y del agente)")
        print(f"  pública (hex): {pub_hex}")
        print(f"  (nota: {CHECKPOINT_PUB} se escribe recién al ejecutar 'firmar', con sudo)")
        print("CUSTODIÁ la privada fuera de la máquina (Fable: 'privada fuera de la máquina').")
        print("No la regeneres: es UNA clave de una sola vez para congelar el head.")
        sys.exit(0)

    if args[0] == "firmar":
        from checkpoint_cutover import calculate_checkpoint, canonical
        store = args[1] if len(args) > 1 else os.environ.get(
            "HCMA_STORE", os.path.join(SCRIPTS, "..", "data", "memoria.db"))
        nonces = args[2] if len(args) > 2 else ""
        epoch = int(args[3]) if len(args) > 3 else None
        cp = calculate_checkpoint(store, nonces or None, epoch)
        check_canon = canonical(cp)
        print("Checkpoint a firmar:")
        print(check_canon)
        print()
        signature, pub_hex, _ = sign_checkpoint(cp)
        print(f"pública (checkpoint): {pub_hex}")
        print(f"firma (checkpoint) : {signature}")
        print()
        write_anchor(signature, pub_hex, check_canon)
        print(f"ancla fijada: {CHECKPOINT_SIG} + {CHECKPOINT_JSON}")
        sys.exit(0)

    print(f"comando desconocido: {args[0]}", file=sys.stderr)
    sys.exit(2)
