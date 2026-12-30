#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""signature_scheme.py — algorithm-agnostic signature schemes (issue #102).

The NSA advisory (https://words.filippo.io/nsa-advisory/) implicates 256-bit elliptic curves,
including Ed25519, which HCMA hardcoded everywhere. This module provides a SCHEME REGISTRY so
the algorithm can be swapped (Ed25519 → ML-DSA / P-384 / RSA-3072) WITHOUT touching callers.

Schemes (verified in this environment: cryptography 51.0.1, backend.mldsa_supported()=True):
  - ed25519   : legacy (implicated by the advisory; solo backward-compat).  32 B pk, 64 B sig.
  - mldsa44   : ML-DSA-44 (FIPS 204, NIST L2 ≈ 128-bit).  1,312 B pk, 2,420 B sig.
  - mldsa65   : ML-DSA-65 (FIPS 204, NIST L3 ≈ 192-bit).  1,952 B pk, 3,309 B sig.
  - mldsa87   : ML-DSA-87 (FIPS 204, NIST L5 ≈ 256-bit).  2,592 B pk, 4,627 B sig.

Selection: env var `HCMA_SIGNATURE_SCHEME` (default "mldsa44").

Serialization contract (uniform across schemes):
  - private key : PEM (PKCS8, unencrypted)
  - public key  : RAW bytes (hex in the .pub file)
  - signature   : RAW bytes (hex on the wire/store)

The caller (`asymmetric_signature.py`) keeps domain separation and the public-key PIN anchor;
this module only abstracts the ALGORITHM (generate/load/sign/verify + sizes). The `.sign(data)`
and `.verify(signature, data)` methods are uniform across Ed25519 and ML-DSA (both hash the
message internally), so callers do not branch on the scheme.
"""
import os

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

try:
    from cryptography.hazmat.primitives.asymmetric import mldsa
except ImportError:  # cryptography < 45 (sin ML-DSA): degrada a ed25519-only, no rompe el módulo
    mldsa = None


class SignatureSchemeError(ValueError):
    """Unknown or unsupported signature scheme."""


def _ed25519_generate():
    priv = ed25519.Ed25519PrivateKey.generate()
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_pem = priv.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    return priv_pem, pub


def _ed25519_load_private(pem):
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, ed25519.Ed25519PrivateKey):
        raise SignatureSchemeError("la clave privada no es Ed25519")
    return key


def _ed25519_load_public(raw):
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def _mldsa_factory(priv_cls, pub_cls, name):
    """Builds generate/load_private/load_public for one ML-DSA level (44/65/87)."""
    def generate():
        priv = priv_cls.generate()
        pub = priv.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        priv_pem = priv.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption())
        return priv_pem, pub

    def load_private(pem):
        key = serialization.load_pem_private_key(pem, password=None)
        if not isinstance(key, priv_cls):
            raise SignatureSchemeError(f"la clave privada no es {name}")
        return key

    def load_public(raw):
        return pub_cls.from_public_bytes(raw)

    return generate, load_private, load_public


SCHEMES: dict[str, dict] = {}


def _register(name, sig_size, pub_size, generate, load_private, load_public):
    SCHEMES[name] = {
        "name": name,
        "sig_size": sig_size,   # bytes
        "pub_size": pub_size,   # bytes
        "generate": generate,
        "load_private": load_private,
        "load_public": load_public,
    }


_register("ed25519", 64, 32, _ed25519_generate, _ed25519_load_private, _ed25519_load_public)

if mldsa is not None:
    for _name, _priv_cls, _pub_cls, _sig_size, _pub_size in (
        ("mldsa44", mldsa.MLDSA44PrivateKey, mldsa.MLDSA44PublicKey, 2420, 1312),
        ("mldsa65", mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 3309, 1952),
        ("mldsa87", mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 4627, 2592),
    ):
        _generate, _load_private, _load_public = _mldsa_factory(_priv_cls, _pub_cls, _name)
        _register(_name, _sig_size, _pub_size, _generate, _load_private, _load_public)


# (E2, issue #102) default post-quantum: ML-DSA-44 (FIPS 204, NIST L2). La migración de ed25519
# a ML-DSA está COMPLETA: todo lo nuevo firma con ML-DSA por defecto. Un deploy existente con
# claves/firmas ed25519 debe migrar (docs/PQC-MIGRATION.md) o fijar HCMA_SIGNATURE_SCHEME=ed25519.
DEFAULT_SCHEME = "mldsa44"


def get(name=None):
    """Returns the scheme dict selected by `name` or HCMA_SIGNATURE_SCHEME (default mldsa44)."""
    name = name or os.environ.get("HCMA_SIGNATURE_SCHEME", DEFAULT_SCHEME)
    if name not in SCHEMES:
        if name.startswith("mldsa") and mldsa is None:
            raise SignatureSchemeError(
                f"{name!r} requiere ML-DSA (cryptography>=45.0.0); actualizá cryptography")
        raise SignatureSchemeError(f"esquema de firma desconocido: {name!r}")
    return SCHEMES[name]


def active_scheme_name():
    """Nombre canónico del esquema activo: misma fuente que `get()` (HCMA_SIGNATURE_SCHEME o
    DEFAULT_SCHEME). Sirve para serializar el metadato de esquema en archivos `.sig`
    (ancla/checkpoint) y para que el lector valide anti-downgrade: el `scheme` declarado debe
    coincidir con el activo (nunca se despacha a un algoritmo distinto/más débil)."""
    return get()["name"]


def signature_size(name=None):
    """Signature size in BYTES for the active/selected scheme."""
    return get(name)["sig_size"]


def public_key_size(name=None):
    """Public key size in BYTES for the active/selected scheme."""
    return get(name)["pub_size"]


def sign(name, private_key_bytes, message):
    """Signs `message` with the scheme's private key. Returns signature bytes."""
    return get(name)["load_private"](private_key_bytes).sign(message)


def verify(name, public_key_bytes, message, signature):
    """Verifies `signature` over `message`. Returns True/False (never raises)."""
    try:
        get(name)["load_public"](public_key_bytes).verify(signature, message)
        return True
    except (ValueError, InvalidSignature, SignatureSchemeError):
        return False
