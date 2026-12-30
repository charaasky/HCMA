#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""multisignatures.py — active-scheme (default ML-DSA) PER VALIDATOR for real multi-signature (P0 A5).

Converts the "multi-row" deletion/governance (votes by username, without crypto) into
real "multi-signature": each validator has their own key pair (active scheme) and their vote goes SIGNED and bound to the
hash of the proposal, with EXPIRATION. The monitor verifies the signature against the REGISTERED PUBLIC KEY
of THAT validator (not against a single human key).

Unlike `asymmetric_signature.py` (a single human key with a PIN anchor), here there are N keys,
one per validator, and verification is by explicit pubkey (hex) WITHOUT a global anchor: the pubkey
is registered as a governed fact in the memory and its integrity is covered by the hash chain (external
anchor + verify()). The pubkey registry is the identity of the validators.

Signature domains (domain separation, avoids cross-use of signatures):
  voto_revocacion      — deletion vote of a fact
  voto_cambio_quorum   — vote to change the current quorum
  rotar_pubkey         — validator key rotation (or endorsement of a new validator)
"""
import hashlib
import json
from functools import wraps

from . import signature_scheme as SS
from cryptography.exceptions import InvalidSignature

DOMAIN_VOTE_REVOCATION = "voto_revocacion"
DOMAIN_VOTE_CHANGE_QUORUM = "voto_cambio_quorum"
DOMAIN_VOTE_ACTION = "voto_accion_gobernada"
DOMAIN_ROTATE_PUBKEY = "rotar_pubkey"
DOMAIN_SPEC_RATIFICATION = "spec_ratificacion"
DOMAIN_SPEC_RATIFICACION = DOMAIN_SPEC_RATIFICATION  # Legacy public alias.
LEGACY_DOMAIN_SPEC_RATIFICACION = DOMAIN_SPEC_RATIFICACION
DOMAINS = (DOMAIN_VOTE_REVOCATION, DOMAIN_VOTE_CHANGE_QUORUM, DOMAIN_VOTE_ACTION,
           DOMAIN_ROTATE_PUBKEY, DOMAIN_SPEC_RATIFICATION)

# Vote validity window (seconds): once the expiration passes, the vote is rejected.
EXPIRATION_VOTE_SEG = 300


class InvalidMultisignatureError(ValueError):
    """The key/signature/domain is not valid for the per-validator multi-signature."""


def generate_key_pair():
    """Generates a key pair for the ACTIVE scheme. Returns (privada_pem_bytes, publica_hex)."""
    priv_pem, pub = SS.get()["generate"]()
    return priv_pem, pub.hex()


def pubkey_valid(pub_hex, scheme=None):
    """Is `pub_hex` a well-formed public key for `scheme` (default: ACTIVE scheme)?"""
    if not isinstance(pub_hex, str) or len(pub_hex) != SS.public_key_size(scheme) * 2:
        return False
    try:
        SS.get(scheme)["load_public"](bytes.fromhex(pub_hex))
        return True
    except (ValueError, TypeError, SS.SignatureSchemeError):
        return False


def _load_private(priv_pem):
    try:
        return SS.get()["load_private"](priv_pem)
    except SS.SignatureSchemeError as e:
        raise InvalidMultisignatureError(str(e)) from e


# ── canonical proposal hash (what gets signed) ──────────────────────────────
def compute_proposal_hash(kind, fields):
    """SHA-256 of `{tipo, **campos}` (canonical JSON, sorted, without NaN). Deterministic."""
    payload = {"tipo": kind, **fields}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
        .encode("utf-8")).hexdigest()


def hash_proposal_revocation(key, reason, category, quorum, proposed_by, proposal_timestamp):
    """Binding hash of a REVOCATION proposal (immutable fields of the proposal)."""
    return compute_proposal_hash(DOMAIN_VOTE_REVOCATION, {
        "key": key, "motivo": reason, "categoria": category,
        "quorum": quorum, "propuesta_por": proposed_by, "ts_propuesta": proposal_timestamp,
    })


def hash_proposal_change_quorum(n, proposed_by, quorum_actual, proposal_timestamp):
    """Binding hash of a QUORUM CHANGE proposal (immutable fields)."""
    return compute_proposal_hash(DOMAIN_VOTE_CHANGE_QUORUM, {
        "n": n, "propuesta_por": proposed_by,
        "quorum_actual": quorum_actual, "ts_propuesta": proposal_timestamp,
    })


def hash_proposal_action_governed(action_type, objective, reason, quorum, proposed_by,
                                     proposal_timestamp, payload=None):
    """Binding hash of a GOVERNED ACTION (security-degrading: rehabilitate incident,
    remove agent, install/wire tool). Reuses the vote domain separation.

    `payload` (mitigation / {tool, input_schema, descripcion, riesgo} / reason) is included
    CANONICALLY so a signed vote binds the EXACT action parameters — not just
    (tipo, objetivo, motivo, quorum, autor, ts). Sin esto, dos propuestas con el mismo
    (tipo, objetivo, motivo, quorum, autor, ts) pero distinto `payload` tendrían el mismo hash."""
    return compute_proposal_hash(DOMAIN_VOTE_ACTION, {
        "tipo_accion": action_type, "objetivo": objective, "motivo": reason,
        "quorum": quorum, "propuesta_por": proposed_by, "ts_propuesta": proposal_timestamp,
        "payload": payload or {},
    })


def hash_pubkey_rotation(user, new_pubkey_hex, ts_exp):
    """Binding hash of a validator public-key ROTATION (or endorsement of a new
    validator). Binds the user, the NEW public key and the signature expiration."""
    return compute_proposal_hash(DOMAIN_ROTATE_PUBKEY, {
        "usuario": user, "pubkey_hex": new_pubkey_hex, "ts_exp": int(ts_exp),
    })


def _message_vote(domain, proposal_hash, author, ts_exp):
    """Canonical message that gets signed: separate domain + {hash_propuesta, autor, ts_exp}."""
    if domain not in DOMAINS:
        raise InvalidMultisignatureError(f"dominio desconocido: {domain}")
    body = json.dumps({"hash_propuesta": proposal_hash, "autor": author,
                         "ts_exp": int(ts_exp)}, sort_keys=True, ensure_ascii=False,
                        allow_nan=False)
    return f"{domain}::{body}".encode("utf-8")


def sign_vote(domain, proposal_hash, author, ts_exp, priv_pem):
    """Signs a vote with the validator's private key. Returns hex signature (128 chars)."""
    priv = _load_private(priv_pem)
    return priv.sign(_message_vote(domain, proposal_hash, author, ts_exp)).hex()


def verify_vote(domain, proposal_hash, author, ts_exp, signature_hex, pub_hex):
    """Verifies a signature against the validator's EXPLICIT pubkey. False on any change."""
    if not pubkey_valid(pub_hex):
        return False
    if not isinstance(signature_hex, str) or len(signature_hex) != SS.signature_size() * 2:
        return False
    try:
        pub = SS.get()["load_public"](bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(signature_hex),
                   _message_vote(domain, proposal_hash, author, ts_exp))
        return True
    except (ValueError, TypeError, InvalidSignature, SS.SignatureSchemeError):
        return False


# ── ratificación del spec Lean (explicar_lean): firma por validador ────────
_RATIFICATION_LEGACY_KEYWORDS = {
    "teorema": "theorem", "hash_declaracion": "declaration_hash", "estado": "state",
    "idioma": "language", "nota": "note", "autor": "author",
}


def _accept_legacy_ratification_keywords(function):
    """Accept the previous keyword names without changing the signed payload."""
    @wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _RATIFICATION_LEGACY_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_ratification_keywords
def message_ratification(theorem, declaration_hash, state, language, note, author):
    """Canonical message for a spec-ratification signature (domain separation)."""
    body = json.dumps({"teorema": theorem, "hash_declaracion": declaration_hash,
                       "estado": state, "idioma": language, "nota": note, "autor": author},
                      sort_keys=True, ensure_ascii=False, allow_nan=False)
    return f"{DOMAIN_SPEC_RATIFICATION}::{body}".encode("utf-8")


@_accept_legacy_ratification_keywords
def sign_ratification(theorem, declaration_hash, state, language, note, author, priv_pem):
    """Sign a spec-ratification with the validator's private key."""
    priv = _load_private(priv_pem)
    return priv.sign(message_ratification(theorem, declaration_hash, state, language, note, author)).hex()


@_accept_legacy_ratification_keywords
def verify_ratification(theorem, declaration_hash, state, language, note, author,
                        signature_hex, pub_hex, scheme=None):
    """Verify a spec-ratification signature against the validator's explicit public key.

    `scheme` (default: ACTIVE scheme) debe coincidir con el esquema registrado en la atestación,
    para que el snapshot se verifique contra el esquema con el que se FIRMÓ (no el del runner)."""
    if not pubkey_valid(pub_hex, scheme=scheme):
        return False
    if not isinstance(signature_hex, str) or len(signature_hex) != SS.signature_size(scheme) * 2:
        return False
    try:
        pub = SS.get(scheme)["load_public"](bytes.fromhex(pub_hex))
        pub.verify(bytes.fromhex(signature_hex),
                   message_ratification(theorem, declaration_hash, state, language, note, author))
        return True
    except (ValueError, TypeError, InvalidSignature, SS.SignatureSchemeError):
        return False


# Legacy API aliases preserve callers that imported the Spanish names.
message_ratificacion = message_ratification
legacy_message_ratificacion = message_ratificacion
sign_ratificacion = sign_ratification
legacy_sign_ratificacion = sign_ratificacion
verify_ratificacion = verify_ratification
legacy_verify_ratificacion = verify_ratificacion


if __name__ == "__main__":
    priv, pub = generate_key_pair()
    hp = hash_proposal_revocation("k", "m", "error", 1, "admin", "2026-01-01T00:00:00Z")
    ts_exp = 9999999999
    signature = sign_vote(DOMAIN_VOTE_REVOCATION, hp, "usuario1", ts_exp, priv)
    print("pública:", pub)
    print("firma ok:", verify_vote(DOMAIN_VOTE_REVOCATION, hp, "usuario1", ts_exp, signature, pub))
    print("firma forjada:", verify_vote(DOMAIN_VOTE_REVOCATION, hp, "usuario1", ts_exp,
                                           "0" * (SS.signature_size() * 2), pub))
