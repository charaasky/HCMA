#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""asymmetric_signature.py — active-scheme signature (default ML-DSA) to close the 'ONLY human authorizes' channel (Fable P0-a).

PROBLEM it solves (Fable 5.2 ruling): symmetric HMAC does not guarantee 'human only', because the
same key that VERIFIES can also SIGN. Any code inside the trust boundary (the dispatcher, the
LLM-generated impl, a tool) that reaches `_clave_humana()` can self-consent. The realistic attacker
does not guess the signature: they CALCULATE it.

SOLUTION: asymmetry. The agent process (runtime/verifier) only has the PUBLIC KEY; with it it can
VERIFY but can NOT SIGN. The PRIVATE KEY lives OUTSIDE the repo and outside the agent process (a
human file), only touched by a separate CLI that the human runs.

  human (CLI `firmar`)    -> private key ~/.config/hcma/humano_ed25519.key
  runtime (verifier)      -> public key ~/.config/hcma/humano_ed25519.pub

File names (outside the repo; legacy `ed25519` name kept, the key is the ACTIVE scheme):
  ~/.config/hcma/humano_ed25519.key   (private, mode 600, only the human)
  ~/.config/hcma/humano_ed25519.pub   (public, readable by the runtime)

Domain separation: each signature includes a canonical context LABEL (why it is signed), so that a
'manifiesto' signature does not serve as an 'autorizacion' and vice versa. The signed payload is a
stable JSON serialization (sort_keys, allow_nan=False, no silent default=str).

Does NOT touch `provenance.py` (provenance/objective/topology signatures). This layer is ONLY for the
authorization of ACTIONS (deontic), where the self-consent risk is higher.
"""
import json
import os
import sys
import hashlib

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

from . import signature_scheme as SS  # noqa: E402
from cryptography.exceptions import InvalidSignature  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402


class InvalidSignatureError(ValueError):
    """The signature does not verify against the public key, or the domain/payload changed."""


# The linter does not resolve the type returned by load_pem_private_key (union of all keys).
# We narrow explicitly to the private key that DOES have .sign() (Ed25519 or ML-DSA).
def _load_private(private_key_bytes: bytes):
    """Loads the private key for the ACTIVE scheme (Ed25519 or ML-DSA)."""
    try:
        return SS.get()["load_private"](private_key_bytes)
    except SS.SignatureSchemeError as e:
        raise InvalidSignatureError(str(e))


# Backward-compat alias (tests + any external caller that used the old Ed25519-specific name).
_load_ed25519_private = _load_private

# UID BOUNDARY (Fable P0): the PRIVATE key lives in the home of a SEPARATE signer user
# (`hcma-signer`), not this user. If the runtime/agent tries to read the private key on its own,
# the filesystem denies access (EACCES), not the code. `signer_uid` resolves the paths by role with
# FIXED defaults (hcma-signer → /var/lib/hcma-signer/). NO `~/.config/hcma/` fallback: a key can
# never silently land in the runtime's own home when HCMA_SIGNER_USER is unset.
def _boundary_paths():
    """Returns (private_path, public_path) resolved by the UID boundary (`signer_uid`).

    The signer user/home are FIXED defaults; `HCMA_SIGNER_HOME`/`HCMA_SIGNER_USER` are honored only
    for the PATH (never for the UID check), and the test override is a module attribute (monkeypatch,
    not env). Always delegates to signer_uid — no dev-mode fallback to the runtime's own home."""
    from . import signer_uid as FU
    return FU.private_path(), FU.public_path()

# Valid domain labels (what is being signed). Prevents cross-use of signatures.
# `ancla` freezes the external anchor head (H1 root fix): a signature of the store's
# (seq, head_hash) checkpoint that the monitor can verify but never forge.
# `gpu_mode` signs the VFIO passthrough isolation evidence before enabling GPU (Cloud Hypervisor).
# `attestacion` signs the committed MANIFEST.sha256 (hcma_attest.py --sign): the file-integrity
# manifest of the product code, so a third party can tell drift from tamper.
# `release` signs the short RELEASE DECLARATION (release-vX.Y.Z.txt: version → commit → tree →
# tar sha256), so the release name is bound to the exact commit/tree under the SAME key f857….
DOMAINS = ("autorizacion", "manifiesto", "objetivo", "procedencia", "topologia",
           "ancla", "gpu_mode", "attestacion", "release")

# The runtime NEVER has any reason to import the private key. If someone tries to sign from the
# runtime, it fails with FileNotFoundError (the private key is not in its scope). In testing, path
# override is allowed ONLY via test environment variables, never in production.


def _read_key(path):
    if not os.path.exists(path):
        raise InvalidSignatureError(f"no existe {path}")
    with open(path, "rb") as f:
        return f.read()


# ─────────────────────────────────────────────────────────────────────────────
# TRUST ANCHOR (Fable P0 5th revision, item 4): 'verify the signature when reading,
# with the anchor outside the agent's write scope'.
# ─────────────────────────────────────────────────────────────────────────────
# The agent could replace the PUBLIC key (readable .pub file or the env var) to make its own
# signatures verify. Closure: PIN of the public key. The real public key has a known sha256 hash
# (fixed at deployment, NOT editable by the agent). If the public key read does not match the pin,
# it is REJECTED (the anchor was replaced).
#
# The pin authority (fail-closed, no "priority 3 sin pin"):
#   - production: ONLY the root-owned anchor file `/etc/hcma/publica.pin` (OUTSIDE the agent's
#     scope); the env HCMA_PUBLICA_PIN is IGNORED. Sin pin => rechaza TODA pública.
#   - test mode: env HCMA_PUBLICA_PIN (si está) o el archivo; sin pin => dev (acepta).
# En producción el operador fija el pin para que el agente NO pueda sobrescribirlo.
ANCHOR_FILE = "/etc/hcma/publica.pin"


def _pin_from_file():
    """Returns (pin, reason) reading the root-owned file. Fail-closed, anti-TOCTOU.

    Fable (6th + 7th revision): the pin is only trustworthy if the file AND its parent directory
    are root:root, regular file, without group/other write. And (7th) it must NOT follow symlinks,
    and must validate permissions on the already-open DESCRIPTOR (not on the path, to avoid TOCTOU).
    """
    import stat as _stat
    # verify parent directory
    dirpath = os.path.dirname(ANCHOR_FILE)
    try:
        st_dir = os.stat(dirpath)
    except OSError as e:
        return None, f"directorio de ancla inaccesible: {e}"
    if st_dir.st_uid != 0 or st_dir.st_gid != 0:
        return None, "directorio de ancla no es root:root"
    if st_dir.st_mode & 0o022:
        return None, "directorio de ancla tiene escritura de grupo/otros"
    # open WITHOUT following symlinks (O_NOFOLLOW) and validate on the descriptor (anti-TOCTOU)
    import stat as _stat
    flags = os.O_RDONLY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(ANCHOR_FILE, flags)
    except OSError as e:
        return None, f"archivo de ancla inaccesible: {e}"
    try:
        st = os.fstat(fd)  # validates on the open descriptor, not the path
    except OSError as e:
        os.close(fd)
        return None, f"no se pudo stat del descriptor: {e}"
    if not _stat.S_ISREG(st.st_mode):
        os.close(fd)
        return None, "ancla no es archivo regular"
    if st.st_uid != 0 or st.st_gid != 0:
        os.close(fd)
        return None, "ancla no es root:root"
    if st.st_mode & 0o022:
        os.close(fd)
        return None, "ancla tiene escritura de grupo/otros"
    try:
        with os.fdopen(fd, "r") as f:
            v = f.read().strip().lower()
    except OSError as e:
        return None, f"ancla ilegible: {e}"
    if not v or len(v) != 64:
        return None, f"pin inválido ({len(v) if v else 0} chars, esperado 64)"
    return v, ""


def _current_pin():
    """Trust pin: root-owned file (production) or env (test mode only).

    Fail-closed (6th revision): in production ONLY the root-owned file is valid. The env var
    HCMA_PUBLICA_PIN is accepted only in test mode (see ablation.test_mode).
    """
    from . import ablation as AB
    if AB.test_mode():
        env_pin = os.environ.get("HCMA_PUBLICA_PIN", "").strip().lower()
        if env_pin:
            return env_pin
    # production (or test mode without env): the root-owned file IS the authority
    pin, _reason = _pin_from_file()
    return pin or ""


def _hash_public(pub_bytes):
    import hashlib
    return hashlib.sha256(pub_bytes).hexdigest()


def anchor_public_valid(pub_bytes):
    """Does the public key read match the trust PIN? Fail-closed.

    Fable (6th revision): in production, if there is no valid pin (root-owned file missing or
    corrupt), no public key is accepted (False). Only in test mode without a pin is it allowed
    (dev). True only if the pin exists AND matches.
    """
    from . import ablation as AB
    pin = _current_pin()
    if not pin:
        # no pin: only allowed in test mode (dev); in production it is fail-closed (rejects)
        return AB.test_mode()
    return hashlib.sha256(pub_bytes).hexdigest() == pin


def public_key_bytes():
    """Public key (the only thing the runtime needs to verify), VALIDATED against the pin.

    Fable P0: if there is a pin and the public key read does not match, it is REJECTED (the anchor
    was replaced).

    FIXED BUG (D2): the FILE path returned the RAW ASCII hex (65 bytes) instead of the 32 binary
    bytes of the Ed25519 key. That broke (a) pin validation (it compared the hash of the hex
    string, not of the bytes) and (b) Ed25519PublicKey.from_public_bytes (expects 32 bytes). Now
    the .pub file (hex string + newline) is DECODED to binary bytes, same as the env var path.
    """
    pub = os.environ.get("HCMA_HUMANO_ED25519_PUB", "")
    if pub:
        pub_bytes = bytes.fromhex(pub)
    else:
        _priv, pub_path = _boundary_paths()
        raw = _read_key(pub_path)
        # the .pub file stores the HEX of the key (ASCII string), not the binary bytes.
        # Decode: strip() removes the newline; bytes.fromhex converts hex -> bytes.
        try:
            pub_bytes = bytes.fromhex(raw.strip().decode("ascii"))
        except (ValueError, UnicodeDecodeError) as e:
            raise InvalidSignatureError(f"pública en {pub_path} no es hex válido: {e}")
    if not anchor_public_valid(pub_bytes):
        raise InvalidSignatureError(
            "pública NO coincide con el pin de confianza (el ancla fue reemplazada): "
            "negándose a verificar (P0 Fable).")
    return pub_bytes


def load_public_key():
    """Returns the public key object for the ACTIVE scheme. Only verifies, does not sign."""
    return SS.get()["load_public"](public_key_bytes())


def active_scheme_name():
    """Nombre del esquema de firma activo (HCMA_SIGNATURE_SCHEME o default mldsa44)."""
    return SS.active_scheme_name()


# ─────────────────────────────────────────────────────────────────────────────
# Generation (run by a human, ONCE: generates a pair and saves outside the repo)
# ─────────────────────────────────────────────────────────────────────────────
def generate_key_pair(dirmeta=None):
    """Generates a key pair for the ACTIVE scheme. Returns (private_pem_bytes, public_hex).
    Does NOT write by itself: writing outside the repo is done by the `generar_claves` CLI, not
    this function (prevents the agent process from creating keys and knowing them)."""
    priv_pem, pub = SS.get()["generate"]()
    return priv_pem, pub.hex()


def derive_public_hex(private_key_bytes):
    """Derive the RAW public key (hex) from the private key for the ACTIVE scheme.

    Used by the checkpoint signer (`sign_checkpoint.py`), which loads a KEPT private key and needs
    the public half to write the anchor. Uniform across Ed25519 and ML-DSA (both expose
    `private.public_key().public_bytes(Raw, Raw)`)."""
    priv = _load_private(private_key_bytes)
    pub = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pub.hex()


def install_test_key():
    """Test/demo helper: generates an ephemeral pair and exposes the PUBLIC key via env
    (`HCMA_HUMANO_ED25519_PUB`) and the matching trust PIN (`HCMA_PUBLICA_PIN`, test mode only) so
    the runtime can VERIFY. Returns the PRIVATE key PEM bytes for the human-side sign functions
    (tests/demos ONLY — the runtime never calls this)."""
    from . import ablation as AB
    if not AB.test_mode():
        raise RuntimeError("install_test_key: solo disponible en modo test (UID runner)")
    priv_pem, pub_hex = generate_key_pair()
    os.environ["HCMA_HUMANO_ED25519_PUB"] = pub_hex
    # test mode only: alinea el pin con la pública efímera (en producción _current_pin() ignora
    # HCMA_PUBLICA_PIN y usa el archivo root-owned, así que esto no afloja el ancla real).
    os.environ["HCMA_PUBLICA_PIN"] = hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()
    return priv_pem


# ─────────────────────────────────────────────────────────────────────────────
# Canonical signed message (with domain separation)
# ─────────────────────────────────────────────────────────────────────────────
def action_message(domain, payload):
    """Stable serialization of the domain + payload. EVERYTHING enters the signature.

    ABLATION: if DOMAIN_SEPARATION is off, it signs WITHOUT the domain label (only the payload),
    which ENABLES the 'signature from another domain' attack (manifiesto==autorizacion).
    """
    from . import ablation as AB
    if domain not in DOMAINS:
        raise InvalidSignatureError(f"dominio desconocido: {domain}")
    # payload must be strict JSON-serializable (no NaN/inf nor default=str)
    body = json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
    if AB.is_active(AB.DOMAIN_SEPARATION):
        return f"{domain}::{body}".encode("utf-8")
    return body.encode("utf-8")  # without domain: signatures from any domain are interchangeable


# ─────────────────────────────────────────────────────────────────────────────
# SIGN: only the human (separate CLI, has the private key)
# ─────────────────────────────────────────────────────────────────────────────
def sign(domain, payload, private_key_bytes=None):
    """Signs `payload` under `dominio` with the PRIVATE key. Returns the signature hex
    (size depends on the ACTIVE scheme: 64 B Ed25519 / 2420 B mldsa44).

    `private_key_bytes`: private pem. If None, it is read from the signer's private path via
    `_boundary_paths()` (outside the repo). In the agent runtime this function should NEVER be
    invoked: it does not have the private key.
    """
    if private_key_bytes is None:
        priv_path, _pub = _boundary_paths()
        private_key_bytes = _read_key(priv_path)
    priv = _load_private(private_key_bytes)
    return priv.sign(action_message(domain, payload)).hex()


# ─────────────────────────────────────────────────────────────────────────────
# VERIFY: public key only (the runtime can do this, and NOTHING more)
# ─────────────────────────────────────────────────────────────────────────────
def verify(domain, payload, signature_hex):
    """Verifies the signature with the public key. False on any domain/payload change, or on a
    forged signature. Does not require the private key."""
    if not isinstance(signature_hex, str) or len(signature_hex) != SS.signature_size() * 2:
        return False
    try:
        pub = load_public_key()
        pub.verify(bytes.fromhex(signature_hex), action_message(domain, payload))
        return True
    except (ValueError, TypeError, InvalidSignature):
        return False


if __name__ == "__main__":
    # Self-contained demo (testing only): generates an ephemeral pair, signs and verifies.
    priv_pem, pub_hex = generate_key_pair()
    print("pública (hex):", pub_hex)

    def sign_efimero(domain, payload):
        priv = _load_private(priv_pem)
        return priv.sign(action_message(domain, payload)).hex()

    payload = {"necesidad": "necesidad:eva:openfoam", "hash_accion": "abc123", "ttl_abs": 1234567890}
    signature = sign_efimero("autorizacion", payload)
    print("firma (hex):", signature[:32], "...")

    # verify (with the correct public key)
    pub = SS.get()["load_public"](bytes.fromhex(pub_hex))
    pub.verify(bytes.fromhex(signature), action_message("autorizacion", payload))
    print("verifica payload original: True")
    # falsification: changed domain
    try:
        pub.verify(bytes.fromhex(signature), action_message("manifiesto", payload))
        print("ERROR: dominio cruzado verificó (bug)")
    except InvalidSignature:
        print("falsación OK: dominio cruzado NO verifica")
