#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""public_anchor.py — external anchor of the HCMA hash chain (append-only, hash-chained).

Fable ruling (P0 A1): the hash chain is tamper-evident, not immutable, as long as whoever writes
the store can truncate the tail or recompute the whole chain and leave it internally valid. For it
to be IMMUTABLE, `(seq, head_hash)` must be published OUTSIDE the writer's trust domain.

This module implements the LOCAL mode (chosen option): an external file with:
  - append-only: only lines are added; there is no deletion or rewriting.
  - hash-chained: each line = sha256(prev_hash | payload), with the last hash in an anti-truncation
    `.head` (same pattern as execution_ledger.py / nonces_monitor.py).
  - in production it must live in a directory of ANOTHER UID (or with permissions that the store
    writer cannot alter); the REMOTE mode (syslog/Object Lock bucket/another host) remains a future
    option.

The anchor records the `seq` and the `head_hash` of the hash chain at an instant. If the store is
later truncated (the tail is removed), `verify()` detects that the store's `seq`/`head` ended up
BELOW the anchor, and reports it as truncated.
"""
import fcntl
import hashlib
import json
import os
import time

ANCHOR_DOMAIN = "ancla"


def _hash_line(prev_hash, payload):
    return hashlib.sha256((prev_hash + "|" + payload).encode("utf-8")).hexdigest()


def get_pub_path():
    """Public key of the anchor signer. Root-owned, OUTSIDE the monitor's write scope.

    Default /etc/hcma/ancla.pub (same convention as sign_checkpoint.py). The anchor DATA file
    (HCMA_ANCLA_PATH) is written by the monitor; the SIGNATURE material must live where the monitor
    cannot rewrite it, otherwise a store+anchor writer could just delete the public key and fall
    back to unsigned mode. Env override for tests.
    """
    return os.environ.get("HCMA_ANCLA_PUB", "/etc/hcma/ancla.pub")


def get_sig_path():
    """Signature over the latest anchor head, written by the offline operator CLI (root)."""
    return os.environ.get("HCMA_ANCLA_SIG", "/etc/hcma/ancla.sig")


def _signed_payload(seq, head_hash):
    """Canonical payload bound by the anchor signature: the STORE checkpoint.

    `seq` + `head_hash` freeze the store state at the signing instant. This is a PERIODIC
    checkpoint, not a signature of the always-latest head: legitimate writes after signing advance
    the store without invalidating the signature (they only append after `seq`)."""
    return {"seq": int(seq), "head_hash": head_hash}


def _verify_anchor_signature(pub_hex, payload, sig_hex):
    """Verifies a signature over an anchor head with an ARBITRARY public key (not the runtime's).

    Uses the same domain separation as asymmetric_signature (ANCHOR_DOMAIN) and the scheme registry,
    so it honors HCMA_SIGNATURE_SCHEME (Ed25519 or ML-DSA). Returns True/False, never raises.
    """
    from . import asymmetric_signature as FA
    from . import signature_scheme as SS
    try:
        msg = FA.action_message(ANCHOR_DOMAIN, payload)
        return SS.verify(None, bytes.fromhex(pub_hex), msg, bytes.fromhex(sig_hex))
    except (ValueError, FA.InvalidSignatureError, TypeError):
        return False


class PublicAnchor:
    def __init__(self, path):
        self.path = path
        self.head_path = path + ".head"

    def _latest_hash(self):
        if os.path.exists(self.head_path):
            with open(self.head_path, "r", encoding="utf-8") as f:
                h = f.read().strip()
            return h if h else ""
        return ""

    def _write_head(self, h):
        tmp = self.head_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(h + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.head_path)

    def anchor(self, seq, head_hash):
        """Adds an entry `(seq, head_hash)`. Returns the line hash. Serializes with a lock."""
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                prev = self._latest_hash()
                body = {"ts": time.time(), "seq": int(seq), "head_hash": head_hash}
                payload = json.dumps(body, sort_keys=True, ensure_ascii=False)
                h = _hash_line(prev, payload)
                body["prev"] = prev
                body["hash"] = h
                f.write(json.dumps(body, sort_keys=True, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
                # (fix) el .head se escribe DENTRO del lock y de forma ATÓMICA: antes salía del
                # `with` (lock liberado) y un segundo escritor podía leer un .head viejo, rompiendo
                # la cadena. Mismo patrón que ExecutionLedger._write_head.
                self._write_head(h)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return h

    def read(self):
        """Returns (entries, intact). Detects truncation/recompute by comparing against .head."""
        if not os.path.exists(self.path):
            return [], True
        inputs = []
        prev = ""
        integra = True
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    integra = False
                    continue
                body = {k: v for k, v in e.items() if k not in ("hash", "prev")}
                payload = json.dumps(body, sort_keys=True, ensure_ascii=False)
                expected = _hash_line(prev, payload)
                if e.get("hash") != expected or e.get("prev") != prev:
                    integra = False
                inputs.append(e)
                prev = e.get("hash", "")
        head = self._latest_hash()
        if inputs and head != inputs[-1].get("hash", ""):
            integra = False
        return inputs, integra

    def latest(self):
        """Last entry (dict with seq/head_hash) or None if there is no anchor."""
        inputs, _ = self.read()
        return inputs[-1] if inputs else None

    def sign_head(self, private_key_bytes):
        """OFFLINE operator: sign the latest anchor head. Writes a SELF-DESCRIBING signature to
        get_sig_path() (JSON {seq, head_hash, firma}).

        The private key lives outside the repo/agent (operator home, mode 600); the monitor only
        VERIFIES. Refuses to sign if the anchor chain is not intact (you must not freeze a corrupt
        chain). Returns (signature_hex, pub_hex).
        """
        from . import asymmetric_signature as FA
        entries, integra = self.read()
        if not integra:
            raise ValueError("anchor chain is not intact; refusing to sign")
        if not entries:
            raise ValueError("anchor is empty; nothing to sign")
        last = entries[-1]
        payload = _signed_payload(last["seq"], last["head_hash"])
        signature = FA.sign(ANCHOR_DOMAIN, payload, private_key_bytes=private_key_bytes)
        pub_hex = FA.derive_public_hex(private_key_bytes)
        sig_path = get_sig_path()
        sig_dir = os.path.dirname(sig_path)
        if sig_dir:
            os.makedirs(sig_dir, exist_ok=True)
        # (issue #218) escritura ATÓMICA: temp + fsync + os.replace. Un corte a mitad de un
        # open(...) directo dejaba ancla.sig truncado → ancla_firma_invalida (FROZEN).
        tmp = sig_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                # (issue #253) autodescriptivo: incluye el `scheme` para que el lector valide
                # anti-downgrade (el esquema declarado debe coincidir con el activo).
                json.dump({"seq": last["seq"], "head_hash": last["head_hash"], "firma": signature,
                           "scheme": FA.active_scheme_name()},
                          f, sort_keys=True)
                f.write("\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, sig_path)
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass
            raise
        return signature, pub_hex

    def signed_head(self):
        """Status of the SIGNED anchor head (a PERIODIC checkpoint, not the always-latest head).

        Dict with:
          esperado: a public key is configured (signing is enforced when True)
          presente: the signature file exists
          valida  : the signature verifies over (seq, head_hash)
          seq/head_hash: the frozen store checkpoint
          error   : why verification failed (when applicable)

        Never raises. With no public key configured, returns {esperado: False} (unsigned mode,
        backward compatible).
        """
        pub_path = get_pub_path()
        sig_path = get_sig_path()
        if not os.path.exists(pub_path):
            return {"esperado": False}
        if not os.path.exists(sig_path):
            return {"esperado": True, "presente": False}
        try:
            with open(sig_path, "r", encoding="utf-8") as f:
                d = json.load(f)
            with open(pub_path, "r", encoding="utf-8") as f:
                pub_hex = f.read().strip()
        except (OSError, json.JSONDecodeError) as e:
            return {"esperado": True, "presente": True, "valida": False, "error": str(e)}
        seq = d.get("seq")
        head_hash = d.get("head_hash")
        signature = d.get("firma")
        if not (isinstance(seq, int) and not isinstance(seq, bool)
                and isinstance(head_hash, str) and isinstance(signature, str)):
            return {"esperado": True, "presente": True, "valida": False,
                    "error": "malformed signature file"}
        # (issue #253) anti-downgrade: si el .sig DECLARA `scheme`, debe coincidir con el activo.
        # NO se usa para despachar a un algoritmo más débil; solo para detectar el mismatch. Un
        # `scheme` presente pero null/""/distinto se RECHAZA (no cae al camino legacy).
        if "scheme" in d:
            from . import asymmetric_signature as FA
            if d["scheme"] != FA.active_scheme_name():
                return {"esperado": True, "presente": True, "valida": False,
                        "error": f"esquema declarado {d['scheme']!r} != activo {FA.active_scheme_name()!r} (anti-downgrade)"}
        payload = _signed_payload(seq, head_hash)
        valida = _verify_anchor_signature(pub_hex, payload, signature)
        return {"esperado": True, "presente": True, "valida": valida,
                "seq": seq, "head_hash": head_hash,
                "error": None if valida else "signature does not verify"}


def get_anchor_path():
    """Path of the anchor configured via the environment, or '' if not set."""
    return os.environ.get("HCMA_ANCLA_PATH", "")


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        a = PublicAnchor(os.path.join(d, "ancla.log"))
        a.anchor(1, "hash1")
        a.anchor(2, "hash2")
        entries, integra = a.read()
        print("entradas:", len(entries), "integra:", integra, "ultimo:", a.latest())
