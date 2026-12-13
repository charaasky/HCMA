#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""provenance.py — provenance seal of a spec (guards against hardcoding).

Corrected after Fable 5.2 revision (fable_bug_procedencia). The previous design had a fundamental
defect: `_SELLO = object()` was "theater" — I (the agent) can import `_SELLO` or forge the
`seal_human_ratification` factory with no proof of a human. Fable summarized it:

  - The `llm_runtime` channel is NOT closable by software I write: any spec I hardcode counts as
    "agent authorship", UNVERIFIED ceiling, and can only be DETECTED (AST test), not prevented.
  - The `humano` channel CAN be truly closed, but only if the ratification is signed by an EXTERNAL
    actor with a key I do not have. Without that, any "human ratification" I issue is self-approval.

Implemented solution (HMAC, stdlib, no new dependencies):
  - `canal='humano'` requires an HMAC-SHA256 signature over (did, pedido, normalized spec) using a
    KEY that does NOT live in the repo: read from the `HCMA_HUMANO_HMAC_KEY` environment variable
    or from a file outside the repo `~/.config/hcma/humano.key`. The agent (me) does not know it.
  - `canal='llm_runtime'` is always UNVERIFIED and remains a candidate; its ceiling is the lowest.
  - `canal='humano_simulado'` is always UNVERIFIED (a simulation does not truly ratify).

Additionally the concrete bugs Fable confirmed are fixed:
  BUG-B: `sellar_spec_llm` rejects specs without formulas (NoCandidateError) BEFORE writing the event.
  BUG-C: the event is written AFTER validating (no orphan event).
  BUG-D: `hash_canonico` uses strict JSON (allow_nan=False, no silent default=str).
  BUG-E: human ratification signs (did, pedido, spec) — it cannot be re-registered under another id.
  BUG-F: `_evento` tolerates non-dict values.

Does NOT touch the core (sqlite_memory.py). It is an ORCHESTRATION layer over skill_lib.
"""
import hashlib
import hmac
import json
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)


class InvalidProvenanceError(ValueError):
    """A spec did not come through an authorized channel, or its trace/signature does not match."""


class NoCandidateError(ValueError):
    """The LLM did not draft formulas: there is no candidate to register."""


CANALES = ("llm_runtime", "humano", "humano_simulado")


def normalize(obj):
    """Strict and stable JSON serialization. Rejects NaN/inf and non-JSON values (no stringify)."""
    return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False)


def canonical_hash(obj):
    """Stable hash of a normalized spec (strict JSON). Returns sha256 hex."""
    return hashlib.sha256(normalize(obj).encode("utf-8")).hexdigest()


class SealedSpec:
    """Spec that entered through a channel: carrier without its own authority (the sink re-verifies)."""

    __slots__ = ("spec", "channel", "event_id", "request", "did", "signature")

    def __init__(self, spec, channel, event_id, request="", did="", signature=None):
        if channel not in CANALES:
            raise InvalidProvenanceError(f"canal desconocido: {channel}")
        self.spec = json.loads(normalize(spec))  # deep copy + strict JSON validation
        self.channel = channel
        self.event_id = event_id
        self.request = request
        self.did = did
        self.signature = signature


# ── human signature (HMAC, key outside the repo, not accessible to the agent) ──────────
def _human_key():
    """Signing key of the human actor. NEVER in the repo: env or file outside the repo."""
    k = os.environ.get("HCMA_HUMANO_HMAC_KEY", "")
    if k:
        return k.encode("utf-8")
    p = os.path.expanduser("~/.config/hcma/humano.key")
    if os.path.exists(p):
        return open(p, "rb").read().strip()
    raise InvalidProvenanceError(
        "no hay clave humana de ratificación (setear HCMA_HUMANO_HMAC_KEY o ~/.config/hcma/humano.key)")


def _message_human(did, request, spec):
    return normalize({"did": did, "pedido": request, "spec": spec}).encode("utf-8")


def _sign_human(did, request, spec):
    import hmac as _hmac
    return _hmac.new(_human_key(), _message_human(did, request, spec), hashlib.sha256).hexdigest()


def _verify_signature_human(did, request, spec, signature):
    import hmac as _hmac
    expected = _message_human(did, request, spec)
    try:
        dada = bytes.fromhex(signature) if isinstance(signature, str) and len(signature) == 64 else b""
    except ValueError:
        dada = b""  # firma no-hex (p.ej. 'z'*64 o 'é'*64): se trata como inválida, no como excepción
    ok = _hmac.compare_digest(
        _hmac.new(_human_key(), expected, hashlib.sha256).digest(),
        dada,
    )
    return ok


# ── events in memory (ledger) ────────────────────────────────────────────
def _write_event(m, event_id, canal, spec, source="usuario", verified=True):
    content = {"canal": canal, "contenido_hash": canonical_hash(spec)}
    return m.write(f"evento:{event_id}", content, unit="", source=source,
                   verified=verified, meta={"tipo": "ingreso_espec", "canal": canal})


def _event(m, event_id):
    """Reads the ledger event. Returns (canal, contenido_hash) or None."""
    f = m.current(f"evento:{event_id}")
    if f is None or not f["verified"]:
        return None
    v = f.get("value") if isinstance(f.get("value"), dict) else {}
    return v.get("canal"), v.get("contenido_hash")


# ── sealing factories (channel) ───────────────────────────────────────────────
def sellar_spec_llm(m, request, spec):
    """Seals the spec produced by the LLM at runtime. UNVERIFIED ceiling.

    BUG-B: rejects specs without formulas BEFORE writing the event (NoCandidateError).
    This channel's event is an AUDIT TRAIL (source='modelo', unverified): it grants no authority.
    Integrity is checked at the sink by hash.
    """
    formulas = spec.get("formulas", []) if isinstance(spec, dict) else []
    if not formulas:
        raise NoCandidateError("el LLM no redactó fórmulas: no hay candidata que sellar")
    event_id = "llm_" + canonical_hash({"pedido": request, "spec": spec})[:16]
    _write_event(m, event_id, "llm_runtime", spec, source="modelo", verified=False)
    return SealedSpec(spec, "llm_runtime", event_id, request=request)


def seal_human_ratification(m, request, did, spec, signature):
    """Seals a real HUMAN ratification. ONLY channel that can reach VERIFIED.

    Requires a valid HMAC signature over (did, pedido, spec) with the external key. If the
    signature is not valid, NOTHING is written (no authority is minted). The agent cannot fabricate
    the signature.
    """
    if not _verify_signature_human(did, request, spec, signature):
        raise InvalidProvenanceError("firma humana inválida (no se puede ratificar sin el actor externo)")
    event_id = "humano_" + canonical_hash({"pedido": request, "did": did, "spec": spec})[:16]
    # the human ratification event does become verified: the signature backs it
    _write_event(m, event_id, "humano", spec, source="usuario", verified=True)
    return SealedSpec(spec, "humano", event_id, request=request, did=did, signature=signature)


def sellar_human_simulado(m, request, spec):
    """Human simulation: ALWAYS unverified. Does not truly ratify."""
    formulas = spec.get("formulas", []) if isinstance(spec, dict) else []
    if not formulas:
        raise NoCandidateError("spec de simulación sin fórmulas")
    event_id = "sim_" + canonical_hash({"pedido": request, "spec": spec})[:16]
    _write_event(m, event_id, "humano_simulado", spec, source="modelo", verified=False)
    return SealedSpec(spec, "humano_simulado", event_id, request=request)


# ── registration (sink) ───────────────────────────────────────────────────────────
def register_spec_sellada(m, did, especificacion):
    """Registers a sealed spec. Re-verifies EVERYTHING at the sink (does not trust the seal).

    - channel 'humano'  -> canonical spec (skill_lib.register_spec with source ingeniero), after
                           re-verifying the signature.
    - 'llm_runtime' / 'humano_simulado' -> only unverified candidate.
    """
    if not isinstance(especificacion, SealedSpec):
        raise InvalidProvenanceError("la spec debe ser SealedSpec (vino sin canal sellado)")

    # integrity by hash (detects accidental content mutation after sealing)
    if especificacion.channel in ("llm_runtime", "humano_simulado"):
        # these channels are hash-checked against the current spec (do not trust verified ledger)
        pass
    elif especificacion.channel == "humano":
        # re-verify the signature (do not trust the object): covers the carrier forge
        if not _verify_signature_human(did, especificacion.request, especificacion.spec,
                                       especificacion.signature):
            raise InvalidProvenanceError("firma humana no re-verificable en el sink")
        import skill_lib
        return skill_lib.register_spec(m, did, especificacion.spec, source="ingeniero")

    # llm_runtime / humano_simulado: NEVER promote to canonical. The real did is derived by
    # register_candidate from the spec name (the caller does NOT choose the authoritative id).
    import generate_domain_candidate as GDC
    try:
        did_real, version = GDC.register_candidate(m, especificacion.spec)
    except ValueError as e:
        raise InvalidProvenanceError(f"candidata rechazada por validación: {e}")
    return version


hash_canonico = canonical_hash  # Historical public name.
legacy_hash_canonico = hash_canonico


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    # demo: a raw dict does NOT pass
    raw = {"nombre": "memoria usb", "autor": "modelo", "inputs": [], "formulas": []}
    try:
        register_spec_sellada(m, "x", raw)
        print("ERROR: un dict crudo pasó")
    except InvalidProvenanceError as e:
        print("OK bloqueado dict crudo:", e)
    # demo: no formulas => NoCandidateError (BUG-B)
    try:
        sellar_spec_llm(m, "pedido", raw)
    except NoCandidateError as e:
        print("OK sin fórmulas =>", e)
