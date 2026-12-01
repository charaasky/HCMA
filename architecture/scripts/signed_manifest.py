#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""signed_manifest.py — SINGLE human-signed manifest, covering ALL artifacts.

Corrects Fable's P0 (fable_revision_integral): 'the signature covers only the graph, but grades
3-4 depend on content nobody signed'.

The human does NOT sign each piece separately (that enabled raising the grade with a signature
that did not see the BOM). They sign ONE manifest covering: domain, request, spec, graph,
mechanisms, BOM, and the maximum level they authorize. Any edit to ANY of those pieces changes the
manifest hash and leaves the signature invalid.

The signature is HMAC-SHA256 (external key, reuses procedencia). It replaces the partial
signatures of `ratificacion_topo` for grades ≥ 2 (it is the only legitimate path to 'conectado'
onwards).
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import provenance as P  # noqa: E402


def build_manifest(did, request, spec, graph=None, mecanismos=None, bom=None,
                         operating_points=None, nivel_max="conectado", signer=None, date=None,
                         version=0):
    """Builds the manifest (stable dict) that the human signs. Everything enters the hash.

    `version` is a MONOTONIC counter (anti-rollback, Fable P0): a re-inserted old manifest must
    not displace the current one. The human increments version on each signing.
    """
    return {
        "did": did,
        "pedido": request,
        "spec": spec,
        "grafo": graph,
        "mecanismos": mecanismos,
        "bom": bom,
        "puntos_operacion": operating_points,
        "nivel_max": nivel_max,
        "version": version,
        "firmante": signer,
        "fecha": date,
    }


def sign_manifest(manifest):
    """Signs the complete manifest with the external human key. Returns signature hex."""
    import hmac as _hmac
    import hashlib
    message = P.normalize(manifest).encode("utf-8")
    return _hmac.new(P._human_key(), message, hashlib.sha256).hexdigest()


def verify_manifest(manifest, signature):
    """Verifies the signature over the COMPLETE manifest. False on any edit."""
    import hmac as _hmac
    import hashlib
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    message = P.normalize(manifest).encode("utf-8")
    try:
        dado = bytes.fromhex(signature)
        expected = _hmac.new(P._human_key(), message, hashlib.sha256).digest()
        return _hmac.compare_digest(expected, dado)
    except (ValueError, P.InvalidProvenanceError):
        return False


# ─────────────────────────────────────────────────────────────────────────────
# Manifest TRANSITION (anti-rollback, Fable P0)
# ─────────────────────────────────────────────────────────────────────────────
def _version_current(m, did):
    """Persisted current version of a domain's manifest, or 0 if none."""
    f = m.current(f"manifiesto:{did}:version")
    if f is None:
        return 0
    try:
        return int((f.get("value") or {}).get("version", 0))
    except (TypeError, ValueError):
        return 0


def install_manifest(m, manifest, signature):
    """Installs a signed manifest ONLY if its version is strictly greater than the current one
    (anti-rollback). Returns (ok, motivo, version_persistida).

    Fable P0: without this, an OLD, signed, unexpired and more permissive manifest can be
    re-inserted and displace the current one. Here we require monotonicity of the signed version
    (it enters the hash) and persist the current version in governed memory.
    """
    if not verify_manifest(manifest, signature):
        return False, "firma de manifiesto inválida", None
    did = manifest.get("did")
    version = manifest.get("version", 0)
    try:
        version = int(version)
    except (TypeError, ValueError):
        return False, "version no entera", None
    current = _version_current(m, did)
    if version <= current:
        return False, f"version {version} <= vigente {current} (rollback rechazado)", current
    v = m.write(f"manifiesto:{did}:version", {"version": version, "firma": signature},
                unit="", source="usuario", verified=True, meta={"tipo": "manifiesto_version"})
    return True, f"instalado version {version}", v


if __name__ == "__main__":
    os.environ["HCMA_HUMANO_HMAC_KEY"] = "clave-manifiesto"
    m = build_manifest("dom", "pedido", {"formulas": ["x"]}, graph={"bloques": []},
                            nivel_max="funcional")
    f = sign_manifest(m)
    print("verifica:", verify_manifest(m, f))
    # editing the BOM (which the human signed) invalidates
    m_edit = build_manifest("dom", "pedido", {"formulas": ["x"]}, graph={"bloques": []},
                                  bom={"p": {"ratings": {"v": 10}}}, nivel_max="funcional")
    print("tras editar BOM, verifica:", verify_manifest(m_edit, f))
