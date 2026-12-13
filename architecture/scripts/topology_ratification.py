#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""topology_ratification.py — human ratification sheet for the block topology.

Next rung (P1 from Fable, fable_fabricable): go from `derivado_bajo_supuesto` (grade 1,
ASUMIDA topology) to `conectado` (grade 2, DECLARADA topology).

The critical piece is that the human does NOT sign blindly: they sign a deterministic SHEET that lists the
complete graph (blocks, nets, bindings) and the explicit assumptions. The signature is HMAC-SHA256
(external key, reuses provenance) over the canonical hash of the graph. Any subsequent edit
of the graph changes the hash and leaves the signature invalid.

Flow:
  1. `ratification_leaf(grafo, supuestos)` -> deterministic text that the human reads.
  2. the human signs: `sign_topology(grafo, supuestos)` -> hex signature (uses external key).
  3. `verify_ratification(grafo, supuestos, firma)` -> bool (edit-proof).
  4. `topologia_firmada(grafo, supuestos, firma)` -> DECLARADA state if it verifies, else ASUMIDA.

Does NOT touch the core. Reuses `procedencia._clave_humana()` (the same external key) to avoid duplication.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import block_topology as TB  # noqa: E402
import topology as T  # noqa: E402
import provenance as P  # noqa: E402


def content_signed(graph, supuestos):
    """The exact object that is signed: graph + assumptions (stable canonical hash)."""
    return {"grafo": graph, "supuestos": list(supuestos or [])}


def sign_topology(graph, supuestos=None):
    """Signs the topology with the external human key. Returns the signature (hex 64)."""
    import hmac as _hmac
    import hashlib
    message = P.normalize(content_signed(graph, supuestos)).encode("utf-8")
    return _hmac.new(P._human_key(), message, hashlib.sha256).hexdigest()


def verify_ratification(graph, supuestos, signature):
    """Verifies the signature over (graph, assumptions). False on any edit."""
    import hmac as _hmac
    import hashlib
    if not isinstance(signature, str) or len(signature) != 64:
        return False
    message = P.normalize(content_signed(graph, supuestos)).encode("utf-8")
    try:
        dado = bytes.fromhex(signature)
        expected = _hmac.new(P._human_key(), message, hashlib.sha256).digest()
        return _hmac.compare_digest(expected, dado)
    except (ValueError, P.InvalidProvenanceError):
        return False


def topology_ratificada(graph, supuestos, signature):
    """Resulting state: DECLARADA if the graph validates AND the signature is correct; otherwise ASUMIDA
    (or AUSENTE if the graph does not even validate structurally)."""
    ok_estructural, defects = TB.validate_graph(graph)
    if not ok_estructural:
        return T.AUSENTE, defects
    if verify_ratification(graph, supuestos, signature):
        return T.DECLARADA, []
    return T.ASUMIDA, ["firma humana ausente o inválida"]


def grade_ratificado(graph, supuestos, signature):
    """Deliverable grade: 'conectado' only with a valid signature; otherwise it degrades."""
    state, falt = topology_ratificada(graph, supuestos, signature)
    grade, faltantes = T.deliverable_grade([state])
    return grade, falt + faltantes


def ratification_leaf(graph, supuestos):
    """Deterministic text (for the human to read BEFORE signing). Does not change state."""
    lines = ["HOJA DE RATIFICACIÓN DE TOPOLOGÍA", "=" * 40]
    lines.append(f"Hash del grafo: {TB.canonical_hash(graph)[:16]}…")
    lines.append("")
    lines.append("BLOQUES:")
    for b in graph.get("bloques", []):
        ports = ", ".join(f"{p['id']}({p['dominio']})" for p in b.get("puertos", []))
        lines.append(f"  - {b['id']} [{b.get('tipo','?')}]: {ports}")
    lines.append("")
    lines.append("NETS:")
    for n in graph.get("nets", []):
        conns = ", ".join(f"{c['bloque']}.{c['puerto']}" for c in n.get("conexiones", []))
        lines.append(f"  - {n['id']}: {conns}")
    lines.append("")
    lines.append("BINDINGS (fórmula → bloque/puerto):")
    for bi in graph.get("bindings", []):
        lines.append(f"  - {bi['variable']} → {bi['bloque']}.{bi.get('puerto','—')}")
    lines.append("")
    lines.append("SUPUESTOS QUE SE FIRMAN:")
    for s in (supuestos or []):
        lines.append(f"  * {s}")
    lines.append("")
    lines.append("El humano firma el hash de lo anterior. Editar el grafo o los supuestos invalida la firma.")
    return "\n".join(lines)


if __name__ == "__main__":
    # demo with test key
    os.environ["HCMA_HUMANO_HMAC_KEY"] = "clave-demo"
    graph = {
        "bloques": [
            {"id": "bateria", "tipo": "fuente", "puertos": [{"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"}]},
            {"id": "adc", "tipo": "adc", "puertos": [{"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"}]},
        ],
        "nets": [
            {"id": "vbus", "conexiones": [{"bloque": "bateria", "puerto": "V+"}, {"bloque": "adc", "puerto": "V+"}]},
            {"id": "gnd", "conexiones": [{"bloque": "bateria", "puerto": "V-"}, {"bloque": "adc", "puerto": "V-"}]},
        ],
        "bindings": [],
    }
    supuestos = ["la batería alimenta solo el ADC", "sin carga en la red de señal"]
    signature = sign_topology(graph, supuestos)
    print("firma:", signature[:16], "…")
    print("verifica:", verify_ratification(graph, supuestos, signature))
    # editing the graph invalidates
    graph_edited = {k: (v.copy() if isinstance(v, list) else v) for k, v in graph.items()}
    graph_edited["bloques"].append({"id": "extra", "tipo": "x", "puertos": []})
    print("tras editar, verifica:", verify_ratification(graph_edited, supuestos, signature))
    print("grado firmado:", grade_ratificado(graph, supuestos, signature))
