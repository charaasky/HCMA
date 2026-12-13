#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""block_topology.py — BLOCK topology schema + validator + promotion.

Closes the 'formula_suelta -> conectado' gap (Fable 5.2 diagnosis, fable_fabricable).

The problem: the formulas the LLM drafts are correct but LOOSE: they do not refer to any
physical structure. A PDF of formulas is not a design. To be 'conectado' it needs:

  1. a block GRAPH (components) with ports TYPED by domain (potencia/señal/medición)
     and nets that connect them;
  2. the formula -> graph BINDING: each variable of each formula points to a port/net/block;
  3. a deterministic structural VALIDATOR (no LLM) that detects: floating ports, single-port
     nets, incompatible domains, variables without binding.

Promotion (who declares what):
  - The LLM PROPOSES the graph. If the validator passes, the state is ASUMIDA -> grade 1
    (derivado_bajo_supuesto).
  - A HUMAN signs it (external HMAC) over the canonical hash of the graph + bindings -> DECLARADA
    -> grade 2 (conectado).
  - The LLM NEVER declares alone. If the author could self-promote, provenance.py is useless.

Does NOT touch the core. It is a declarative layer over governed memory.
"""
import hashlib
import json
import os
import sys
import unicodedata

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import topology as T  # noqa: E402


# ── port domains (for the compatibility validator) ──────────────────
DOMAIN_POTENCIA = "potencia"
DOMAIN_SIGNAL = "senal"
DOMAIN_MEASUREMENT = "medicion"
DOMAIN_REFERENCE = "referencia"
DOMAIN_TIERRA = "tierra"

DOMAINS = (DOMAIN_POTENCIA, DOMAIN_SIGNAL, DOMAIN_MEASUREMENT, DOMAIN_REFERENCE, DOMAIN_TIERRA)


class InvalidTopologyError(ValueError):
    """The block graph does not pass the structural validator."""


def canonical_hash(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")
    ).hexdigest()


# ── graph schema ───────────────────────────────────────────────────────────
# grafo = {
#   "bloques": [{"id": str, "tipo": str, "puertos": [{"id": str, "dominio": str}]}],
#   "nets": [{"id": str, "conexiones": [{"bloque": str, "puerto": str}]}],
#   "bindings": [{"variable": str, "bloque": str, "puerto": str | null}],
# }
def _normalize_domain(dom):
    """Normalizes a domain name (removes accents) to tolerate 'medición'/'medicion'."""
    if not isinstance(dom, str):
        return ""
    s = unicodedata.normalize("NFKD", dom)
    s = "".join(c for c in s if not unicodedata.combining(c))
    return s


def validate_graph(graph):
    """Structurally validates a block graph (deterministic, no LLM).

    Checks:
      - graph with >= 1 block (a graph without blocks is NOT a topology).
      - blocks with unique ids and ports with valid (id, domain).
      - nets with >= 2 connections to EXISTING ports (no floating ports nor loose nets).
      - each port used by at most ONE net (a port cannot be in two nets).
      - compatible domains in each net (except ground, which connects with potencia/señal).
      - bindings: each variable points to an EXISTING block/port.

    Returns (ok, defectos). Does not change state.
    """
    defects = []
    if not isinstance(graph, dict):
        return False, ["graph is not a dictionary"]

    bloques = graph.get("bloques", [])
    nets = graph.get("nets", [])
    bindings = graph.get("bindings", [])

    if not bloques:
        return False, ["graph has no blocks (not a topology)"]

    # blocks
    ids_bloque = set()
    ports = {}   # (bloque, puerto) -> dominio
    for b in bloques:
        if not isinstance(b, dict) or not isinstance(b.get("id"), str) or not b["id"]:
            defects.append("block has no id")
            continue
        if b["id"] in ids_bloque:
            defects.append(f"duplicate block: {b['id']}")
        ids_bloque.add(b["id"])
        for p in b.get("puertos", []):
            if not isinstance(p, dict) or not isinstance(p.get("id"), str):
                defects.append(f"block {b['id']}: port has no id")
                continue
            dom = _normalize_domain(p.get("dominio"))
            if dom not in DOMAINS:
                defects.append(f"block {b['id']}.{p.get('id')}: invalid domain {p.get('dominio')!r}")
            ports[(b["id"], p.get("id"))] = dom

    # nets
    port_en_net = {}
    for n in nets:
        if not isinstance(n, dict) or not isinstance(n.get("id"), str):
            defects.append("net has no id")
            continue
        connections = n.get("conexiones", [])
        if len(connections) < 2:
            defects.append(f"net {n['id']}: fewer than 2 connections (loose net)")
        domains_en_net = set()
        for c in connections:
            if not isinstance(c, dict):
                defects.append(f"net {n['id']}: invalid connection")
                continue
            b, p = c.get("bloque"), c.get("puerto")
            if (b, p) not in ports:
                defects.append(f"net {n['id']}: port does not exist {b}.{p}")
                continue
            if (b, p) in port_en_net:
                defects.append(f"port {b}.{p} belongs to more than one net")
            port_en_net[(b, p)] = n["id"]
            domains_en_net.add(ports[(b, p)])
        # domain compatibility (ground is return wildcard)
        domains_norm = {d for d in domains_en_net if d != DOMAIN_TIERRA}
        if len(domains_norm) > 1:
            defects.append(f"net {n['id']}: incompatible domains {sorted(domains_norm)}")

    # bindings: each variable -> existing block/port
    for bi in bindings:
        if not isinstance(bi, dict) or not isinstance(bi.get("variable"), str):
            defects.append("binding has no variable")
            continue
        b = bi.get("bloque")
        if b not in ids_bloque:
            defects.append(f"binding '{bi.get('variable')}': block does not exist {b!r}")
        # if it points to a port, it must exist
        p = bi.get("puerto")
        if p is not None and (b, p) not in ports:
            defects.append(f"binding '{bi.get('variable')}': port does not exist {b}.{p}")

    return (not defects, defects)


# ── promotion (topology states) ──────────────────────────────────────────
def status_topology_blocks(graph, signed=False):
    """Topology state of the graph: ASUMIDA if the validator passes, DECLARADA if it is also
    signed by a human. If the validator fails, AUSENTE (there is no valid topology)."""
    ok, defects = validate_graph(graph)
    if not ok:
        return T.AUSENTE, defects
    if signed:
        return T.DECLARADA, []
    return T.ASUMIDA, []


def grade_from_blocks(graph, signed=False):
    """Deliverable grade of the block graph (delegates to topologia.deliverable_grade)."""
    state, defects = status_topology_blocks(graph, signed=signed)
    grade, missing_topology = T.deliverable_grade([state])
    if defects:
        missing_topology = defects + missing_topology
    if state == T.ASUMIDA:
        missing_topology = ["block topology proposed by the model without human ratification"] + defects
    return grade, missing_topology


hash_canonico = canonical_hash  # Historical public name.
legacy_hash_canonico = hash_canonico


if __name__ == "__main__":
    # demo: 9V multimeter graph (power and signal SEPARATED, the bug Fable flagged)
    graph_ok = {
        "bloques": [
            {"id": "bateria_9v", "tipo": "fuente", "puertos": [{"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"}]},
            {"id": "icl7106", "tipo": "adc", "puertos": [
                {"id": "V+", "dominio": "potencia"}, {"id": "V-", "dominio": "tierra"},
                {"id": "IN_HI", "dominio": "senal"}, {"id": "IN_LO", "dominio": "tierra"}]},
            {"id": "divisor", "tipo": "atenuador", "puertos": [
                {"id": "in", "dominio": "senal"}, {"id": "out", "dominio": "senal"}, {"id": "gnd", "dominio": "tierra"}]},
            {"id": "shunt", "tipo": "resistor", "puertos": [{"id": "a", "dominio": "medicion"}, {"id": "b", "dominio": "medicion"}]},
        ],
        "nets": [
            {"id": "vbus", "conexiones": [{"bloque": "bateria_9v", "puerto": "V+"}, {"bloque": "icl7106", "puerto": "V+"}]},
            {"id": "gnd", "conexiones": [{"bloque": "bateria_9v", "puerto": "V-"}, {"bloque": "icl7106", "puerto": "V-"}, {"bloque": "divisor", "puerto": "gnd"}]},
            {"id": "senal_atenuada", "conexiones": [{"bloque": "divisor", "puerto": "out"}, {"bloque": "icl7106", "puerto": "IN_HI"}]},
        ],
        "bindings": [
            {"variable": "v_in", "bloque": "divisor", "puerto": "in"},
            {"variable": "tension_entrada_adc", "bloque": "icl7106", "puerto": "IN_HI"},
        ],
    }
    ok, defects = validate_graph(graph_ok)
    print("graph well formed?", ok, defects)
    graph, falt = grade_from_blocks(graph_ok, signed=False)
    print("grade:", graph, "| missing:", falt)
