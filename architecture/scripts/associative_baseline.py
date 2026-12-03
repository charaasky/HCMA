#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""associative_baseline.py — minimal associative memory (baseline of experiment D).

Unlike HCMA, this memory has NO lineage, NOR verification, NOR invalidation by
dependency. It models what the HeLa-Mem / Mem0 / A-MEM family does: an association graph
where the strength of each edge is REINFORCED by co-activation (simple Hebbian), and
retrieval is done by association strength, with no notion of 'source' or 'truth'.

It is the CONTRAST to show that HCMA's difference is GOVERNANCE, not retrieval.
It is NOT part of the system; it is the baseline the experiment must beat.
"""


class AssociativeMemory:
    """Fact graph with Hebbian reinforcement by co-activation. NO lineage or verification."""

    def __init__(self):
        self.facts = {}      # key -> value
        self.edges = {}     # (a, b) -> strength
        self.usage = {}         # key -> usage count

    def write(self, key, value):
        self.facts[key] = value

    def co_activate(self, a, b):
        """Reinforces the edge (a,b) by co-activation (Hebbian: 'fire together, wire together')."""
        if a in self.facts and b in self.facts:
            self.edges[(a, b)] = self.edges.get((a, b), 0.0) + 1.0

    def retrieve(self, key, top_k=5):
        """Retrieves neighbors by association strength (without verification)."""
        neighbors = []
        for (a, b), strength in self.edges.items():
            if a == key:
                neighbors.append((b, strength))
            elif b == key:
                neighbors.append((a, strength))
        neighbors.sort(key=lambda x: -x[1])
        return [v[0] for v in neighbors[:top_k]]

    def record_usage(self, key):
        self.usage[key] = self.usage.get(key, 0) + 1
