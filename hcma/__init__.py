# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HCMA core library — governed, tamper-evident, memory-first agent memory.

Research-mode entry point (no daemon / no hardware containment): the data invariants (I1–I13)
and the append-only hash-chain are identical to the full stack; only the containment layers
(Firecracker / eBPF / nft / UIDs) are absent. For production high-assurance, run the same core
behind the single-writer monitor (mode="full").

Example:
    from hcma import GovernedMemory, Operator
    mem = GovernedMemory("test.db")               # vista del agente: escribe claims (0/0)
    op = Operator("test.db", name="ingeniero")     # plano confiable: autoridad
    mem.write("color_perro", "gris")               # claim (source='base', sin autoridad)
    op.write("color_perro", "gris")                # canónico (source='ingeniero', verified)
    mem.recall("de qué color es mi perro")
"""
from .memory import GovernedMemory, Operator
from .recall import RecallGate, Fact

__all__ = ["GovernedMemory", "Operator", "RecallGate", "Fact"]
__version__ = "0.1.0"
