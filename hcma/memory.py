# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""GovernedMemory — the governed fact store facade (research / full modes).

Wraps architecture/scripts/sqlite_memory.HCMAMemorySQLite with a small, stable API so an agent
can embed governed memory without pulling in the monitor/dashboard/firewall stack.

- mode="research" (default) == library-only, NO hardware isolation (no Firecracker/eBPF/nft/UIDs).
- mode="full"        == the same store class, intended to run BEHIND the single-writer monitor.

The data invariants (I1–I13), provenance, quorum and hash-chain are identical in both modes.
"""
import os
import sys

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCRIPTS = os.path.join(_REPO, "architecture", "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from sqlite_memory import HCMAMemorySQLite as _HCMAMemorySQLite  # noqa: E402


class GovernedMemory:
    """Tamper-evident, append-only, governed fact store (facade over HCMAMemorySQLite)."""

    MODES = ("research", "full")

    def __init__(self, path, mode="research", read_only=False, anchor_path=None):
        if mode not in self.MODES:
            raise ValueError(f"mode must be one of {self.MODES}, got {mode!r}")
        self.mode = mode
        self.path = path
        self._mem = _HCMAMemorySQLite(path, read_only=read_only, anchor_path=anchor_path)

    def write(self, key, value, author=None, source=None, verified=False, unit="",
              meta=None, derived_from=None, session_id=None):
        """Persist a fact (or claim). `author` implies a chat claim (source='chat:usuario')."""
        if author is not None:
            source = source or "chat:usuario"
            meta = dict(meta or {})
            meta["usuario"] = author
        return self._mem.write(key, value, unit=unit, source=source or "base",
                               verified=verified, meta=meta,
                               derived_from=derived_from, session_id=session_id)

    def current(self, key):
        """The canonical (authority=1) fact for `key`, or None."""
        return self._mem.current(key)

    def recall(self, query, top_k=5, usuario=None):
        """Deterministic memory-first gate: RECALL_PURO / HIT_CONTEXTUAL / HIT_CLAIMED / NO_HIT.

        The LLM NEVER decides whether a fact exists: this is a pure function of the query and the
        store (no model, no embeddings in the core)."""
        from hcma_recall import resolve
        return resolve(query, self._mem, top_k=top_k, usuario=usuario)

    def verify(self):
        """Replay the hash-chain and reconcile facts/nonces/claims/scope/authority -> {ok, problemas}.

        En modo 'full' el ancla externa es OBLIGATORIA (issue #116): sin ella la cadena es solo
        internamente consistente, no tamper-evident contra una reescritura total."""
        r = dict(self._mem.verify())
        if self.mode == "full" and not getattr(self._mem, "anchor_path", ""):
            r["ok"] = False
            r.setdefault("problemas", []).append({
                "tipo": "sin_ancla_externa",
                "detalle": "full mode requires an external anchor (HCMA_ANCLA_PATH)"})
        return r

    def close(self):
        self._mem.close()

    # Everything else (delete, promote_claim, revocation_quorum, set_revocation_quorum,
    # propose_revocation, vote_revocation, register_pubkey, …) passes through to the real store.
    def __getattr__(self, name):
        return getattr(self._mem, name)
