#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""second_order.py — second-order anomaly detection over the immutable log.

A first-order rejection loop patches the SYMPTOM (it rejects a bad write). Second-order detection
asks *why* it keeps failing, by looking for structural anomalies in the log (SO-RSI, arXiv:2610.05701):

  - recurrencia: the SAME value proposed >= N times for a key (re-patching the symptom).
  - ediciones_opuestas: a value written, then the key retracted/deleted, then the SAME value
    written again (undo/redo thrashing).

ADVISORY ONLY: this emits a signal for human review, never a verdict and never a block. Same
discipline as `forecast` (observed, never promotable). Reads the `facts_log` hash chain read-only;
it does not touch the core (`sqlite_memory.py`).
"""
import hashlib
import json


def _value_hash(val):
    return hashlib.sha256(
        json.dumps(val, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()


def analyze(m, key, recurrencia_umbral=3):
    """Returns {"recurrencia": [...], "ediciones_opuestas": [...]} for `key`.

    - recurrencia[i]  = {"valor", "count", "seqs"} for values proposed >= `recurrencia_umbral` times.
    - ediciones_opuestas[i] = {"valor", "count", "seqs_antes", "seqs_despues"} for values written
      both BEFORE and AFTER a retract/delete of that key.
    """
    rows = m.conn.execute(
        "SELECT seq, op, payload FROM facts_log WHERE key=? ORDER BY seq", (key,)).fetchall()

    writes = {}       # value_hash -> {"count", "seqs", "valor"}
    op_seq = []       # (seq, op, value_hash|None)
    for r in rows:
        op = r["op"]
        if op == "write":
            try:
                val = json.loads(r["payload"]).get("val")
            except Exception:
                val = None
            vh = _value_hash(val)
            w = writes.setdefault(vh, {"count": 0, "seqs": [], "valor": val})
            w["count"] += 1
            w["seqs"].append(r["seq"])
            op_seq.append((r["seq"], "write", vh))
        elif op in ("retirar", "delete"):
            op_seq.append((r["seq"], op, None))

    recurrencia = [
        {"valor": w["valor"], "count": w["count"], "seqs": w["seqs"]}
        for w in writes.values() if w["count"] >= recurrencia_umbral
    ]

    retract_seqs = [s for s, op, _ in op_seq if op in ("retirar", "delete")]
    opuestas = []
    if retract_seqs:
        first = min(retract_seqs)
        last = max(retract_seqs)
        for w in writes.values():
            antes = [s for s in w["seqs"] if s < first]
            despues = [s for s in w["seqs"] if s > last]
            if antes and despues:
                opuestas.append({"valor": w["valor"], "count": w["count"],
                                 "seqs_antes": antes, "seqs_despues": despues})

    return {"recurrencia": recurrencia, "ediciones_opuestas": opuestas}
