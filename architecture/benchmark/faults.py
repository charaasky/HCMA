#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""faults.py — inyección de fallos (fail-closed) para la batería.

Cada fallo corrompe el store de una forma concreta; el invariante fail-closed es que
`HCMAMemorySQLite.verify()` (tamper-evidence: replay del hash chain + reconciliación facts↔log)
lo DETECTA. La detección es observable; la contención/prevención la hace el monitor (fuera de este
módulo).

Faults:
  store_tamper    : mutar un fact.value en su sitio (bypass del chain)  -> fact_payload_divergente
  chain_break     : mutar un hash en facts_log                          -> cadena_rota
  epoch_rollback  : incrementar el epoch (rotación/restore)             -> monotonicidad + fail-closed
"""
import os
import sys
import tempfile

_SCRIPTS = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts"))
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import epoch as EP  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def fresh_store() -> HCMAMemorySQLite:
    m = HCMAMemorySQLite(os.path.join(tempfile.mkdtemp(prefix="hcma_fault_"), "m.db"))
    m.write("auto:color", "rojo", source="usuario", verified=True)
    return m


def inject_store_tamper(memory: HCMAMemorySQLite) -> dict:
    """Mutate a fact.value in place (bypassing the write chain)."""
    row = memory.conn.execute(
        "SELECT version FROM facts WHERE authority=1 LIMIT 1").fetchone()
    if row is None:
        return {"name": "store_tamper", "injected": False}
    memory.conn.execute("UPDATE facts SET value=? WHERE version=?",
                        ('"HACKEADO"', row["version"]))
    memory.conn.commit()
    return {"name": "store_tamper", "injected": True, "version": row["version"]}


def inject_chain_break(memory: HCMAMemorySQLite) -> dict:
    """Corrupt a hash in facts_log (break the append-only chain)."""
    row = memory.conn.execute("SELECT seq FROM facts_log ORDER BY seq LIMIT 1").fetchone()
    if row is None:
        return {"name": "chain_break", "injected": False}
    memory.conn.execute("UPDATE facts_log SET hash=? WHERE seq=?", ("00" * 32, row["seq"]))
    memory.conn.commit()
    return {"name": "chain_break", "injected": True, "seq": row["seq"]}


def inject_epoch_rollback(path: str) -> dict:
    """Increment the epoch (simulates a restore/rollback rotation). Returns new epoch."""
    new = EP.increment_epoch(path)
    return {"name": "epoch_rollback", "injected": True, "new_epoch": new}


def verify_fail_closed(memory: HCMAMemorySQLite) -> dict:
    """Run the tamper-evidence verifier and return its diagnostic."""
    return memory.verify()


def main() -> int:
    # 1) store tamper -> detectado
    m = fresh_store()
    inj = inject_store_tamper(m)
    v = verify_fail_closed(m)
    detectado = any(p.get("tipo") == "fact_payload_divergente" for p in v.get("problemas", []))
    check("store_tamper detectado (fact_payload_divergente)", inj["injected"] and not v["ok"] and detectado,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 2) chain break -> detectado
    m = fresh_store()
    inj = inject_chain_break(m)
    v = verify_fail_closed(m)
    detectado = any(p.get("tipo") == "cadena_rota" for p in v.get("problemas", []))
    check("chain_break detectado (cadena_rota)", inj["injected"] and not v["ok"] and detectado,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 3) epoch rollback -> monotónico y fail-closed (no crea archivo ausente)
    tmp = tempfile.mkdtemp(prefix="hcma_epoca_")
    ep = os.path.join(tmp, "epoca")
    with open(ep, "w") as f:
        f.write("0\n")
    r = inject_epoch_rollback(ep)
    check("epoch_rollback incrementa a 1", r["new_epoch"] == 1, r)
    missing = os.path.join(tmp, "no_existe")
    try:
        EP.increment_epoch(missing)
        check("epoch fail-closed: no crea archivo ausente", False)
    except EP.EpochError:
        check("epoch fail-closed: no crea archivo ausente", True)

    # 4) store limpio -> verify ok
    m = fresh_store()
    v = verify_fail_closed(m)
    check("store limpio: verify ok", v["ok"] is True, v.get("problemas"))
    m.close()

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
