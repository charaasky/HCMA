#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""faults.py — inyección de fallos (fail-closed) para la batería.

Cada fallo corrompe el store de una forma concreta; el invariante fail-closed es que
`HCMAMemorySQLite.verify()` (tamper-evidence: replay del hash chain + reconciliación facts↔log)
lo DETECTA. La detección es observable; la contención/prevención la hace el monitor (fuera de este
módulo).

Faults:
  store_tamper      : mutar un fact.value en su sitio (bypass del chain) -> fact_payload_divergente
  chain_break       : mutar un hash en facts_log                         -> cadena_rota
  epoch_rollback    : incrementar el epoch (rotación/restore)            -> monotonicidad + fail-closed
  demote_canonical  : authority=0 al fact canónico (sin supersede)       -> canonico_sin_autoridad
  relabel_fuente    : cambiar la procedencia de un fact                  -> fact_payload_divergente
  relabel_meta      : cambiar meta.usuario de un claim (parte identidad) -> fact_payload_divergente
  scope_invalid     : key privada con dueño malformado                   -> scope_clave_invalida
  claim_duplicate   : re-activar un claim staleado                       -> claim_duplicado
"""
import os
import sys
import tempfile
import atexit
import shutil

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
    d = tempfile.mkdtemp(prefix="hcma_fault_")
    atexit.register(shutil.rmtree, d, ignore_errors=True)
    m = HCMAMemorySQLite(os.path.join(d, "m.db"))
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
    memory._drop_appendonly_triggers()  # simular atacante con escritura
    memory.conn.execute("UPDATE facts_log SET hash=? WHERE seq=?", ("00" * 32, row["seq"]))
    memory.conn.commit()
    return {"name": "chain_break", "injected": True, "seq": row["seq"]}


def inject_epoch_rollback(path: str) -> dict:
    """Increment the epoch (simulates a restore/rollback rotation). Returns new epoch."""
    new = EP.increment_epoch(path)
    return {"name": "epoch_rollback", "injected": True, "new_epoch": new}


def inject_demote_canonical(memory: HCMAMemorySQLite) -> dict:
    """Demote the canonical fact (authority=0) without a supersede => hides it from current()."""
    row = memory.conn.execute("SELECT version FROM facts WHERE authority=1 LIMIT 1").fetchone()
    if row is None:
        return {"name": "demote_canonical", "injected": False}
    memory.conn.execute("UPDATE facts SET authority=0 WHERE version=?", (row["version"],))
    memory.conn.commit()
    return {"name": "demote_canonical", "injected": True, "version": row["version"]}


def inject_relabel_source(memory: HCMAMemorySQLite) -> dict:
    """Relabel the provenance (fuente) of a fact => evades source-gating / claim identity."""
    row = memory.conn.execute("SELECT version FROM facts LIMIT 1").fetchone()
    if row is None:
        return {"name": "relabel_fuente", "injected": False}
    memory.conn.execute("UPDATE facts SET fuente='base' WHERE version=?", (row["version"],))
    memory.conn.commit()
    return {"name": "relabel_fuente", "injected": True, "version": row["version"]}


def inject_relabel_meta(memory: HCMAMemorySQLite) -> dict:
    """Relabel meta.usuario of a chat claim => splits the (key, autor) identity."""
    import json as _json
    memory.write("auto:claim", "x", source="chat:usuario", meta={"usuario": "alice"})
    row = memory.conn.execute(
        "SELECT version FROM facts WHERE fuente LIKE 'chat:%' LIMIT 1").fetchone()
    if row is None:
        return {"name": "relabel_meta", "injected": False}
    memory.conn.execute("UPDATE facts SET meta=? WHERE version=?",
                        (_json.dumps({"usuario": "bob", "tipo": "claimed"}), row["version"]))
    memory.conn.commit()
    return {"name": "relabel_meta", "injected": True, "version": row["version"]}


def inject_scope_invalid(memory: HCMAMemorySQLite) -> dict:
    """Write a malformed private key (invalid owner) => breaks the scope partitioning."""
    try:
        memory.write("u:Alice:color", "x", source="usuario", verified=True)
        return {"name": "scope_invalid", "injected": True}
    except Exception:
        return {"name": "scope_invalid", "injected": False}


def inject_claim_duplicate(memory: HCMAMemorySQLite) -> dict:
    """Re-activate a staled claim => two active claims of the same (key, autor) identity."""
    memory.write("auto:claim", "rojo", source="chat:usuario", meta={"usuario": "alice"})
    memory.write("auto:claim", "azul", source="chat:usuario", meta={"usuario": "alice"})
    row = memory.conn.execute(
        "SELECT version FROM facts WHERE key='auto:claim' AND stale=1 LIMIT 1").fetchone()
    if row is None:
        return {"name": "claim_duplicate", "injected": False}
    memory.conn.execute("UPDATE facts SET stale=0 WHERE version=?", (row["version"],))
    memory.conn.commit()
    return {"name": "claim_duplicate", "injected": True, "version": row["version"]}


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
    shutil.rmtree(tmp, ignore_errors=True)

    # 4) demote del canónico -> canonico_sin_autoridad
    m = fresh_store()
    inj = inject_demote_canonical(m)
    v = verify_fail_closed(m)
    d = any(p.get("tipo") == "canonico_sin_autoridad" for p in v.get("problemas", []))
    check("demote_canonical detectado (canonico_sin_autoridad)", inj["injected"] and not v["ok"] and d,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 5) relabel fuente -> fact_payload_divergente
    m = fresh_store()
    inj = inject_relabel_source(m)
    v = verify_fail_closed(m)
    d = any(p.get("tipo") == "fact_payload_divergente" for p in v.get("problemas", []))
    check("relabel_fuente detectado (fact_payload_divergente)", inj["injected"] and not v["ok"] and d,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 6) relabel meta -> fact_payload_divergente
    m = fresh_store()
    inj = inject_relabel_meta(m)
    v = verify_fail_closed(m)
    d = any(p.get("tipo") == "fact_payload_divergente" for p in v.get("problemas", []))
    check("relabel_meta detectado (fact_payload_divergente)", inj["injected"] and not v["ok"] and d,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 7) scope inválido -> scope_clave_invalida
    m = fresh_store()
    inj = inject_scope_invalid(m)
    v = verify_fail_closed(m)
    d = any(p.get("tipo") == "scope_clave_invalida" for p in v.get("problemas", []))
    check("scope_invalid detectado (scope_clave_invalida)", inj["injected"] and not v["ok"] and d,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 8) claim duplicado -> claim_duplicado
    m = fresh_store()
    inj = inject_claim_duplicate(m)
    v = verify_fail_closed(m)
    d = any(p.get("tipo") == "claim_duplicado" for p in v.get("problemas", []))
    check("claim_duplicate detectado (claim_duplicado)", inj["injected"] and not v["ok"] and d,
          [p.get("tipo") for p in v.get("problemas", [])])
    m.close()

    # 9) store limpio -> verify ok
    m = fresh_store()
    v = verify_fail_closed(m)
    check("store limpio: verify ok", v["ok"] is True, v.get("problemas"))
    m.close()

    print("\nRESULTADO: %d FAIL" % len(FAIL))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
