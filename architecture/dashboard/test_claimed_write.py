#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""P0-A regression: governed chat writes are claimed and never overwrite verified facts.

Covers conflicts, deduplication, stale claims, recall tiers, the chat gate,
database trigger protections, human promotion, and the A2 migration.
"""
import os
import sqlite3
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import hcma_recall as R  # noqa: E402
import memory_context as MC  # noqa: E402
import llm_gateway as LG  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def _silenciar_llm():
    LG._forward_openai = lambda *a, **k: {"choices": [{"message": {"role": "assistant", "content": "RESPUESTA_LLM"}}], "usage": {}}
    LG._forward_anthropic = lambda *a, **k: {"content": [{"type": "text", "text": "RESPUESTA_LLM"}], "usage": {}}
    LG._forward_google = lambda *a, **k: {"candidates": [{"content": {"parts": [{"text": "RESPUESTA_LLM"}]}}], "usageMetadata": {}}
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")


def _n_rows(m, key):
    return m.conn.execute("SELECT COUNT(*) FROM facts WHERE key=?", (key,)).fetchone()[0]


def main():
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    MC.MEMORY_DB = db
    _silenciar_llm()

    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    # seed verified
    v_negra = m.write("perra:color", "negra", source="usuario", verified=True)

    # 1) claim over verified with a DIFFERENT value does not overwrite; conflicts_with
    v_claim = m.write("perra:color", "blanca", source="chat:usuario", verified=False,
                      meta={"usuario": "admin", "tipo": "claimed"})
    cur = m.current("perra:color")
    check("different claim does not overwrite verified", cur["value"] == "negra" and cur["verified"],
          f"current={cur['value']}")
    claim = m.get_version("perra:color", v_claim)
    check("claim remains 0/0 with conflicts_with", claim["verified"] is False and claim["authority"] is False
          and claim["meta"].get("conflicts_with") == v_negra and claim["fuente"] == "chat:usuario",
          f"meta={claim['meta']}")

    # 2) claim with the SAME value as verified does not write (deduplication)
    rows_antes = _n_rows(m, "perra:color")
    v_dup = m.write("perra:color", "negra", source="chat:usuario", verified=False,
                    meta={"usuario": "admin", "tipo": "claimed"})
    check("claim matching verified does not write (deduplication)", v_dup == v_negra and _n_rows(m, "perra:color") == rows_antes,
          f"v={v_dup} filas={_n_rows(m, 'perra:color')}")

    # 3) new claim for the same key marks only previous claims stale, not verified
    v_claim2 = m.write("perra:color", "gris", source="chat:usuario", verified=False,
                       meta={"usuario": "admin", "tipo": "claimed"})
    claim1 = m.get_version("perra:color", v_claim)
    cur = m.current("perra:color")
    check("previous claim becomes stale; verified remains intact",
          claim1["stale"] is True and cur["value"] == "negra" and cur["stale"] is False,
          f"claim1.stale={claim1['stale']} cur={cur['value']}")

    # 4) recall tier: claim without verified -> HIT_CLAIMED (attributed, not deterministic)
    v_auto_claim = m.write("auto:color", "rojo", source="chat:usuario", verified=False,
                           meta={"usuario": "admin", "tipo": "claimed"})
    dec = R.resolve("color de mi auto", m, top_k=5)
    check("claim -> HIT_CLAIMED tier=claimed",
          dec["tipo"] == "HIT_CLAIMED" and dec["tier"] == "claimed",
          f"tipo={dec['tipo']} tier={dec['tier']}")

    # 5) verified wins over a claim for the same key
    dec_v = R.resolve("color de mi perra", m, top_k=5)
    check("verified wins over claim", dec_v["tipo"] == "RECALL_PURO" and dec_v["tier"] == "verified",
          f"tipo={dec_v['tipo']} tier={dec_v['tier']}")

    # 6) chat gate -> recall_claimed, without LLM
    r = LG.chat_completions({"model": "test-model",
                             "messages": [{"role": "user", "content": "color de mi auto"}],
                             "hcma_memory": True})
    check("chat gate -> recall_claimed (without LLM)",
          r.get("procedencia") == "recall_claimed" and r.get("llm_llamado") is False,
          f"proc={r.get('procedencia')}")

    # 7) trigger guard: direct INSERT of a chat row with verified=1 aborts
    try:
        m.conn.execute(
            "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
            "VALUES(999999,'x','\"y\"','',1,1,0,'chat:x','{}','{}')")
        m.conn.commit()
        check("trigger: INSERT chat verified=1 aborts", False)
    except sqlite3.IntegrityError:
        m.conn.rollback()
        check("trigger: INSERT chat verified=1 aborts", True)
    except Exception as e:
        m.conn.rollback()
        check("trigger: INSERT chat verified=1 aborts", False, f"ex={e}")

    # 8) trigger guard: direct UPDATE of a chat row to verified aborts
    m.write("otro:hecho", "z", source="chat:usuario", verified=False,
            meta={"usuario": "admin", "tipo": "claimed"})
    row = m.conn.execute("SELECT version FROM facts WHERE key='otro:hecho' AND verified=0").fetchone()
    try:
        m.conn.execute("UPDATE facts SET verified=1, authority=1 WHERE version=?", (row["version"],))
        m.conn.commit()
        check("trigger: UPDATE chat -> verified aborts", False)
    except sqlite3.IntegrityError:
        m.conn.rollback()
        check("trigger: UPDATE chat -> verified aborts", True)
    except Exception as e:
        m.conn.rollback()
        check("trigger: UPDATE chat -> verified aborts", False, f"ex={e}")

    # 9) human promotion (A2): claim -> new verified; the claim row remains untouched
    v_prom = m.promote_claim("auto:color", v_auto_claim, "admin", evidence="revisado por admin",
                              session_id="humano")
    cur_auto = m.current("auto:color")
    prom = m.get_version("auto:color", v_prom)
    claim_row = m.get_version("auto:color", v_auto_claim)
    check("promotion creates verified with source promocion:humano",
          cur_auto["verified"] and cur_auto["fuente"] == "promocion:humano"
          and prom["derived_from"] == {"auto:color": v_auto_claim}
          and claim_row["verified"] is False and claim_row["fuente"] == "chat:usuario",
          f"source={cur_auto['fuente']} df={prom['derived_from']}")

    # 10) promoting a non-claim (verified) is rejected
    try:
        m.promote_claim("perra:color", v_negra, "admin")
        check("promoting a verified fact is rejected", False)
    except ValueError:
        check("promoting a verified fact is rejected", True)

    # 11) A2 migration: chat-verified (source usuario + meta.usuario) -> claimed
    m.write("hija:nombre", "Rocio", source="usuario", verified=True, meta={"usuario": "admin"})
    m.write("fisica:constante", 9.81, unit="m/s2", source="usuario", verified=True)  # without meta.usuario
    n = m.migrate_chat_verified_to_claimed()
    current_child = m.current("hija:nombre")
    cur_fis = m.current("fisica:constante")
    claims = m.search_claimed("nombre de mi hija", top_k=5)
    check("migration downgrades chat-verified to claimed",
          n == 1 and current_child is None and cur_fis is not None and cur_fis["verified"]
          and any(f["key"] == "hija:nombre" and f.get("tier") == "claimed" for f in claims),
          f"n={n} cur_hija={current_child} claims={[f['key'] for f in claims]}")
    # idempotent: a second pass downgrades nothing new
    n2 = m.migrate_chat_verified_to_claimed()
    check("idempotent migration", n2 == 0, f"n2={n2}")

    m.close()
    os.remove(db)
    print("\nRESULT:", "✔ P0-A (governed writes + A2 promotion) OK" if ok else "✘ failures detected")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
