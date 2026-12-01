#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Test chunked cortex retrieval for long books and documents.

Covers the three ways to retrieve a portion rather than the entire book:
  1) Content: search_chunks(query) using full-text search.
  2) Position: find_chunk_by_position(page, para).
  3) Reference: find_chunk_by_reference or find_chunk_by_chapter_verse,
     with chapter_verse_in_query.
Also checks that chat returns the deterministic verse (cortex_ref) without
calling the LLM for a request such as "bring me John 3:16".
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
sys.path.insert(0, HERE)
sys.path.insert(0, SCRIPTS)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import memory_context as MC  # noqa: E402
import llm_gateway as LG  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def main():
    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    MC.MEMORY_DB = db
    LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")
    LG._forward_openai = lambda *a, **k: {"choices": [{"message": {"role": "assistant", "content": "LLM"}}], "usage": {}}

    ok = True

    def check(nombre, cond, detalle=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FAIL'}] {nombre}" + (f"  ({detalle})" if detalle else ""))

    # chunks del córtex (como los escribe _op_write_chunk: fuente cortex, unverified, meta.kind)
    m.write("chunk:abc123:0", "La gravedad es la curvatura del espaciotiempo",
            fuente="cortex", verified=False, meta={"kind": "chunk", "n": 0, "page": 1, "para": 1})
    m.write("chunk:abc123:1", "El tiempo de carga es capacidad dividido corriente",
            fuente="cortex", verified=False, meta={"kind": "chunk", "n": 1, "page": 1, "para": 2})
    m.write("chunk:abc123:2", "La ley de Ohm relaciona voltaje corriente y resistencia",
            fuente="cortex", verified=False, meta={"kind": "chunk", "n": 2, "page": 2, "para": 1})
    m.write("chunk:abc123:3", "Porque de tal manera amó Dios al mundo que dio a su Hijo unigénito",
            fuente="cortex", verified=False,
            meta={"kind": "chunk", "n": 3, "page": 3, "para": 1, "ref": "Juan 3:16"})
    m.write("perra:color", "negra", fuente="usuario", verified=True)

    # 1) recuperación por CONTENIDO
    chunks = m.search_chunks("gravedad curvatura", top_k=3)
    check("search_chunks by content (gravity)",
          chunks and chunks[0]["key"] == "chunk:abc123:0",
          f"top={chunks[0]['key'] if chunks else None}")

    # 2) recuperación por POSICIÓN (página + párrafo)
    c = m.find_chunk_by_position(page=2, para=1)
    check("find_chunk_by_position (page 2, paragraph 1)",
          c is not None and c["key"] == "chunk:abc123:2" and "Ohm" in c["value"],
          f"key={c['key'] if c else None}")

    # 3) recuperación por REFERENCIA
    cr = m.find_chunk_by_reference("Juan 3:16")
    check("find_chunk_by_reference (John 3:16)",
          cr is not None and cr["key"] == "chunk:abc123:3" and "Hijo" in cr["value"],
          f"key={cr['key'] if cr else None}")
    check("chapter_verse_in_query extracts 3:16 from 'traeme Juan 3:16'",
          MC.chapter_verse_in_query("traeme Juan 3:16") == "3:16",
          repr(MC.chapter_verse_in_query("traeme Juan 3:16")))
    check("chapter_verse_in_query does not confuse '23:16' with '3:16'",
          MC.chapter_verse_in_query("traeme 23:16") == "23:16",
          repr(MC.chapter_verse_in_query("traeme 23:16")))
    cvc = m.find_chunk_by_chapter_verse("3:16")
    check("find_chunk_by_chapter_verse (3:16) finds John 3:16",
          cvc is not None and cvc["key"] == "chunk:abc123:3", f"key={cvc['key'] if cvc else None}")
    check("find_chunk_by_chapter_verse (23:16) misses", m.find_chunk_by_chapter_verse("23:16") is None)

    # 4) chunks NO contaminan el recall del hipocampo
    claims = m.search_claimed("gravedad", top_k=5)
    check("chunk excluido de buscar_claimed", all(f["key"] != "chunk:abc123:0" for f in claims),
          f"keys={[f['key'] for f in claims]}")

    # 5) chat: flujo 'traeme Juan 3:16' -> cortex_ref determinista (sin LLM)
    r = LG.chat_completions({"model": "test-model", "usuario": "admin",
                             "messages": [{"role": "user", "content": "traeme Juan 3:16"}],
                             "hcma_memory": True})
    content = ((r.get("choices") or [{}])[0].get("message") or {}).get("content") or ""
    check("chat: cortex_ref determinista (sin LLM)",
          r.get("procedencia") == "cortex_ref" and r.get("llm_llamado") is False
          and "Hijo" in content and "Juan 3:16" in content,
          f"proc={r.get('procedencia')} content={content!r}")

    m.close()
    os.remove(db)
    print("\nRESULT:", "✔ chunks córtex + flujo ref OK" if ok else "✘ there are failures")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
