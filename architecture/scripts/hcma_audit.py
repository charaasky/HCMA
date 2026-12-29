#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hcma_audit.py — INDEPENDENT read-only auditor for the HCMA store (issue #84).

Opens the SQLite store in mode=ro and re-verifies the hash-chain + data invariants WITHOUT
importing the monitor code (`sqlite_memory`). This is the "who watches the watcher" answer: a
third party can run it on a COPY of the store and detect tampering even if the monitor's own
`verify()` were compromised.

Checks (each maps to a formal invariant in docs/formal_spec.md):
  I3/I4  hash-chain append-only (replay sha256 fold)
  I1     authority (authority=1 => verified=1 & stale=0; <=1 por key; canónico = max verified&stale=0)
  I11    source gating (chat/mcp/forecast/resp jamás verified=1)
  verifier:* linaje/evidencia + historial append-only de configs (rotación no rompe hechos viejos)
  I7     fact <-> log reconciliation (key/value)
  I5/I6  nonce <-> chain (both directions)
  I9     private keys well-formed (u:<owner>:<key>)
  I10    claim identity (<=1 active claim per (key, autor))

Usage:
  python3 hcma_audit.py /path/to/memoria.db            # human report
  python3 hcma_audit.py /path/to/memoria.db --json     # machine-readable

Offline snapshot: the store is a single SQLite file (plus -wal/-shm if WAL is not checkpointed).
Copy those files and run this auditor on the copy; it never writes.
"""
import hashlib
import json
import os
import re
import sqlite3
from urllib.parse import quote
import sys

_RE_DUENO = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}\Z")


def _dec(s):
    return json.loads(s)


def _audit_anchor(conn, anchor_path, seq_total=None):
    """Verifica el ancla externa (chain + FIRMA del head) de forma INDEPENDIENTE (sin sqlite_memory).

    Devuelve `(problemas, garantia)`. Usa `public_anchor` (módulo standalone, sin dependencia del
    monitor) para la integridad de la cadena y la firma offline; el binding store↔checkpoint firmado
    se consulta AQUÍ (facts_log) para no confiar en el monitor. `anchor_path` puede ser None/'' (sin
    ancla => no se chequea, como hoy).

    `garantia` (tamper-evidence) en tres niveles crecientes, igual que `sqlite_memory.verify()`:
    `consistencia_interna` (sin ancla / ilegible / rota), `ancla_sin_firma` (ancla íntegra sin
    firma válida) o `ancla_firmada` (head firmado válido y vinculado al store).
    """
    if not anchor_path:
        return [], "consistencia_interna"
    try:
        import public_anchor as PA
        a = PA.PublicAnchor(anchor_path)
        _inputs, integra = a.read()
    except Exception as e:
        return [{"tipo": "ancla_inaccesible", "detalle": str(e)}], "consistencia_interna"
    problemas = []
    if integra is False:
        problemas.append({"tipo": "ancla_manipulada",
                          "detalle": "la cadena del ancla no coincide con su .head"})
    # firma del head (H1): obligatoria si hay clave pública configurada
    try:
        signature = a.signed_head()
    except Exception as e:
        signature = {"esperado": False, "error": str(e)}
    detached_signature = False
    if signature.get("esperado") and not signature.get("presente"):
        problemas.append({"tipo": "ancla_firma_ausente",
                          "detalle": "public key configured but head signature missing"})
    elif signature.get("presente") and not signature.get("valida"):
        problemas.append({"tipo": "ancla_firma_invalida", "detalle": signature.get("error")})
    elif signature.get("valida"):
        seq = signature.get("seq")
        head_f = signature.get("head_hash")
        if seq is not None:
            row = conn.execute("SELECT hash FROM facts_log WHERE seq=?", (int(seq),)).fetchone()
            store_head = row["hash"] if row else None
            detached_signature = store_head is None or store_head != head_f
            if detached_signature:
                problemas.append({"tipo": "ancla_firma_desvinculada",
                                  "firma_seq": seq, "firma_head": head_f})
    # (issue #218) truncamiento contra el ancla: el ÚLTIMO (seq, head_hash) de ancla.log debe existir
    # con ese hash en facts_log. `_inputs` (antes descartado) es la lista de entradas del ancla; su
    # último elemento es el checkpoint más reciente. Detecta truncamiento tanto en `ancla_sin_firma`
    # como en la cola posterior al checkpoint firmado (que `signed_head()` no cubre).
    truncated = False
    if integra and _inputs:
        last = _inputs[-1]
        if isinstance(last, dict):
            a_seq = last.get("seq")
            a_head = last.get("head_hash")
            if isinstance(a_seq, int) and isinstance(a_head, str) and a_head:
                row = conn.execute("SELECT hash FROM facts_log WHERE seq=?", (a_seq,)).fetchone()
                if row is None:
                    # store truncado por debajo del ancla (la cola no alcanza el último checkpoint)
                    problemas.append({"tipo": "ancla_truncada",
                                      "ancla_seq": a_seq, "store_seq": seq_total})
                    truncated = True
                elif row["hash"] != a_head:
                    # la historia diverge del checkpoint en ese seq (recomputada/reescrita)
                    problemas.append({"tipo": "ancla_desvinculada",
                                      "ancla_seq": a_seq, "ancla_head": a_head,
                                      "store_head_at_anchor": row["hash"]})
                    truncated = True
    if integra is False or truncated:
        garantia = "consistencia_interna"
    elif signature.get("presente") and signature.get("valida") and not detached_signature:
        # La firma es un checkpoint PERIÓDICO: cubre SOLO hasta firma_seq. Si hay cola sin firmar,
        # 'ancla_firmada' se degrada a 'ancla_sin_firma' (la cola no está protegida por la firma).
        signature_seq = signature.get("seq")
        if signature_seq is not None and seq_total is not None and seq_total > int(signature_seq):
            garantia = "ancla_sin_firma"
        else:
            garantia = "ancla_firmada"
    else:
        garantia = "ancla_sin_firma"
    return problemas, garantia


def audit(path, anchor_path=None):
    """Re-verify the store at `path` (read-only). Returns {ok, problemas, seq_total, head_hash}.

    `anchor_path`: external anchor (default HCMA_ANCLA_PATH env). If set, the anchor chain AND its
    signed head are verified independently (H1: tamper-evidence against coherent recompute)."""
    if not isinstance(path, str) or "\x00" in path:
        raise ValueError("invalid store path")
    if anchor_path is None:
        anchor_path = os.environ.get("HCMA_ANCLA_PATH", "")
    conn = sqlite3.connect(f"file:{quote(path, safe='/')}?mode=ro", uri=True)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA query_only=ON")
    conn.execute("PRAGMA trusted_schema=OFF")
    conn.execute("PRAGMA temp_store=MEMORY")
    problemas = []

    # ── I3/I4: replay de la cadena de hash (append-only) ──────────────────
    prev = ""
    head = ""
    seq_total = 0
    for r in conn.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq"):
        seq_total += 1
        raw_pl = r["payload"]
        if not isinstance(raw_pl, str) or not raw_pl.lstrip().startswith("{"):
            problemas.append({"tipo": "payload_invalido", "seq": r["seq"]})
        else:
            try:
                if not isinstance(json.loads(raw_pl), dict):
                    problemas.append({"tipo": "payload_invalido", "seq": r["seq"]})
            except Exception:
                problemas.append({"tipo": "payload_invalido", "seq": r["seq"]})
        h = hashlib.sha256((prev + "|" + str(raw_pl)).encode()).hexdigest()
        if h != r["hash"]:
            problemas.append({"tipo": "cadena_rota", "seq": r["seq"]})
            break
        prev = r["hash"]
        head = r["hash"]
    meta = conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
    if meta is None or meta[0] != head:
        problemas.append({"tipo": "last_log_hash_desincronizado",
                          "esperado": head, "actual": meta[0] if meta else None})

    # downgrade de payload: tras el marcador payload_ver, todo write debe tener pv=2. Un downgrade
    # (pv<2) + recomputar la cadena NO rompe el hash pero reintroduce un payload legacy sin
    # lineage/meta. verify() lo detecta; el auditor debe hacer lo mismo.
    mark = conn.execute("SELECT MIN(seq) AS s FROM facts_log WHERE op='payload_ver'").fetchone()
    if mark is not None and mark["s"] is not None:
        for r in conn.execute("SELECT seq, payload FROM facts_log WHERE op='write' AND seq>?",
                              (mark["s"],)):
            try:
                pl = json.loads(r["payload"])
            except Exception:
                problemas.append({"tipo": "payload_invalido", "seq": r["seq"],
                                  "contexto": "downgrade_payload"})
                continue
            if pl.get("pv") != 2:
                problemas.append({"tipo": "downgrade_payload", "seq": r["seq"],
                                  "pv": pl.get("pv")})

    # ── I1: authority ─────────────────────────────────────────────────────
    bad = conn.execute(
        "SELECT COUNT(*) AS n FROM facts WHERE authority=1 AND NOT (verified=1 AND stale=0)"
    ).fetchone()
    if bad["n"]:
        problemas.append({"tipo": "authority_invalida", "n": bad["n"]})
    for r in conn.execute(
        "SELECT key, COUNT(*) AS n FROM facts WHERE authority=1 GROUP BY key HAVING COUNT(*) > 1"
    ):
        problemas.append({"tipo": "authority_duplicada", "key": r["key"], "n": r["n"]})
    # el canónico (authority=1) debe ser el MÁXIMO verified=1 & stale=0 de su key
    for r in conn.execute(
        "SELECT f.key, f.version FROM facts f "
        "JOIN (SELECT key, MAX(version) AS mv FROM facts "
        "      WHERE verified=1 AND stale=0 GROUP BY key) m "
        "  ON f.key=m.key AND f.version=m.mv WHERE f.authority != 1"
    ):
        problemas.append({"tipo": "canonico_sin_autoridad", "key": r["key"], "version": r["version"]})

    # ── I11 (re-chequeo, el trigger no es suficiente para el auditor) ─────────────
    # chat/mcp se gatean por FUENTE; resp/forecast por KEY (espejo de facts_*_claimed_bi).
    for r in conn.execute(
        "SELECT key, version, fuente FROM facts WHERE verified=1 AND ("
        "fuente LIKE 'chat:%' OR fuente LIKE 'mcp:%' "
        "OR key LIKE 'resp:%' OR key LIKE 'forecast:%')"
    ):
        problemas.append({"tipo": "i11_fuente_no_confiable_verificada", "key": r["key"],
                          "version": r["version"], "fuente": r["fuente"]})

    # ── Carril determinista: linaje/evidencia de verifier:* + historial de config ──
    # La rotación sobrescribe verifier_config.config_hash (PK=verifier); el hash VIEJO queda en
    # verifier_config_log (append-only). Un hecho histórico se re-valida contra ese log, no solo
    # contra la config activa.
    verifier_log_ok = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='verifier_config_log'"
    ).fetchone() is not None
    for r in conn.execute(
        "SELECT version, key, fuente, derived_from, meta FROM facts "
        "WHERE verified=1 AND fuente LIKE 'verifier:%'"
    ):
        meta = json.loads(r["meta"] or "{}")
        vch = meta.get("verifier_config_hash")
        if not vch:
            problemas.append({"tipo": "verifier_sin_config_hash",
                              "version": r["version"], "key": r["key"]})
            continue
        if r["fuente"] == "verifier:calculator" and r["derived_from"] in ("{}", ""):
            problemas.append({"tipo": "verifier_sin_derived_from",
                              "version": r["version"], "key": r["key"]})
        if r["fuente"] in ("verifier:lean", "verifier:symbolic") and not meta.get("proof_digest"):
            problemas.append({"tipo": "verifier_sin_proof_digest",
                              "version": r["version"], "key": r["key"]})
        if r["fuente"] == "verifier:cross_check":
            receipt = meta.get("consolidation_receipt")
            if not isinstance(receipt, dict):
                problemas.append({"tipo": "cross_check_sin_receipt",
                                  "version": r["version"], "key": r["key"]})
            else:
                theta = receipt.get("threshold")
                classes = receipt.get("classes") or []
                vetoes = receipt.get("vetoes")
                if not isinstance(theta, int) or theta < 1:
                    problemas.append({"tipo": "cross_check_theta_invalido",
                                      "version": r["version"], "key": r["key"], "theta": theta})
                if vetoes != 0:
                    problemas.append({"tipo": "cross_check_vetoes_no_cero",
                                      "version": r["version"], "key": r["key"], "vetoes": vetoes})
                if isinstance(theta, int) and len(set(classes)) < theta:
                    problemas.append({"tipo": "cross_check_clases_insuficientes",
                                      "version": r["version"], "key": r["key"],
                                      "n_clases": len(set(classes)), "theta": theta})
                # cada clase participante debe existir en el historial gobernado (append-only)
                prereg_ok = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='preregistered_sources_log'"
                ).fetchone() is not None
                known_sources = set()
                if prereg_ok:
                    known_sources = {row["source_id"] for row in conn.execute(
                        "SELECT source_id FROM preregistered_sources_log")}
                known_verifiers = set()
                if verifier_log_ok:
                    known_verifiers = {row["verifier"] for row in conn.execute(
                        "SELECT DISTINCT verifier FROM verifier_config_log")}
                for cls in classes:
                    if cls.startswith("source:") and cls not in known_sources:
                        problemas.append({"tipo": "cross_check_clase_no_registrada",
                                          "version": r["version"], "key": r["key"], "clase": cls})
                    elif cls.startswith("verifier:") and cls not in known_verifiers:
                        problemas.append({"tipo": "cross_check_clase_no_registrada",
                                          "version": r["version"], "key": r["key"], "clase": cls})
                    elif not cls.startswith("source:") and not cls.startswith("verifier:"):
                        problemas.append({"tipo": "cross_check_clase_invalida",
                                          "version": r["version"], "key": r["key"], "clase": cls})
        if verifier_log_ok:
            known = {row["config_hash"] for row in conn.execute(
                "SELECT config_hash FROM verifier_config_log "
                "WHERE verifier=? AND op IN ('register','rotate')",
                (r["fuente"],))}
            if vch not in known:
                problemas.append({"tipo": "verifier_config_hash_desconocido",
                                  "version": r["version"], "key": r["key"],
                                  "fuente": r["fuente"]})

    # ── I7: reconciliación fact <-> write event (key/value) ───────────────
    write_events = {}
    for r in conn.execute("SELECT version, payload FROM facts_log WHERE op='write' AND version>0"):
        write_events[r["version"]] = r["payload"]
    fact_versions = set()
    for r in conn.execute("SELECT version, key, value, fuente, verified, meta FROM facts"):
        fact_versions.add(r["version"])
        ev = write_events.get(r["version"])
        if ev is None:
            problemas.append({"tipo": "fact_sin_evento", "version": r["version"], "key": r["key"]})
            continue
        try:
            pl = json.loads(ev)
            val_dec = _dec(r["value"])
            meta_dec = _dec(r["meta"])
        except Exception:
            problemas.append({"tipo": "payload_invalido", "version": r["version"]})
            continue
        # key/value + campos INMUTABLES (fuente/verified/meta). authority/stale NO se reconcilian
        # contra el write-event: mutan por supersede/invalidate sin evento propio.
        divergente = (pl.get("k") != r["key"]
                      or json.dumps(pl.get("val"), sort_keys=True) != json.dumps(val_dec, sort_keys=True))
        if pl.get("pv") == 2:
            divergente = (divergente
                          or pl.get("f") != r["fuente"]
                          or bool(pl.get("ver")) != bool(r["verified"])
                          or json.dumps(pl.get("meta") or {}, sort_keys=True) != json.dumps(meta_dec, sort_keys=True))
        if divergente:
            problemas.append({"tipo": "fact_payload_divergente", "version": r["version"], "key": r["key"]})
    for version in write_events:
        if version not in fact_versions:
            problemas.append({"tipo": "evento_sin_fact", "version": version})

    # ── I5/I6: nonce <-> cadena (ambas direcciones + metadata) ────────────
    # H-002: además de la correspondencia de IDs, se reconcilia tool_id/hash_accion: reescribir
    # la metadata del nonce en `nonces_consumidos` rompe la trazabilidad/integridad del consumo.
    chain_nonces = {}
    for r in conn.execute("SELECT payload FROM facts_log WHERE op IN ('consumir_autorizacion','nonce')"):
        try:
            pl = json.loads(r["payload"])
        except Exception:
            problemas.append({"tipo": "payload_invalido", "contexto": "chain_nonces"})
            continue
        n = pl.get("nonce")
        if n:
            chain_nonces[n] = (pl.get("tool_id"), pl.get("hash_accion"))
    nonce_rows = {r["nonce"]: (r["tool_id"], r["hash_accion"])
                  for r in conn.execute("SELECT nonce, tool_id, hash_accion FROM nonces_consumidos")}
    for n in chain_nonces.keys() - nonce_rows.keys():
        problemas.append({"tipo": "nonce_sin_registro", "nonce": n})
    for n in nonce_rows.keys() - chain_nonces.keys():
        problemas.append({"tipo": "nonce_huerfano", "nonce": n})
    for n, (tool_id, action_hash) in nonce_rows.items():
        c_tool, c_hash = chain_nonces.get(n, (None, None))
        if n in chain_nonces and (c_tool != tool_id or c_hash != action_hash):
            problemas.append({"tipo": "nonce_meta_divergente", "nonce": n,
                              "tool_id_registro": tool_id, "tool_id_cadena": c_tool,
                              "hash_accion_registro": action_hash, "hash_accion_cadena": c_hash})

    # ── I9: scope privado bien formado ────────────────────────────────────
    for r in conn.execute("SELECT key FROM facts WHERE substr(key,1,2)='u:'"):
        k = r["key"]
        partes = k.split(":", 2)
        dueno = partes[1] if len(partes) >= 2 else None
        ok = (len(partes) == 3 and dueno
              and (_RE_DUENO.match(dueno) or re.fullmatch(r"~[0-9a-f]{24}", dueno)))
        if not ok:
            problemas.append({"tipo": "scope_clave_invalida", "key": k, "dueño": dueno})

    # ── I10: identidad de claim = (key, autor); <=1 activo por identidad ──
    for r in conn.execute(
        "SELECT key, json_extract(meta,'$.usuario') AS autor, COUNT(*) AS n FROM facts "
        "WHERE stale=0 AND verified=0 AND authority=0 AND fuente LIKE 'chat:%' "
        "GROUP BY key, json_extract(meta,'$.usuario') HAVING COUNT(*) > 1"
    ):
        problemas.append({"tipo": "claim_duplicado", "key": r["key"], "autor": r["autor"], "n": r["n"]})

    # ── Ancla externa (chain + firma del head) — independiente del monitor ──
    anchor_probs, garantia = _audit_anchor(conn, anchor_path, seq_total=seq_total)
    problemas.extend(anchor_probs)

    conn.close()
    return {"ok": len(problemas) == 0, "problemas": problemas,
            "seq_total": seq_total, "head_hash": head,
            "tamper_evident": garantia != "consistencia_interna", "garantia": garantia}


def main(argv):
    if not argv:
        print("usage: python3 hcma_audit.py <store.db> [--json] [--garantia] [--anchor <path>]", file=sys.stderr)
        return 2
    path = argv[0]
    anchor_path = None
    if "--anchor" in argv[1:]:
        i = argv.index("--anchor")
        if i + 1 >= len(argv):
            print("missing value for --anchor", file=sys.stderr)
            return 2
        anchor_path = argv[i + 1]
    try:
        r = audit(path, anchor_path=anchor_path)
    except sqlite3.Error as e:
        print(f"❌ audit failed (open/read): {e}", file=sys.stderr)
        return 2
    if "--garantia" in argv[1:]:
        # (#188) solo el nivel de tamper-evidence (consistencia_interna/ancla_sin_firma/ancla_firmada)
        # para que el health-check exija 'ancla_firmada' sin parsear JSON.
        print(r["garantia"])
        return 0
    if "--json" in argv[1:]:
        print(json.dumps(r, ensure_ascii=False, sort_keys=True))
    else:
        print(f"seq_total={r['seq_total']}  head_hash={r['head_hash'][:16]}…")
        if r["ok"]:
            # La garantía real depende del ancla: sin ancla es SOLO consistencia interna (una
            # reescritura coherente + recomputo pasaría); no afirmar "ancla firmada" sin ancla.
            print(f"✅ AUDIT OK — cadena íntegra + invariantes (I1/I3/I4/I5/I6/I7/I9/I10/I11 + verifier) · "
                  f"garantía={r['garantia']}")
        else:
            for p in r["problemas"]:
                print(f"  ❌ {p}")
    return 0 if r["ok"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
