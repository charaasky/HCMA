# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tamper-evident hash-chain replay (`verify`), temporal projection, and signed external anchor.

Mixin for HCMAMemorySQLite checking invariants I1, I3, I4, I6, I7, I9, I10 and external anchor
binding (`_anchor`, `_anchor_status`).
"""
import hashlib
import json
import os
import re

from ._sqlite_helpers import (
    _RE_DUENO,
    PAYLOAD_VER,
    _dec,
)


class _SQLiteVerifyMixin:
    # ── Chain integrity (payload marker + verify) ─────────────────────────────
    def mark_payload_version(self):
        """Emit a payload-version cutover marker once in the hash chain (op=payload_ver, pv=N). After the marker, writes must use the versioned payload; verify() detects downgrades. Idempotent via hcma_meta."""
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k='payload_ver_marked'").fetchone():
            return
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            self._append_log("payload_ver", "", -1, {"pv": PAYLOAD_VER, "op": "payload_ver"})
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('payload_ver_marked',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(PAYLOAD_VER),))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise

    def _drop_appendonly_triggers(self):
        """Simula un atacante con escritura que elimina la defensa append-only (los triggers de
        facts_log) para poder reescribir la historia. Solo para tests/auditoría: la frontera real
        contra la reescritura es el ancla externa firmada, no estos triggers (defensa en profundidad).
        """
        self.conn.executescript(
            "DROP TRIGGER IF EXISTS facts_log_no_update;"
            "DROP TRIGGER IF EXISTS facts_log_no_delete;")

    def verify(self, full=True):
        """Pure read: replay the hash chain and reconcile facts_log with facts. Diagnose broken links, an out-of-sync last_log_hash, payload downgrade, missing write events or facts, and divergent payloads. Return a diagnostic dictionary.

        `full=True` (default) re-verifica la cadena COMPLETA: detecta manipulación del PREFIJO (un
        enlace roto en cualquier punto), no solo de la cola. `full=False` (incremental) confía el
        prefijo congelado por la FIRMA del ancla y re-verifica SOLO la cola (rendimiento); NO
        cubre un prefijo adulterado si el atacante rehace hechos+payload de forma coherente. El
        incremental es SOLO para el chequeo por-operación del monitor; el público y /api/integrity
        usan el default full=True."""
        problemas = []
        c = self.conn
        # Consistent WAL snapshot: without a transaction, reads across facts_log, hcma_meta
        # and facts could straddle a concurrent write and falsely report a broken chain or
        # missing facts/events.
        c.execute("BEGIN")
        # Ancla externa: se resuelve UNA vez (sirve para el checkpoint firmado del replay incremental
        # y para el chequeo de integridad/ancla al final).
        anchor = self._anchor_status()
        # 1) Replay the hash chain (incremental: desde el checkpoint firmado si es confiable).
        checkpoint_seq = None
        checkpoint_head = ""
        if (not full and anchor and not anchor.get("error")
                and anchor.get("firma_valida") and not anchor.get("firma_desvinculada")
                and anchor.get("firma_seq") is not None):
            checkpoint_seq = int(anchor["firma_seq"])
            checkpoint_head = anchor["firma_head"]
        if checkpoint_seq is not None:
            # Confiar el prefijo SOLO si el head del store en el seq firmado coincide con el ancla.
            row = c.execute("SELECT hash FROM facts_log WHERE seq=?", (checkpoint_seq,)).fetchone()
            if row is not None and row["hash"] == checkpoint_head:
                prev_h = checkpoint_head
                seq_total = checkpoint_seq
                rows = c.execute("SELECT seq, payload, hash FROM facts_log WHERE seq > ? ORDER BY seq",
                                 (checkpoint_seq,)).fetchall()
            else:
                checkpoint_seq = None  # prefijo divergido del ancla: replay completo
        if checkpoint_seq is None:
            prev_h = ""
            seq_total = 0
            rows = c.execute("SELECT seq, payload, hash FROM facts_log ORDER BY seq").fetchall()
        head = checkpoint_head
        rota = False
        for r in rows:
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
            h = hashlib.sha256((prev_h + "|" + str(raw_pl)).encode()).hexdigest()
            if not rota and h != r["hash"]:
                problemas.append({"tipo": "cadena_rota", "seq": r["seq"]})
                rota = True
            prev_h = r["hash"]
            head = r["hash"]
        meta = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
        if meta is None or meta[0] != head:
            problemas.append({"tipo": "last_log_hash_desincronizado",
                              "esperado": head, "actual": meta[0] if meta else None})
        # 2) Detect payload downgrade after the cutover marker.
        mark = c.execute("SELECT MIN(seq) FROM facts_log WHERE op='payload_ver'").fetchone()[0]
        if mark:
            for r in c.execute("SELECT seq, payload FROM facts_log WHERE op='write' AND seq>?",
                               (mark,)).fetchall():
                try:
                    pl = json.loads(r["payload"])
                except Exception:
                    problemas.append({"tipo": "payload_invalido", "seq": r["seq"]})
                    continue
                if pl.get("pv") != PAYLOAD_VER:
                    problemas.append({"tipo": "downgrade_payload", "seq": r["seq"],
                                      "pv": pl.get("pv")})
        # 3) reconciliar facts ↔ eventos write (set-based: una sola carga de cada lado, no N+1)
        write_events = {}
        for r in c.execute("SELECT seq, version, payload FROM facts_log "
                           "WHERE op='write' AND version>0").fetchall():
            write_events[r["version"]] = (r["seq"], r["payload"])
        fact_versions = set()
        for r in c.execute("SELECT version, key, value, fuente, verified, meta FROM facts").fetchall():
            fact_versions.add(r["version"])
            ev = write_events.get(r["version"])
            if ev is None:
                problemas.append({"tipo": "fact_sin_evento", "version": r["version"],
                                  "key": r["key"]})
                continue
            try:
                pl = json.loads(ev[1])
            except Exception:
                problemas.append({"tipo": "payload_invalido", "version": r["version"]})
                continue
            try:
                val_dec = _dec(r["value"])
                meta_dec = _dec(r["meta"])
            except Exception:
                problemas.append({"tipo": "fact_value_invalido", "version": r["version"]})
                continue
            # Reconciliamos los campos INMUTABLES contra el write-event. authority y stale mutan
            # (supersede/invalidate) sin evento propio => NO se reconcilian (darían falsos positivos).
            # Los campos nuevos (f/ver/meta) solo existen en payload v2 (pv==PAYLOAD_VER); en eventos
            # legacy pv<2 no se comparan (no estaban en el payload).
            divergente = (pl.get("k") != r["key"] or
                          json.dumps(pl.get("val"), sort_keys=True, ensure_ascii=False) !=
                          json.dumps(val_dec, sort_keys=True, ensure_ascii=False))
            if pl.get("pv") == PAYLOAD_VER:
                divergente = (divergente or
                              pl.get("f") != r["fuente"] or
                              bool(pl.get("ver")) != bool(r["verified"]) or
                              json.dumps(pl.get("meta") or {}, sort_keys=True, ensure_ascii=False) !=
                              json.dumps(meta_dec, sort_keys=True, ensure_ascii=False))
            if divergente:
                problemas.append({"tipo": "fact_payload_divergente",
                                  "version": r["version"], "key": r["key"]})
        for version, (seq, _payload) in write_events.items():
            if version not in fact_versions:
                problemas.append({"tipo": "evento_sin_fact", "seq": seq, "version": version})
        # 4) (finding 11 + A2 + H-002) reconcile nonces_consumidos against the append-only chain
        # BOTH WAYS and by METADATA:
        #   - event without row  => someone deleted the row to re-enable a replay (tampering).
        #   - row without event  => someone inserted a spurious nonce (would deny a legit auth).
        #   - tool_id/hash_accion divergen => someone rewrote the nonce metadata in place (H-002):
        #     pérdida de integridad/trazabilidad del consumo aunque por sí solo no re-abra el gate.
        nonces_in_chain = {}
        for r in c.execute("SELECT payload FROM facts_log WHERE op IN ('consumir_autorizacion','nonce')").fetchall():
            try:
                pl = json.loads(r["payload"])
            except Exception:
                continue
            nonce = pl.get("nonce")
            if nonce:
                # última ocurrencia gana (un nonce debería aparecer una sola vez; duplicados ya
                # se detectan por el otro sentido como huerfano/sin_registro).
                nonces_in_chain[nonce] = (pl.get("tool_id"), pl.get("hash_accion"))
        nonce_rows = {r["nonce"]: (r["tool_id"], r["hash_accion"])
                      for r in c.execute("SELECT nonce, tool_id, hash_accion FROM nonces_consumidos").fetchall()}
        for nonce in nonces_in_chain:
            if nonce not in nonce_rows:
                problemas.append({"tipo": "nonce_sin_registro", "nonce": nonce})
        for nonce, (tool_id, action_hash) in nonce_rows.items():
            if nonce not in nonces_in_chain:
                problemas.append({"tipo": "nonce_huerfano", "nonce": nonce})
            else:
                c_tool, c_hash = nonces_in_chain[nonce]
                if c_tool != tool_id or c_hash != action_hash:
                    problemas.append({"tipo": "nonce_meta_divergente", "nonce": nonce,
                                      "tool_id_registro": tool_id, "tool_id_cadena": c_tool,
                                      "hash_accion_registro": action_hash, "hash_accion_cadena": c_hash})
        # 5) I10 (claim identity): a lo sumo UN claim activo (stale=0) por identidad (key, autor)
        # en chat:*. La identidad de un claim es (key, meta.usuario); write() stalea el claim previo
        # del MISMO autor antes de insertar el nuevo (dedup por identidad), así que dos claims
        # activos de la misma identidad indican un piso/tamper (alguien re-activó un claim staleado
        # o esquivó el dedup). Cross-author NO es duplicado: cada autor tiene su identidad y su
        # propio claim activo sobre la misma key.
        for r in c.execute(
            "SELECT key, json_extract(meta,'$.usuario') AS autor, COUNT(*) AS n_activos "
            "FROM facts WHERE stale=0 AND verified=0 AND authority=0 AND fuente LIKE 'chat:%' "
            "GROUP BY key, json_extract(meta,'$.usuario') HAVING COUNT(*) > 1").fetchall():
            problemas.append({"tipo": "claim_duplicado", "key": r["key"],
                              "autor": r["autor"], "n_activos": r["n_activos"]})
        # 6) I9 (scope/IFC): toda key privada debe ser `u:<dueño_válido>:<key>`. El dueño va EN la
        # key y _scope_sql particiona por el prefijo `u:<dueno_id(usuario)>:`; un dueño que no es
        # salida de dueno_id (raw con mayúsculas/espacios/unicode, o malformado/vacío) nunca matchea
        # a su usuario => fuga de scope: el hecho queda mal atribuido / invisible al dueño real.
        for r in c.execute("SELECT key FROM facts WHERE substr(key,1,2)='u:'").fetchall():
            k = r["key"]
            partes = k.split(":", 2)
            dueno = partes[1] if len(partes) >= 2 else None
            valido = (len(partes) == 3 and dueno
                      and (bool(_RE_DUENO.match(dueno)) or bool(re.fullmatch(r"~[0-9a-f]{24}", dueno))))
            if not valido:
                problemas.append({"tipo": "scope_clave_invalida", "key": k, "dueño": dueno})
        # 7) I1 (authority, mutable): el fact canónico (authority=1) debe ser el MÁXIMO entre
        # verified=1 y stale=0 de su key. Un demote del canónico (authority=0) SIN supersede lo
        # oculta de current() y deja el "max verified&stale=0" sin authority=1. El CHECK ya exige
        # authority=1 => verified=1 ∧ stale=0, y ux_auth exige ≤1 authority por key; esto cubre el
        # caso restante (el canónico quedó demoted). NO se reconcilia authority contra el write-event
        # porque el supersede lo demotea legítimamente sin evento propio.
        for r in c.execute(
            "SELECT f.key, f.version FROM facts f "
            "JOIN (SELECT key, MAX(version) AS mv FROM facts "
            "      WHERE verified=1 AND stale=0 GROUP BY key) m "
            "  ON f.key=m.key AND f.version=m.mv "
            "WHERE f.authority != 1").fetchall():
            problemas.append({"tipo": "canonico_sin_autoridad", "key": r["key"],
                              "version": r["version"]})
        if anchor:
            # (hallazgo 18) cualquier ancla inválida/inaccesible/inconsistente => FAIL. verify() NO
            # debe devolver ok=True con un ancla corrupta o desvinculada del store.
            if anchor.get("error"):
                problemas.append({"tipo": "ancla_inaccesible", "detalle": anchor.get("error")})
            if anchor.get("integra") is False:
                problemas.append({"tipo": "ancla_manipulada",
                                  "detalle": "la cadena del ancla no coincide con su .head"})
            if anchor.get("truncada"):
                problemas.append({"tipo": "ancla_truncada",
                                  "ancla_seq": anchor.get("ancla_seq"),
                                  "store_seq": anchor.get("store_seq")})
            if anchor.get("desvinculada"):
                problemas.append({"tipo": "ancla_desvinculada",
                                  "ancla_seq": anchor.get("ancla_seq"),
                                  "ancla_head": anchor.get("ancla_head"),
                                  "store_head_at_anchor": anchor.get("store_head_at_anchor")})
            # H1: con clave pública configurada, la firma del head es OBLIGATORIA. Un ancla sin
            # firmar (o con firma inválida/ausente) no demuestra integridad: fallar cerrado.
            if anchor.get("firma_esperada") and not anchor.get("firma_presente"):
                problemas.append({"tipo": "ancla_firma_ausente",
                                  "detalle": "public key configured but head signature missing"})
            if anchor.get("firma_presente") and not anchor.get("firma_valida"):
                problemas.append({"tipo": "ancla_firma_invalida",
                                  "detalle": anchor.get("firma_error")})
            if anchor.get("firma_desvinculada"):
                problemas.append({"tipo": "ancla_firma_desvinculada",
                                  "firma_seq": anchor.get("firma_seq"),
                                  "firma_head": anchor.get("firma_head")})
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
        # Garantía de tamper-evidence (auditoría: verify() sin ancla NO debe presentarse como
        # tamper-evident; una reescritura coherente + recomputo pasa). Tres niveles crecientes:
        #   consistencia_interna — sin ancla (o ancla ilegible/rota/desvinculada): solo coherencia
        #       interna; un escritor del store puede recomputar toda la cadena sin ser detectado.
        #   ancla_sin_firma     — ancla externa presente, íntegra y vinculada, pero sin firmar:
        #       detecta un escritor del store (truncado/divergencia), NO un escritor store+ancla.
        #   ancla_firmada       — head firmado (clave offline) presente, válido y vinculado:
        #       detecta incluso un escritor store+ancla (no puede forjar la firma).
        garantia = "consistencia_interna"
        if (anchor is not None and not anchor.get("error")
                and anchor.get("integra") is not False
                and not anchor.get("desvinculada")
                and not anchor.get("truncada")):
            if (anchor.get("firma_presente") and anchor.get("firma_valida")
                    and not anchor.get("firma_desvinculada")):
                # La firma es un checkpoint PERIÓDICO: cubre SOLO hasta firma_seq. Si hay cola sin
                # firmar (seq_total > firma_seq), 'ancla_firmada' se degrada a 'ancla_sin_firma': la
                # cola NO está protegida por la firma (un escritor store+ancla puede reescribirla y
                # recomputar sin ser detectado por la firma, solo por el ancla sin firmar).
                signature_seq = anchor.get("firma_seq")
                if signature_seq is not None and seq_total > int(signature_seq):
                    garantia = "ancla_sin_firma"
                else:
                    garantia = "ancla_firmada"
            else:
                garantia = "ancla_sin_firma"
        tamper_evident = garantia != "consistencia_interna"
        # `tamper_evident` describe la CAPACIDAD de esta verificación (hay ancla externa, por lo
        # que una manipulación sería detectada), NO el resultado: puede ser True con ok=False (el
        # store está roto Y la verificación lo detectó). `ok` es la integridad; `tamper_evident`
        # es la capacidad de evidencia.
        return {"ok": len(problemas) == 0, "problemas": problemas,
                "seq_total": seq_total, "head_hash": head, "ancla": anchor,
                "tamper_evident": tamper_evident, "garantia": garantia,
                "firma_seq": (anchor or {}).get("firma_seq"),
                "cola_sin_firmar": bool(
                    (anchor or {}).get("firma_seq") is not None
                    and seq_total > int((anchor or {}).get("firma_seq")))}

    def state_as_of(self, seq):
        """Reconstruye el estado canónico al log-seq `seq` (transaction time, append-only).

        Replay de los eventos `write` (última versión por key gana), `delete` y `retirar` (retiran la
        key). Devuelve {key: {key, value, version, ts, verified, authority}} de los hechos vigentes en
        ese punto. Read-only, O(seq), tamper-evident (replaya el log hash-chained, no el estado
        actual): reescribir la historia exigiría romper la cadena de hash (detectado por verify()).

        La invalidación por lineage (`op=stale` multi-versión, `_invalidate_descendants`) queda FUERA
        de este as-of simple: afecta versiones por lineage, no una key única. Para el caso principal
        (versionado/supersede + delete/retract) el replay es exacto.
        """
        state = {}
        retired = set()
        for r in self.conn.execute(
            "SELECT seq, op, key, version, ts, payload FROM facts_log "
            "WHERE seq<=? ORDER BY seq", (seq,)):
            op = r["op"]
            if op == "write" and r["version"] > 0:
                try:
                    pl = json.loads(r["payload"])
                except Exception:
                    continue
                state[r["key"]] = {
                    "key": r["key"], "value": pl.get("val"), "version": r["version"],
                    "ts": r["ts"], "verified": bool(pl.get("ver")),
                    "authority": bool(pl.get("auth")),
                }
                retired.discard(r["key"])
            elif op in ("delete", "retirar"):
                retired.add(r["key"])
        return {k: v for k, v in state.items() if k not in retired}

    # ── ancla externa (P0 A1) ──────────────────────────────────────────────────
    def _anchor(self):
        """Publish (seq, head_hash) to the external anchor if configured. Best effort: report an unwritable anchor to stderr without breaking the main operation."""
        if not self.anchor_path:
            return False
        try:
            from .public_anchor import PublicAnchor
            seq = self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            head = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head = head[0] if head else ""
            PublicAnchor(self.anchor_path).anchor(seq, head)
            return True
        except Exception as e:
            import sys
            print(f"⚠️ external anchor was not written ({self.anchor_path}): {e}", file=sys.stderr)
            return False

    def _anchor_status(self):
        """Return the external anchor status relative to the store, or None if no anchor is configured."""
        if not self.anchor_path:
            return None
        try:
            from .public_anchor import PublicAnchor
            a = PublicAnchor(self.anchor_path)
            _inputs, integra = a.read()
            last = _inputs[-1] if _inputs else None
            seq_max = self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            head = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head = head[0] if head else ""
            anchor_seq = last.get("seq") if last else None
            anchor_head = last.get("head_hash") if last else None
            # H-003: vincular la cadena local a la referencia externa. Si el store alcanza (o
            # supera) el seq anclado, el hash del store EN ESE seq debe coincidir con el ancla.
            store_head_at_anchor = None
            if anchor_seq is not None:
                row = self.conn.execute(
                    "SELECT hash FROM facts_log WHERE seq=?", (int(anchor_seq),)).fetchone()
                store_head_at_anchor = row[0] if row else None
            desvinculada = bool(anchor_head is not None and store_head_at_anchor is not None
                                and store_head_at_anchor != anchor_head)
            signature = a.signed_head()
            signature_seq = signature.get("seq")
            signature_head = signature.get("head_hash")
            detached_signature = False
            if signature.get("esperado") and signature.get("presente") and signature.get("valida"):
                if signature_seq is not None:
                    row = self.conn.execute(
                        "SELECT hash FROM facts_log WHERE seq=?", (int(signature_seq),)).fetchone()
                    store_head_at_signature = row[0] if row else None
                    detached_signature = bool(store_head_at_signature is None
                                              or store_head_at_signature != signature_head)
            return {"integra": integra, "ancla_seq": anchor_seq, "ancla_head": anchor_head,
                    "store_seq": seq_max, "store_head": head,
                    "store_head_at_anchor": store_head_at_anchor,
                    "truncada": bool(last and seq_max < int(last.get("seq", 0))),
                    "desvinculada": desvinculada,
                    "firma_esperada": signature.get("esperado"),
                    "firma_presente": signature.get("presente"),
                    "firma_valida": signature.get("valida"),
                    "firma_seq": signature_seq,
                    "firma_head": signature_head,
                    "firma_error": signature.get("error"),
                    "firma_desvinculada": detached_signature}
        except Exception as e:
            return {"error": str(e)}

    def _snapshot_anchor_watermark(self):
        """Capture verified byte-offset watermark of the external anchor file, if intact."""
        if not self.anchor_path or not os.path.exists(self.anchor_path):
            return None
        try:
            from .public_anchor import PublicAnchor
            st = os.stat(self.anchor_path)
            a = PublicAnchor(self.anchor_path)
            inputs, integra = a.read()
            if not integra:
                return None
            last = inputs[-1] if inputs else None
            last_hash = last.get("hash", "") if last else ""
            return {
                "path": self.anchor_path,
                "ino": st.st_ino,
                "offset": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "last_line_hash": last_hash,
                "last_entry": last,
            }
        except OSError:
            return None

    def _anchor_status_incremental(self, anchor_wm):
        """O(delta) external anchor check using byte-offset watermark; falls back on drift."""
        if not self.anchor_path:
            return None, None
        if (not isinstance(anchor_wm, dict)
                or anchor_wm.get("path") != self.anchor_path
                or not os.path.exists(self.anchor_path)):
            st = self._anchor_status()
            ok = (st is not None and not st.get("error") and st.get("integra") is not False
                  and not st.get("desvinculada") and not st.get("truncada"))
            return st, (self._snapshot_anchor_watermark() if ok else None)
        try:
            from .public_anchor import PublicAnchor, _hash_line
            st_file = os.stat(self.anchor_path)
            old_off = anchor_wm.get("offset", 0)
            if (st_file.st_ino != anchor_wm.get("ino")
                    or st_file.st_size < old_off
                    or (st_file.st_size == old_off
                        and st_file.st_mtime_ns != anchor_wm.get("mtime_ns"))):
                return self._anchor_status(), None
            a = PublicAnchor(self.anchor_path)
            prev = anchor_wm.get("last_line_hash", "")
            last = anchor_wm.get("last_entry")
            with open(self.anchor_path, "r", encoding="utf-8") as f:
                f.seek(old_off)
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    e = json.loads(line)
                    body = {k: v for k, v in e.items() if k not in ("hash", "prev")}
                    payload = json.dumps(body, sort_keys=True, ensure_ascii=False)
                    if e.get("hash") != _hash_line(prev, payload) or e.get("prev") != prev:
                        return self._anchor_status(), None
                    prev = e.get("hash", "")
                    last = e
                new_offset = f.tell()
            head_disk = a._latest_hash()
            if last and head_disk != prev:
                return self._anchor_status(), None
            seq_max = self.conn.execute("SELECT COALESCE(MAX(seq),0) FROM facts_log").fetchone()[0]
            hrow = self.conn.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            head = hrow[0] if hrow else ""
            anchor_seq = last.get("seq") if last else None
            anchor_head = last.get("head_hash") if last else None
            store_head_at_anchor = None
            if anchor_seq is not None:
                row = self.conn.execute(
                    "SELECT hash FROM facts_log WHERE seq=?", (int(anchor_seq),)).fetchone()
                store_head_at_anchor = row[0] if row else None
            desvinculada = bool(anchor_head is not None and store_head_at_anchor is not None
                                and store_head_at_anchor != anchor_head)
            signature = a.signed_head()
            signature_seq = signature.get("seq")
            signature_head = signature.get("head_hash")
            detached_signature = False
            if signature.get("esperado") and signature.get("presente") and signature.get("valida"):
                if signature_seq is not None:
                    row = self.conn.execute(
                        "SELECT hash FROM facts_log WHERE seq=?", (int(signature_seq),)).fetchone()
                    store_head_at_sig = row[0] if row else None
                    detached_signature = bool(store_head_at_sig is None
                                              or store_head_at_sig != signature_head)
            status = {
                "integra": True, "ancla_seq": anchor_seq, "ancla_head": anchor_head,
                "store_seq": seq_max, "store_head": head,
                "store_head_at_anchor": store_head_at_anchor,
                "truncada": bool(last and seq_max < int(last.get("seq", 0))),
                "desvinculada": desvinculada,
                "firma_esperada": signature.get("esperado"),
                "firma_presente": signature.get("presente"),
                "firma_valida": signature.get("valida"),
                "firma_seq": signature_seq,
                "firma_head": signature_head,
                "firma_error": signature.get("error"),
                "firma_desvinculada": detached_signature,
            }
            next_awm = {
                "path": self.anchor_path,
                "ino": st_file.st_ino,
                "offset": new_offset,
                "mtime_ns": st_file.st_mtime_ns,
                "last_line_hash": prev,
                "last_entry": last,
            }
            return status, next_awm
        except Exception:
            return self._anchor_status(), None

    def _snapshot_verify_watermark(self, expected_head):
        """Capture consistent O(1) verification watermark after a clean full verify()."""
        c = self.conn
        c.execute("BEGIN")
        try:
            meta = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
            cur_head = meta[0] if meta else ""
            if cur_head != expected_head:
                return None
            n_log, max_seq = c.execute(
                "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM facts_log").fetchone()
            n_facts, max_ver = c.execute(
                "SELECT COUNT(*), COALESCE(MAX(version), 0) FROM facts").fetchone()
            n_nonces = c.execute("SELECT COUNT(*) FROM nonces_consumidos").fetchone()[0]
            pv_mark = c.execute(
                "SELECT MIN(seq) FROM facts_log WHERE op='payload_ver'").fetchone()[0]
            return {
                "last_seq": int(max_seq),
                "last_hash": cur_head,
                "n_log": int(n_log),
                "max_version": int(max_ver),
                "n_facts": int(n_facts),
                "n_nonces": int(n_nonces),
                "pv_mark": int(pv_mark) if pv_mark is not None else None,
                "anchor_wm": self._snapshot_anchor_watermark(),
            }
        finally:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass

    def verify_incremental(self, watermark=None, force_full=False):
        """O(delta) incremental chain + fact/nonce/anchor verification from a verified watermark.

        Returns `(verify_result_dict, next_watermark_or_None)`. On cold start, `force_full=True`,
        or ANY structural/count/hash/invariant anomaly, automatically delegates to `verify(full=True)`
        and invalidates the watermark (`None`) so diagnostics match full replay 1:1.
        """
        if force_full or not isinstance(watermark, dict):
            res = self.verify(full=True)
            wm = self._snapshot_verify_watermark(res["head_hash"]) if res.get("ok") else None
            return res, wm

        c = self.conn
        c.execute("BEGIN")
        fallback = False
        try:
            n_log, max_seq = c.execute(
                "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM facts_log").fetchone()
            last_seq = watermark.get("last_seq", 0)
            if max_seq < last_seq or n_log < watermark.get("n_log", 0):
                fallback = True
            elif last_seq > 0:
                arow = c.execute("SELECT hash FROM facts_log WHERE seq=?", (last_seq,)).fetchone()
                if arow is None or arow["hash"] != watermark.get("last_hash", ""):
                    fallback = True

            rows = []
            if not fallback:
                rows = c.execute(
                    "SELECT seq, op, key, version, payload, hash FROM facts_log "
                    "WHERE seq > ? ORDER BY seq", (last_seq,)).fetchall()
                if watermark.get("n_log", 0) + len(rows) != n_log:
                    fallback = True

            prev_h = watermark.get("last_hash", "")
            head = prev_h
            pv_mark = watermark.get("pv_mark")
            new_writes = {}
            new_nonces = {}
            n_nonce_events = 0
            touched_keys = set()
            saw_stale_op = False

            if not fallback:
                for r in rows:
                    raw_pl = r["payload"]
                    if not isinstance(raw_pl, str) or not raw_pl.lstrip().startswith("{"):
                        fallback = True
                        break
                    try:
                        pl = json.loads(raw_pl)
                    except Exception:
                        fallback = True
                        break
                    if not isinstance(pl, dict):
                        fallback = True
                        break
                    h = hashlib.sha256((prev_h + "|" + str(raw_pl)).encode()).hexdigest()
                    if h != r["hash"]:
                        fallback = True
                        break
                    prev_h = h
                    head = h
                    op_name = r["op"]
                    if op_name == "payload_ver" and pv_mark is None:
                        pv_mark = int(r["seq"])
                    if op_name == "write":
                        if pv_mark is not None and r["seq"] > pv_mark and pl.get("pv") != PAYLOAD_VER:
                            fallback = True
                            break
                        if r["version"] > 0:
                            new_writes[r["version"]] = (r["seq"], pl)
                        if r["key"]:
                            touched_keys.add(r["key"])
                    elif op_name in ("delete", "retirar", "restore", "stale"):
                        if r["key"]:
                            touched_keys.add(r["key"])
                        if op_name == "stale":
                            saw_stale_op = True
                    elif op_name in ("consumir_autorizacion", "nonce") and pl.get("nonce"):
                        n_nonce_events += 1
                        new_nonces[pl["nonce"]] = (pl.get("tool_id"), pl.get("hash_accion"))

            if not fallback:
                meta = c.execute("SELECT v FROM hcma_meta WHERE k='last_log_hash'").fetchone()
                if meta is None or meta[0] != head:
                    fallback = True

            n_facts = 0
            max_ver = 0
            if not fallback:
                n_facts, max_ver = c.execute(
                    "SELECT COUNT(*), COALESCE(MAX(version), 0) FROM facts").fetchone()
                if n_facts != watermark.get("n_facts", 0) + len(new_writes):
                    fallback = True

            if not fallback and new_writes:
                new_fact_rows = c.execute(
                    "SELECT version, key, value, fuente, verified, meta FROM facts WHERE version > ?",
                    (watermark.get("max_version", 0),)).fetchall()
                if len(new_fact_rows) != len(new_writes):
                    fallback = True
                else:
                    for r in new_fact_rows:
                        ev = new_writes.get(r["version"])
                        if ev is None:
                            fallback = True
                            break
                        pl = ev[1]
                        try:
                            val_dec = _dec(r["value"])
                            meta_dec = _dec(r["meta"])
                        except Exception:
                            fallback = True
                            break
                        divergente = (
                            pl.get("k") != r["key"]
                            or json.dumps(pl.get("val"), sort_keys=True, ensure_ascii=False)
                            != json.dumps(val_dec, sort_keys=True, ensure_ascii=False)
                        )
                        if pl.get("pv") == PAYLOAD_VER:
                            divergente = (
                                divergente
                                or pl.get("f") != r["fuente"]
                                or bool(pl.get("ver")) != bool(r["verified"])
                                or json.dumps(pl.get("meta") or {}, sort_keys=True, ensure_ascii=False)
                                != json.dumps(meta_dec, sort_keys=True, ensure_ascii=False)
                            )
                        if divergente:
                            fallback = True
                            break
                        k = r["key"]
                        if k.startswith("u:"):
                            partes = k.split(":", 2)
                            dueno = partes[1] if len(partes) >= 2 else None
                            valido = (
                                len(partes) == 3 and dueno
                                and (bool(_RE_DUENO.match(dueno))
                                     or bool(re.fullmatch(r"~[0-9a-f]{24}", dueno)))
                            )
                            if not valido:
                                fallback = True
                                break

            if not fallback and touched_keys:
                for k in touched_keys:
                    dup = c.execute(
                        "SELECT 1 FROM facts WHERE key=? AND stale=0 AND verified=0 "
                        "AND authority=0 AND fuente LIKE 'chat:%' "
                        "GROUP BY json_extract(meta,'$.usuario') HAVING COUNT(*) > 1 LIMIT 1",
                        (k,)).fetchone()
                    if dup is not None:
                        fallback = True
                        break
                    top_v = c.execute(
                        "SELECT authority FROM facts WHERE key=? AND verified=1 AND stale=0 "
                        "ORDER BY version DESC LIMIT 1", (k,)).fetchone()
                    if top_v is not None and top_v["authority"] != 1:
                        fallback = True
                        break

            if not fallback and saw_stale_op:
                bad_i1 = c.execute(
                    "SELECT 1 FROM facts f "
                    "JOIN (SELECT key, MAX(version) AS mv FROM facts "
                    "      WHERE verified=1 AND stale=0 GROUP BY key) m "
                    "  ON f.key=m.key AND f.version=m.mv "
                    "WHERE f.authority != 1 LIMIT 1").fetchone()
                if bad_i1 is not None:
                    fallback = True

            n_nonces = 0
            if not fallback:
                n_nonces = c.execute("SELECT COUNT(*) FROM nonces_consumidos").fetchone()[0]
                if (n_nonce_events != len(new_nonces)
                        or n_nonces != watermark.get("n_nonces", 0) + len(new_nonces)):
                    fallback = True
                else:
                    for nonce, (c_tool, c_hash) in new_nonces.items():
                        nrow = c.execute(
                            "SELECT tool_id, hash_accion FROM nonces_consumidos WHERE nonce=?",
                            (nonce,)).fetchone()
                        if nrow is None or nrow["tool_id"] != c_tool or nrow["hash_accion"] != c_hash:
                            fallback = True
                            break

            anchor = None
            next_anchor_wm = None
            if not fallback:
                anchor, next_anchor_wm = self._anchor_status_incremental(watermark.get("anchor_wm"))
                if anchor:
                    if (anchor.get("error")
                            or anchor.get("integra") is False
                            or anchor.get("truncada")
                            or anchor.get("desvinculada")
                            or (anchor.get("firma_esperada") and not anchor.get("firma_presente"))
                            or (anchor.get("firma_presente") and not anchor.get("firma_valida"))
                            or anchor.get("firma_desvinculada")):
                        fallback = True
        finally:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass

        if fallback:
            return self.verify_incremental(None, force_full=True)

        seq_total = int(n_log)
        garantia = "consistencia_interna"
        if anchor is not None:
            if anchor.get("firma_presente") and anchor.get("firma_valida"):
                sig_seq = anchor.get("firma_seq")
                if sig_seq is not None and seq_total > int(sig_seq):
                    garantia = "ancla_sin_firma"
                else:
                    garantia = "ancla_firmada"
            else:
                garantia = "ancla_sin_firma"
        res = {
            "ok": True,
            "problemas": [],
            "seq_total": seq_total,
            "head_hash": head,
            "ancla": anchor,
            "tamper_evident": garantia != "consistencia_interna",
            "garantia": garantia,
            "firma_seq": (anchor or {}).get("firma_seq"),
            "cola_sin_firmar": bool(
                (anchor or {}).get("firma_seq") is not None
                and seq_total > int((anchor or {}).get("firma_seq"))),
        }
        next_wm = {
            "last_seq": int(max_seq),
            "last_hash": head,
            "n_log": int(n_log),
            "max_version": int(max_ver),
            "n_facts": int(n_facts),
            "n_nonces": int(n_nonces),
            "pv_mark": pv_mark,
            "anchor_wm": next_anchor_wm,
        }
        return res, next_wm


