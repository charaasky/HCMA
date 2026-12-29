# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""SQLite DDL schema, defense-in-depth triggers (I1, I4, I11) and FTS5/counter backfills.

Mixin for HCMAMemorySQLite (`_create_schema`), isolated so an auditor can inspect every SQL
constraint (`CHECK`, `ux_auth`, append-only `facts_log`, source-gating triggers) in one place.
"""


class _SQLiteSchemaMixin:
    def _create_schema(self):
        c = self.conn
        c.executescript("""
        CREATE TABLE IF NOT EXISTS facts (
            version      INTEGER PRIMARY KEY,
            key          TEXT NOT NULL,
            value        TEXT NOT NULL CHECK(json_valid(value)),
            unit         TEXT NOT NULL DEFAULT '',
            verified     INTEGER NOT NULL CHECK(verified IN (0,1)),
            authority    INTEGER NOT NULL CHECK(authority IN (0,1)),
            stale        INTEGER NOT NULL DEFAULT 0 CHECK(stale IN (0,1)),
            fuente       TEXT NOT NULL DEFAULT 'base',
            meta         TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(meta)),
            derived_from TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(derived_from)),
            CHECK (authority=0 OR (verified=1 AND stale=0))
        );
        CREATE INDEX IF NOT EXISTS ix_facts_key ON facts(key, version);
        CREATE UNIQUE INDEX IF NOT EXISTS ux_auth ON facts(key) WHERE authority=1;
        -- (#185) índices para `pending_unverified` (WHERE verified=0 OR stale=1): permiten la
        -- OR-optimization del planificador (dos index-scan en vez de un full-table scan).
        CREATE INDEX IF NOT EXISTS ix_facts_stale ON facts(stale);
        CREATE INDEX IF NOT EXISTS ix_facts_verified ON facts(verified);
        -- (#185) contadores incrementales mantenidos por triggers del MONITOR (single writer).
        -- El dashboard (read-only) los LEE en O(1) para _memory_stats, sin re-escanear facts ni
        -- facts_log. Una sola fila (id=1).
        CREATE TABLE IF NOT EXISTS facts_counters (
            id          INTEGER PRIMARY KEY CHECK(id = 1),
            n_facts     INTEGER NOT NULL DEFAULT 0,
            n_authority INTEGER NOT NULL DEFAULT 0,
            n_stale     INTEGER NOT NULL DEFAULT 0,
            n_verified  INTEGER NOT NULL DEFAULT 0,
            n_log       INTEGER NOT NULL DEFAULT 0
        );
        CREATE TABLE IF NOT EXISTS lineage (
            child_version INTEGER NOT NULL REFERENCES facts(version),
            dep_key       TEXT NOT NULL,
            dep_version   INTEGER NOT NULL,
            PRIMARY KEY (child_version, dep_key)
        );
        CREATE INDEX IF NOT EXISTS ix_lineage_dep ON lineage(dep_version);
        CREATE TABLE IF NOT EXISTS hcma_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
        -- NONCES CONSUMIDOS: registro de un solo uso, ÚNICO y MONOTÓNICO, FUERA del estado
        -- versionable (no es un `fact`). Cierra el replay por re-inserción (P0 de Fable): aunque
        -- un blob firmado reaparezca con usada=0 bajo otra key/restore/instancia, su nonce ya
        -- está acá y se rechaza.
        CREATE TABLE IF NOT EXISTS nonces_consumidos (
            nonce      TEXT PRIMARY KEY,
            seq        INTEGER NOT NULL,
            ts         TEXT NOT NULL,
            tool_id    TEXT NOT NULL,
            hash_accion TEXT NOT NULL
        );
        -- (perf) MAX(seq)+1 en consume_authorization_atomically era un full scan O(n) sin índice.
        CREATE INDEX IF NOT EXISTS ix_nonces_consumidos_seq ON nonces_consumidos(seq);
        CREATE TABLE IF NOT EXISTS facts_log (
            seq     INTEGER PRIMARY KEY AUTOINCREMENT,
            ts      TEXT NOT NULL,
            op      TEXT NOT NULL,
            key     TEXT NOT NULL,
            version INTEGER NOT NULL,
            payload TEXT NOT NULL,
            hash    TEXT NOT NULL
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts USING fts5(
            key, texto, tokenize='unicode61 remove_diacritics 2'
        );
        CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts_claimed USING fts5(
            key, texto, tokenize='unicode61 remove_diacritics 2'
        );
        -- Admin search index (right to be forgotten / SOC): covers ALL facts — authoritative,
        -- stale AND claims — because the admin must locate content to delete regardless of its
        -- authority/stale state. The recall indexes above are scoped (authority=1 / claimed), so a
        -- stale fact would be invisible to a "find everything" search. `texto` mirrors the legacy
        -- LIKE columns: key, raw value (JSON) and unit.
        CREATE VIRTUAL TABLE IF NOT EXISTS facts_fts_admin USING fts5(
            key, texto, tokenize='unicode61 remove_diacritics 2'
        );
        -- Subespacio de staging / switchboard de ingesta externa (mcp:* / consolidación offline):
        -- fuera de facts, FTS y facts_log hasta que promote_batch lo consolide en una tx atómica.
        CREATE TABLE IF NOT EXISTS staging_events (
            seq              INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id         TEXT NOT NULL UNIQUE,
            ts_enqueued      TEXT NOT NULL,
            key              TEXT NOT NULL,
            value            TEXT NOT NULL CHECK(json_valid(value)),
            unit             TEXT NOT NULL DEFAULT '',
            fuente           TEXT NOT NULL,
            epistemic_kind   TEXT NOT NULL DEFAULT 'contingent'
                             CHECK(epistemic_kind IN ('contingent', 'deducible')),
            meta             TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(meta)),
            derived_from     TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(derived_from)),
            session_id       TEXT,
            status           TEXT NOT NULL DEFAULT 'pending'
                             CHECK(status IN ('pending', 'promoted', 'rejected')),
            reject_reason    TEXT NOT NULL DEFAULT '',
            promoted_version INTEGER,
            receipt_hash     TEXT NOT NULL DEFAULT '',
            ts_resolved      TEXT NOT NULL DEFAULT ''
        );
        CREATE INDEX IF NOT EXISTS ix_staging_status_seq ON staging_events(status, seq);
        CREATE INDEX IF NOT EXISTS ix_staging_key ON staging_events(key);
        -- ── Carril determinista: whitelist gobernada de verificadores no-LLM ──
        -- Alta/edición/revocación SOLO por gobernanza (GOVERNANCE_OPS), nunca alcanzable desde
        -- AGENT_OPS (el agente solo propuesta_write). `config_hash` es el hash canónico de
        -- (verifier, pin, isolation, axioms), computado por el Monitor y re-verificable OFFLINE por
        -- hcma_audit.py. Un hecho consolidado con fuente `verifier:*` referencia ese hash en
        -- meta.verifier_config_hash (facts_verifier_bi lo exige no vacío).
        --
        -- Convivencia con la vía base (sin romper tests): `calculator`/`calculadora` siguen en
        -- TRUSTED_SOURCES (vía base, `escribir_calculo`). `verifier:*` es la vía del CARRIL
        -- determinista: NO está en TRUSTED_SOURCES y exige config + evidencia (derived_from /
        -- proof_digest). No es fuente no-confiable (chat/mcp/forecast/resp), así que I11 no la bloquea.
        CREATE TABLE IF NOT EXISTS verifier_config (
            verifier    TEXT PRIMARY KEY
                        CHECK(verifier IN ('verifier:calculator','verifier:lean','verifier:symbolic','verifier:cross_check')),
            pin         TEXT NOT NULL,
            isolation   TEXT NOT NULL CHECK(isolation IN ('microvm','gvisor','bwrap','reject')),
            axioms      TEXT NOT NULL DEFAULT '[]' CHECK(json_valid(axioms)),
            config_hash TEXT NOT NULL CHECK(config_hash != ''),
            status      TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
            updated_at  TEXT NOT NULL,
            updated_by  TEXT NOT NULL
        );
        -- Historial append-only de configs gobernadas (rotación no borra el hash viejo). Como
        -- verifier_config tiene PK = verifier, rotate_verifier SOBRESCRIBE config_hash; este log
        -- conserva cada hash que fue activo (register/rotate), para que hcma_audit.py re-valide
        -- hechos históricos consolidados con un hash ya rotado. Nunca se actualiza ni borra.
        CREATE TABLE IF NOT EXISTS verifier_config_log (
            seq         INTEGER PRIMARY KEY AUTOINCREMENT,
            verifier    TEXT NOT NULL,
            op          TEXT NOT NULL CHECK(op IN ('register','rotate','revoke')),
            config_hash TEXT NOT NULL,
            ts          TEXT NOT NULL,
            author      TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_verifier_config_log_verifier ON verifier_config_log(verifier);
        -- ── Carril 2: cuarentena + voto asimétrico (cross_check / fuentes preregistradas) ──
        -- Tabla de votos transient (fuera de facts_log): referencia el claim en staging_events; ON
        -- DELETE CASCADE limpia los votos al hacer GC del claim. PK(claim_hash, independence_class)
        -- impone anti-eco A NIVEL DB: una clase vota a lo sumo una vez por CONTENIDO (hash), aunque
        -- el mismo contenido se re-encole bajo otro staging_seq. WITHOUT ROWID (PK explícita).
        CREATE TABLE IF NOT EXISTS quarantine_votes (
            staging_seq        INTEGER NOT NULL REFERENCES staging_events(seq) ON DELETE CASCADE,
            claim_hash         TEXT NOT NULL,
            independence_class TEXT NOT NULL,
            vote               INTEGER NOT NULL CHECK(vote IN (1, -1)),
            ts                 TEXT NOT NULL,
            PRIMARY KEY (claim_hash, independence_class)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS ix_quarantine_votes_seq ON quarantine_votes(staging_seq);
        -- Tombstones de veto -1 por claim_hash (nunca por key global): persisten la evidencia del
        -- veto hasta `expires_at` (ventana fija 90d) o `epoch`, incluso después de que el claim se
        -- GC-ee de staging_events. Espejo de I13 (denylist): no re-aprende el contenido vetado.
        CREATE TABLE IF NOT EXISTS veto_tombstones (
            claim_hash  TEXT PRIMARY KEY,
            vetoed_at   TEXT NOT NULL,
            veto_class  TEXT NOT NULL,
            expires_at  TEXT NOT NULL,
            epoch       INTEGER NOT NULL DEFAULT 0
        );
        -- Fuentes preregistradas firmadas (independence_class 'source:<id>'): registro/revocación
        -- SOLO por gobernanza (GOVERNANCE_OPS). El agente jamás las administra (solo propuesta_write).
        CREATE TABLE IF NOT EXISTS preregistered_sources (
            source_id   TEXT PRIMARY KEY CHECK(source_id LIKE 'source:%'),
            pubkey_hex  TEXT NOT NULL DEFAULT '',
            status      TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','revoked')),
            updated_at  TEXT NOT NULL,
            updated_by  TEXT NOT NULL
        );
        -- Historial append-only de fuentes gobernadas (rotación/revocación no borra el registro):
        -- como preregistered_sources tiene PK = source_id, revocar/volver a registrar SOBRESCRIBE
        -- status; este log conserva cada op (register/revoke) para que hcma_audit.py re-valide
        -- hechos históricos consolidados con una fuente luego revocada. Nunca se actualiza ni borra.
        CREATE TABLE IF NOT EXISTS preregistered_sources_log (
            seq       INTEGER PRIMARY KEY AUTOINCREMENT,
            source_id TEXT NOT NULL,
            op        TEXT NOT NULL CHECK(op IN ('register','revoke')),
            ts        TEXT NOT NULL,
            author    TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS ix_preregistered_sources_log_source ON preregistered_sources_log(source_id);
        """)
        c.executescript("""
        -- I4 (append-only) como invariante de la BASE, no solo del código: facts_log jamás se
        -- actualiza ni borra. Defensa en profundidad (un atacante con escritura al .db puede DROP
        -- el trigger; el ancla externa firmada es la frontera real), pero cierra truncados/
        -- reescrituras accidentales y deja el replay de verify() como única fuente de verdad.
        CREATE TRIGGER IF NOT EXISTS facts_log_no_update BEFORE UPDATE ON facts_log BEGIN
            SELECT RAISE(ABORT, 'facts_log is append-only: UPDATE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_log_no_delete BEFORE DELETE ON facts_log BEGIN
            SELECT RAISE(ABORT, 'facts_log is append-only: DELETE is forbidden');
        END;
        -- verifier_config_log también es append-only (historial de configs gobernadas).
        CREATE TRIGGER IF NOT EXISTS verifier_config_log_no_update BEFORE UPDATE ON verifier_config_log BEGIN
            SELECT RAISE(ABORT, 'verifier_config_log is append-only: UPDATE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS verifier_config_log_no_delete BEFORE DELETE ON verifier_config_log BEGIN
            SELECT RAISE(ABORT, 'verifier_config_log is append-only: DELETE is forbidden');
        END;
        -- preregistered_sources_log también es append-only (historial de fuentes gobernadas).
        CREATE TRIGGER IF NOT EXISTS preregistered_sources_log_no_update BEFORE UPDATE ON preregistered_sources_log BEGIN
            SELECT RAISE(ABORT, 'preregistered_sources_log is append-only: UPDATE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS preregistered_sources_log_no_delete BEFORE DELETE ON preregistered_sources_log BEGIN
            SELECT RAISE(ABORT, 'preregistered_sources_log is append-only: DELETE is forbidden');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_ai AFTER INSERT ON facts WHEN NEW.authority=1 BEGIN
            INSERT INTO facts_fts(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || COALESCE(json_extract(NEW.value,'$'),'') || ' ' ||
                NEW.unit || ' ' || NEW.fuente || ' ' || COALESCE(json_extract(NEW.meta,'$.desc'),'')
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_au AFTER UPDATE OF authority ON facts
        WHEN OLD.authority=1 AND NEW.authority=0 BEGIN
            DELETE FROM facts_fts WHERE rowid = OLD.version;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_au_val AFTER UPDATE OF key, value, unit ON facts
        WHEN NEW.authority=1 BEGIN
            DELETE FROM facts_fts WHERE rowid = OLD.version;
            INSERT INTO facts_fts(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || COALESCE(json_extract(NEW.value,'$'),'') || ' ' ||
                NEW.unit || ' ' || NEW.fuente || ' ' || COALESCE(json_extract(NEW.meta,'$.desc'),'')
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_ad AFTER DELETE ON facts BEGIN
            DELETE FROM facts_fts WHERE rowid = OLD.version;
        END;
        -- Índice de claims (verified=0, authority=0, stale=0): recuperables como contexto
        -- atribuido, NUNCA como determinista.
        CREATE TRIGGER IF NOT EXISTS facts_fts_claimed_ai AFTER INSERT ON facts
        WHEN NEW.verified=0 AND NEW.authority=0 AND NEW.stale=0 BEGIN
            INSERT INTO facts_fts_claimed(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || COALESCE(json_extract(NEW.value,'$'),'') || ' ' ||
                NEW.unit || ' ' || NEW.fuente || ' ' || COALESCE(json_extract(NEW.meta,'$.desc'),'') || ' ' ||
                COALESCE(json_extract(NEW.meta,'$.target'),'')
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_claimed_au AFTER UPDATE OF verified, authority, stale ON facts
        WHEN (OLD.verified=0 AND OLD.authority=0 AND OLD.stale=0)
         AND (NEW.verified=1 OR NEW.authority=1 OR NEW.stale=1) BEGIN
            DELETE FROM facts_fts_claimed WHERE rowid = OLD.version;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_claimed_ad AFTER DELETE ON facts BEGIN
            DELETE FROM facts_fts_claimed WHERE rowid = OLD.version;
        END;
        -- Defense in depth: un hecho del chat jamás puede ser verified ni authority.
        CREATE TRIGGER IF NOT EXISTS facts_chat_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.fuente LIKE 'chat:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'chat fact must stay claimed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_chat_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.fuente LIKE 'chat:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'chat fact cannot become verified/authority');
        END;
        -- Defense in depth (dictamen Fable respuesta-cache): una respuesta advisory del LLM
        -- (`resp:*`) jamás puede ser verified ni authority: es un replay del advisory UNVERIFIED,
        -- no un hecho canónico. Si un humano la valida, se escribe un hecho NUEVO con fuente humana.
        CREATE TRIGGER IF NOT EXISTS facts_resp_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.key LIKE 'resp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'resp fact must stay claimed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_resp_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.key LIKE 'resp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'resp fact cannot become verified/authority');
        END;
        -- (`forecast:*`) señal ADVISORY de forecast: es una PREDICCIÓN, no un hecho. Jamás puede
        -- ser verified ni authority (la consume un detector/humano como señal observed).
        CREATE TRIGGER IF NOT EXISTS facts_forecast_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.key LIKE 'forecast:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'forecast fact must stay observed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_forecast_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.key LIKE 'forecast:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'forecast fact cannot become verified/authority');
        END;
        -- Defense in depth (dictamen Fable M0): un dato ingerido de un MCP (`fuente mcp:*`) es
        -- OBSERVADO de un tercero: jamás puede ser verified ni authority. Lo unverified de un
        -- canal externo nunca se auto-promociona (la promoción es humana/mecánica, vía otro hecho).
        CREATE TRIGGER IF NOT EXISTS facts_mcp_claimed_bi BEFORE INSERT ON facts
        WHEN NEW.fuente LIKE 'mcp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'mcp fact must stay observed (verified=0, authority=0)');
        END;
        CREATE TRIGGER IF NOT EXISTS facts_mcp_claimed_bu BEFORE UPDATE OF verified, authority ON facts
        WHEN NEW.fuente LIKE 'mcp:%' AND (NEW.verified=1 OR NEW.authority=1) BEGIN
            SELECT RAISE(ABORT, 'mcp fact cannot become verified/authority');
        END;
        -- ── Carril determinista: evidencia mínima del verificador (I11 intacto) ──
        -- Un hecho `verifier:*` con verified=1 exige: (a) una config ACTIVA en verifier_config cuyo
        -- config_hash coincide con meta.verifier_config_hash, y (b) la evidencia mínima por TIPO:
        --   verifier:calculator       => derived_from ≠ ∅
        --   verifier:lean | symbolic  => meta.proof_digest
        -- (el linaje real `_lineage_ok` se valida en el write-path del Monitor; el trigger impone la
        -- propiedad estructural). chat/mcp/forecast/resp NO pueden llegar a verifier:* porque sus
        -- triggers bloquean verified/authority. Solo INSERT con verified=1: revocar una config no
        -- rompe el retiro (retract/delete tocan stale/authority, no re-insertan).
        CREATE TRIGGER IF NOT EXISTS facts_verifier_bi BEFORE INSERT ON facts
        WHEN NEW.verified=1 AND NEW.fuente LIKE 'verifier:%' BEGIN
            SELECT CASE
                WHEN NOT EXISTS (
                    SELECT 1 FROM verifier_config
                    WHERE verifier = NEW.fuente
                      AND status = 'active'
                      AND config_hash = json_extract(NEW.meta, '$.verifier_config_hash')
                )
                     THEN RAISE(ABORT, 'verifier_config must be active and match meta.verifier_config_hash')
                WHEN NEW.fuente = 'verifier:calculator' AND NEW.derived_from = '{}'
                     THEN RAISE(ABORT, 'verifier:calculator requires non-empty derived_from')
                WHEN NEW.fuente IN ('verifier:lean','verifier:symbolic')
                     AND json_extract(NEW.meta,'$.proof_digest') IS NULL
                     THEN RAISE(ABORT, 'verifier:lean/symbolic requires proof_digest')
                WHEN NEW.fuente = 'verifier:cross_check'
                     AND json_extract(NEW.meta,'$.consolidation_receipt') IS NULL
                     THEN RAISE(ABORT, 'verifier:cross_check requires consolidation_receipt')
                ELSE NULL
            END;
        END;
        -- Blindaje: un hecho verifier:* es inmutable en fuente y evidencia (derived_from/meta) tras
        -- consolidarse; ninguna fuente no-verifier puede relabelarse a verifier:*; y la promoción
        -- verified 0→1 por UPDATE está bloqueada (el único camino a verified=1 es el INSERT gobernado
        -- con evidencia). NO dispara en UPDATE de authority/stale (retract/delete siguen retirando).
        CREATE TRIGGER IF NOT EXISTS facts_verifier_bu BEFORE UPDATE OF fuente, derived_from, meta, verified ON facts
        WHEN OLD.fuente LIKE 'verifier:%' OR NEW.fuente LIKE 'verifier:%' BEGIN
            SELECT CASE
                WHEN OLD.verified = 0 AND NEW.verified = 1 AND NEW.fuente LIKE 'verifier:%'
                     THEN RAISE(ABORT, 'verifier fact cannot be promoted from verified=0 (evidence required)')
                WHEN OLD.fuente NOT LIKE 'verifier:%' AND NEW.fuente LIKE 'verifier:%'
                     THEN RAISE(ABORT, 'cannot relabel a non-verifier fact to verifier source')
                WHEN OLD.fuente LIKE 'verifier:%' AND NEW.fuente != OLD.fuente
                     THEN RAISE(ABORT, 'verifier source is immutable')
                WHEN OLD.fuente LIKE 'verifier:%' AND NEW.derived_from != OLD.derived_from
                     THEN RAISE(ABORT, 'verifier derived_from is immutable')
                WHEN OLD.fuente LIKE 'verifier:%' AND NEW.meta != OLD.meta
                     THEN RAISE(ABORT, 'verifier meta (evidence) is immutable')
                ELSE NULL
            END;
        END;
        -- Admin search index: mirror EVERY fact regardless of authority/stale/verified. Content is
        -- indexed on insert and re-indexed if key/value/unit change in place (e.g. consume_flag).
        -- Soft-delete (stale=1) and restore keep the row indexed on purpose (the admin must still
        -- find it to exercise the right to be forgotten).
        CREATE TRIGGER IF NOT EXISTS facts_fts_admin_ai AFTER INSERT ON facts BEGIN
            INSERT INTO facts_fts_admin(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || NEW.value || ' ' || NEW.unit
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_admin_au AFTER UPDATE OF key, value, unit ON facts BEGIN
            DELETE FROM facts_fts_admin WHERE rowid = OLD.version;
            INSERT INTO facts_fts_admin(rowid, key, texto) VALUES (
                NEW.version, NEW.key,
                NEW.key || ' ' || NEW.value || ' ' || NEW.unit
            );
        END;
        CREATE TRIGGER IF NOT EXISTS facts_fts_admin_ad AFTER DELETE ON facts BEGIN
            DELETE FROM facts_fts_admin WHERE rowid = OLD.version;
        END;
        -- ── Carril 2: triggers de quarantine_votes / veto_tombstones (I11 intacto) ──
        -- Whitelist fail-closed para TODO voto (±1): una clase solo puede votar (tanto +1 como -1)
        -- si es una fuente `source:*` ACTIVA en preregistered_sources o un verificador `verifier:*`
        -- ACTIVO en verifier_config (espejo DB de independenceWeight de HCMA.lean: peso 1 SOLO para
        -- source:*/verifier:*). Cualquier otro string (agent/observed/chat/mcp/forecast/resp/…) o
        -- una clase revocada/desconocida se rechaza. Un -1 de fuente no confiable no puede plantear
        -- tombstones de 90d (la autoridad del veto es de la clase registrada, no del contenido).
        CREATE TRIGGER IF NOT EXISTS quarantine_votes_weight_bi BEFORE INSERT ON quarantine_votes
        BEGIN
            SELECT CASE
                WHEN NEW.independence_class LIKE 'source:%'
                     AND EXISTS (SELECT 1 FROM preregistered_sources
                                 WHERE source_id = NEW.independence_class AND status = 'active')
                     THEN NULL
                WHEN NEW.independence_class LIKE 'verifier:%'
                     AND EXISTS (SELECT 1 FROM verifier_config
                                 WHERE verifier = NEW.independence_class AND status = 'active')
                     THEN NULL
                ELSE RAISE(ABORT, 'inactive/untrusted independence_class cannot vote (whitelist: active source:*/verifier:*)')
            END;
        END;
        -- Votos inmutables: un voto emitido no se puede mutar (UPDATE) — evita re-clasificar la
        -- clase o invertir +1 → -1 sin pasar por el motor (anti-salteo de quórum).
        CREATE TRIGGER IF NOT EXISTS quarantine_votes_no_update BEFORE UPDATE ON quarantine_votes BEGIN
            SELECT RAISE(ABORT, 'quarantine_votes is immutable: UPDATE is forbidden');
        END;
        -- Tombstones de veto inmutables: solo GC por expiración (DELETE), nunca UPDATE.
        CREATE TRIGGER IF NOT EXISTS veto_tombstones_no_update BEFORE UPDATE ON veto_tombstones BEGIN
            SELECT RAISE(ABORT, 'veto_tombstones is immutable: UPDATE is forbidden');
        END;
        -- (#185) contadores incrementales para _memory_stats (O(1) en el dashboard). Mantenidos
        -- por el monitor (single writer) de forma transaccional: cualquier rollback deshace el
        -- UPDATE del contador junto con el write. facts_log es append-only (solo INSERT).
        CREATE TRIGGER IF NOT EXISTS facts_counters_ai AFTER INSERT ON facts BEGIN
            UPDATE facts_counters SET
                n_facts     = n_facts + 1,
                n_authority = n_authority + NEW.authority,
                n_stale     = n_stale + NEW.stale,
                n_verified  = n_verified + NEW.verified
            WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_counters_au AFTER UPDATE OF authority, stale, verified ON facts BEGIN
            UPDATE facts_counters SET
                n_authority = n_authority - OLD.authority + NEW.authority,
                n_stale     = n_stale - OLD.stale + NEW.stale,
                n_verified  = n_verified - OLD.verified + NEW.verified
            WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_counters_ad AFTER DELETE ON facts BEGIN
            UPDATE facts_counters SET
                n_facts     = n_facts - 1,
                n_authority = n_authority - OLD.authority,
                n_stale     = n_stale - OLD.stale,
                n_verified  = n_verified - OLD.verified
            WHERE id = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS facts_log_counters_ai AFTER INSERT ON facts_log BEGIN
            UPDATE facts_counters SET n_log = n_log + 1 WHERE id = 1;
        END;
        """)
        # Idempotently backfill the claims index for existing databases.
        c.execute("INSERT INTO facts_fts_claimed(rowid, key, texto) "
                  "SELECT version, key, key || ' ' || COALESCE(json_extract(value,'$'),'') || ' ' || unit || ' ' || fuente || ' ' || "
                  "COALESCE(json_extract(meta,'$.desc'),'') || ' ' || COALESCE(json_extract(meta,'$.target'),'') "
                  "FROM facts WHERE verified=0 AND authority=0 AND stale=0 "
                  "AND version NOT IN (SELECT rowid FROM facts_fts_claimed)")
        # Idempotently backfill the admin search index (ALL facts, including stale and claims).
        c.execute("INSERT INTO facts_fts_admin(rowid, key, texto) "
                  "SELECT version, key, key || ' ' || value || ' ' || unit "
                  "FROM facts WHERE version NOT IN (SELECT rowid FROM facts_fts_admin)")
        # (#185) contadores incrementales: fila única + backfill UNA vez (cuando se crea recién).
        # En DBs existentes el INSERT se ignora (changes()==0) y los triggers ya mantienen los
        # contadores desde acá en adelante.
        c.execute("INSERT OR IGNORE INTO facts_counters(id) VALUES (1)")
        if c.execute("SELECT changes()").fetchone()[0] == 1:
            c.execute("""
                UPDATE facts_counters SET
                    n_facts     = (SELECT COUNT(*) FROM facts),
                    n_authority = (SELECT COUNT(*) FROM facts WHERE authority=1),
                    n_stale     = (SELECT COUNT(*) FROM facts WHERE stale=1),
                    n_verified  = (SELECT COUNT(*) FROM facts WHERE verified=1),
                    n_log       = (SELECT COUNT(*) FROM facts_log)
                WHERE id = 1
            """)
        c.commit()

