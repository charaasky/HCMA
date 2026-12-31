# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Governance-channel memory, ratification, alias, and multisignature revocation handlers.

Mixin for MonitorFacade containing ONLY human `GOVERNANCE_OPS` (unreachable from `AGENT_OPS` /
vsock, enforced both at `monitor_multiplex` transport and `MonitorFacade.request`).
"""
import os

from _monitor_ops_base import OpError, _slug_skill


class _MonitorMemoryGovOpsMixin:
    def _op_write_fact(self, op, session_id=None):
        """Human dashboard chat: persist a user-declared fact as a claim (source 'chat:usuario',
        verified=0, authority=0). Chat never self-verifies; promotion is a separate governed human
        action with its own quorum, reachable only through the governance socket. meta.usuario
        records the specific user who supplied the fact."""
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
        user = op.get("usuario") or "~anon"
        derived_from = op.get("derived_from") or {}
        intent = op.get("intent")  # validado en request(): solo gobernanza, 'supersede'|'relearn'|None
        if not isinstance(key, str) or not key:
            raise OpError("escribir_hecho requires key str")
        if not key.strip():
            raise OpError("escribir_hecho: key must not be blank")
        if any(ord(ch) < 0x20 or ord(ch) == 0x7f for ch in key):
            raise OpError("escribir_hecho: key must not contain control characters")
        if value is None:
            raise OpError("escribir_hecho requires value")
        if not isinstance(unit, str):
            unit = ""
        if not isinstance(user, str):
            user = str(user)
        if not isinstance(derived_from, dict):
            raise OpError("escribir_hecho: derived_from must be a dictionary")
        # Alcance (tilde "información pública" del chat). 'privado' => el MONITOR antepone
        # u:<dueño>: con el usuario autenticado; 'publico' o ausente => sin prefijo (compat: los
        # escritores no-chat —documentos, cálculo— siguen siendo públicos). El namespace `u:` es
        # RESERVADO: nadie (ni el extractor) puede escribir una key privada a mano (ni la propia
        # ni la de otro usuario).
        alcance = op.get("alcance", "publico")
        if alcance not in ("privado", "publico"):
            raise OpError("escribir_hecho: alcance must be 'privado' or 'publico'")
        if key.lower().startswith("u:"):
            return {"ok": False, "detalle": "write rejected: namespace 'u:' is reserved (private scope is assigned by the monitor)"}
        private_owner = None
        if alcance == "privado":
            # el dueño es el usuario AUTENTICADO que manda el dashboard; sin él no hay privado
            # (fail-closed: nunca cae al genérico "humano" ni al session_id).
            import sqlite_memory as SM
            try:
                SM.canonical_owner_id(op.get("usuario"))
            except ValueError as e:
                return {"ok": False, "detalle": f"write rejected: {e}"}
            private_owner = op.get("usuario")
        # P0.1 Fable: un write con FORMA de alias se enruta a crear_alias (arista), no a hecho
        # legacy (bare S / S:apodo / E:apodo invertida / S:es_E).
        import alias_backfill as AB
        par = AB.clasificar_alias(key, value)
        if par is not None:
            surface, target = par
            r = self.memory.create_alias(surface, target, source="chat:usuario", verified=False,
                                         session_id=session_id or "humano",
                                         usuario_privado=private_owner,
                                         meta_extra={"usuario": user, "alcance": alcance})
            if r is None:
                return {"ok": False, "detalle": "crear_alias: surface o target vacío"}
            return {"ok": True, "version": r, "tier": "claimed", "alcance": alcance,
                    "detalle": f"alias:{surface} -> {target} registrada como claim (no auto-verificada)"}
        # P0.1 Fable: rechazar write a X o X:* si ya existe alias:X (no re-fragmentar el namespace).
        # PRIVACIDAD (dictamen Fable #9): el guard se evalúa en el MISMO alcance donde caerá el
        # write. Un alias PÚBLICO de OTRO usuario NO bloquea un write PRIVADO (son entidades
        # distintas: el alias ajeno no resuelve mi 'perro').
        prefix = key.split(":", 1)[0]
        if not key.startswith("alias:"):
            if private_owner is not None:
                bloquea = self.memory.private_alias(prefix, private_owner) is not None
            else:
                bloquea = self.memory.alias_target(prefix) is not None
            if bloquea:
                return {"ok": False,
                        "detalle": f"write rejected: '{prefix}' is an alias surface (write alias:{prefix})"}
        if private_owner is not None:
            import sqlite_memory as SM
            key = SM.private_key(private_owner, key)
        # clarificación (repreguntar): key revocada, value distinto, sin intent ni memo → preguntar.
        if intent is None and self.memory.needs_clarification(key, value):
            return {"ok": False, "clarification": "required", "key": key,
                    "detalle": "key revocada: declará 'supersede' (valor nuevo) o "
                              "'relearn' (mismo contenido re-dicho)"}
        try:
            # P0-A: chat never self-verifies. Facts enter as claims with source 'chat:usuario',
            # verified=0 and authority=0. They do not overwrite verified facts; conflicting
            # values get meta.conflicts_with. derived_from links a claim to its source for
            # inherited deletion. Promotion is a separate governed human action.
            version = self.memory.write(key, value, unit=unit, source="chat:usuario",
                                         verified=False,
                                         meta={"usuario": user, "tipo": "claimed",
                                               "alcance": alcance},
                                         derived_from=derived_from,
                                         intent=intent,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        # memoizar la intención declarada (aprender a diferenciar por key): best-effort, no bloquea.
        if intent is not None:
            try:
                self.memory.record_intent(key, intent, author=session_id or "humano")
            except Exception:
                pass
        cur = self.memory.current(key)
        # Deduplication: when the claim matches the current verified fact, write() returns the
        # verified version without creating a new row.
        if cur is not None and cur["version"] == version:
            return {"ok": True, "version": version, "current": cur, "tier": "verified",
                    "detalle": "a verified fact with the same value already exists (unchanged)"}
        claim = self.memory.get_version(key, version) if version else None
        return {"ok": True, "version": version, "current": cur, "key": key, "alcance": alcance,
                "tier": "claimed", "claim": claim,
                "detalle": "fact persisted as a claim (not self-verified; subject to "
                           "human promotion)"}

    def _op_write_response(self, op, session_id=None):
        """Human chat: persist an advisory LLM response for reuse as a cache entry.

        The key is `resp:<usuario>:<hash>`, source is 'llm:<provider>/<model>', and the record
        is unverified and non-authoritative. A database trigger prevents promotion. Metadata records
        ctx_fp, model_fp and ts; derived_from links supporting facts for deletion and invalidation.
        Repeated identical writes are idempotent because the write-back queue is at-least-once."""
        key = op.get("key")
        value = op.get("value")
        user = op.get("usuario") or "humano"
        model = op.get("modelo") or "desconocido"
        ctx_fp = op.get("ctx_fp") or ""
        model_fp = op.get("model_fp") or ""
        ts = op.get("ts") or ""
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key.startswith("resp:"):
            raise OpError("escribir_respuesta requires key with prefix resp:")
        if value is None or not isinstance(value, str) or not value.strip():
            raise OpError("escribir_respuesta requires value non-empty string")
        if not isinstance(user, str):
            user = str(user)
        if not isinstance(model, str):
            model = str(model)
        if not isinstance(derived_from, dict):
            raise OpError("escribir_respuesta: derived_from must be a dictionary")
        for dk in derived_from:
            if str(dk).startswith("resp:"):
                raise OpError("escribir_respuesta: derived_from cannot reference resp:*")
        if len(value.encode("utf-8")) > 16384:
            raise OpError("escribir_respuesta: response exceeds 16 KB")
        # At-least-once idempotence: do not rewrite an identical value, context and model.
        # A changed ctx_fp or model_fp makes a distinct cache entry and creates a new version.
        cur = self.memory.current_raw(key)
        if (cur is not None and not cur["stale"] and cur["value"] == value
                and (cur["meta"] or {}).get("ctx_fp") == ctx_fp
                and (cur["meta"] or {}).get("model_fp") == model_fp):
            return {"ok": True, "version": cur["version"], "key": key,
                    "detalle": "cached response is already current (unchanged)"}
        source = "llm:" + model.replace(" ", "_").replace("|", "/")
        meta = {"tipo": "respuesta", "usuario": user, "modelo": model,
                "ctx_fp": ctx_fp, "model_fp": model_fp, "ts": ts}
        try:
            version = self.memory.write(key, value, unit="", source=source, verified=False,
                                         meta=meta, derived_from=derived_from,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        return {"ok": True, "version": version, "key": key,
                "detalle": "response cached (unverified, cannot be promoted)"}

    def _op_write_forecast(self, op, session_id=None):
        """HUMAN (dashboard): persist an advisory forecast signal (drift) as OBSERVED.

        Invariantes: clave `forecast:*`, fuente 'forecast:<metodo>', verified=0/authority=0
        (NUNCA promovible: lo blinda el trigger DB facts_forecast_claimed_*), meta.tipo='forecast'.
        Es una PREDICCIÓN, no un hecho: no decide nada; la consume un detector/humano."""
        key = op.get("key")
        value = op.get("value")
        metodo = op.get("metodo") or "ewma"
        ts = op.get("ts") or ""
        if not isinstance(key, str) or not key.startswith("forecast:"):
            raise OpError("escribir_forecast requires a key with the forecast: prefix")
        if value is None:
            raise OpError("escribir_forecast requires value")
        if not isinstance(metodo, str) or not metodo:
            metodo = "ewma"
        source = "forecast:" + metodo.replace(" ", "_")
        meta = {"tipo": "forecast", "metodo": metodo, "ts": ts}
        try:
            version = self.memory.write(key, value, unit="", source=source, verified=False,
                                         meta=meta, session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        return {"ok": True, "version": version, "key": key, "tier": "observed",
                "detalle": "forecast signal persisted (observed, not promotable)"}

    def _op_write_chunk(self, op, session_id=None):
        """HUMANO (ingesta de documento largo): persiste un CHUNK del córtex (libro mapeado).

        A `chunk:<sha>:<n>` record has source 'cortex', verified=0, authority=0, meta.kind='chunk',
        and lineage to its `doc:` root. It is external knowledge, not a user fact; search_chunks
        retrieves passages without contaminating hippocampal recall."""
        key = op.get("key")
        value = op.get("value")
        meta = op.get("meta") or {}
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key.startswith("chunk:"):
            raise OpError("escribir_chunk requires key with prefix chunk:")
        if value is None or not isinstance(value, str) or not value.strip():
            raise OpError("escribir_chunk requires value non-empty string")
        if not isinstance(meta, dict):
            meta = {}
        if not isinstance(derived_from, dict):
            raise OpError("escribir_chunk: derived_from must be a dictionary")
        meta = dict(meta)
        meta["kind"] = "chunk"
        try:
            version = self.memory.write(key, value, unit="", source="cortex", verified=False,
                                         meta=meta, derived_from=derived_from,
                                         session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        return {"ok": True, "version": version, "key": key,
                "detalle": "cortex chunk persisted (unverified)"}

    def _op_write_calculation(self, op, session_id=None):
        """HUMAN (chat calculation router): persist a DETERMINISTIC result as trusted source
        'calculadora'. Requires non-empty derived_from (lineage): a calculation result without
        lineage cannot self-certify (paper rule E1).

        Scope (Fable ruling #6): a chat calculation follows the user's tilde; `privado` prepends
        `u:<owner>:` (the caller `resolve_calculation` passes `privado` by default)."""
        key = op.get("key")
        value = op.get("value")
        unit = op.get("unit", "")
        user = op.get("usuario") or ""
        alcance = op.get("alcance", "publico")
        derived_from = op.get("derived_from") or {}
        if not isinstance(key, str) or not key:
            raise OpError("escribir_calculo requires key str")
        if value is None:
            raise OpError("escribir_calculo requires value")
        if not isinstance(unit, str):
            unit = ""
        if alcance not in ("privado", "publico"):
            raise OpError("escribir_calculo: alcance must be 'privado' or 'publico'")
        if not isinstance(derived_from, dict):
            raise OpError("escribir_calculo requires a derived_from dictionary")
        if key.lower().startswith("u:"):
            return {"ok": False, "detalle": "write rejected: namespace 'u:' is reserved"}
        import sqlite_memory as SM
        if alcance == "privado":
            try:
                SM.canonical_owner_id(user)
            except ValueError as e:
                return {"ok": False, "detalle": f"write rejected: {e}"}
            key = SM.private_key(user, key)
        if not SM._lineage_scope_ok(key, derived_from):
            return {"ok": False,
                    "detalle": "write rejected: cross-scope or cross-owner derived_from violates I9"}
        try:
            version = self.memory.write(key, value, unit=unit, source="calculadora",
                                         verified=True, derived_from=derived_from,
                                         session_id=session_id or "~anon")
        except Exception as e:
            return {"ok": False, "detalle": f"write rejected: {e}"}
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur, "key": key,
                "detalle": "calculation persisted (calculator source)"}

    def _op_promote_claim(self, op, session_id=None):
        """Human action: promote a claim (verified=0, source chat:*) to verified.

        Create a new version with source='promocion:humano' and derived_from=[claim]; the chat
        row itself never becomes verified. This is the only route to a canonical chat fact, with
        no self-promotion. meta.evidence records the citation or message ID."""
        key = op.get("key")
        claimed_version = op.get("version")
        author = op.get("author", op.get("autor")) or "humano"
        evidence = op.get("evidence")
        intent = op.get("intent")  # validado en request(): solo gobernanza
        expected_value_hash = op.get("expected_value_hash", op.get("value_sha256"))
        admin_override = bool(op.get("admin_override"))
        if not isinstance(key, str) or not key:
            raise OpError("promover_claim requires key str")
        if not isinstance(claimed_version, int) or isinstance(claimed_version, bool) or claimed_version <= 0:
            raise OpError("promover_claim requires a positive integer version")
        try:
            version = self.memory.promote_claim(key, claimed_version, author,
                                                  evidence=evidence,
                                                  intent=intent,
                                                  session_id=session_id or "humano",
                                                  expected_value_hash=expected_value_hash,
                                                  admin_override=admin_override)
        except Exception as e:
            return {"ok": False, "detalle": f"promotion rejected: {e}"}
        # memoizar la intención declarada (aprender a diferenciar por key): best-effort, no bloquea.
        if intent is not None:
            try:
                self.memory.record_intent(key, intent, author=session_id or "humano")
            except Exception:
                pass
        cur = self.memory.current(key)
        return {"ok": True, "version": version, "current": cur,
                "detalle": "claim promoted to verified (source promocion:humano)"}

    def _op_ratify_theorem(self, op, session_id=None):
        """HUMAN (governance, skill explicar_lean): ratify a Lean theorem's NL<->formal intent.

        Writes spec_ratificacion:<teorema> = {estado, nota, idioma, hash_lean} as a CANONICAL
        human attestation (source ratificacion:humano, verified=1, authority=1) via
        memory.ratify_spec. The monitor reads the committed PER-DECLARATION manifest
        (spec/lean/HCMA.declarations.json, content-addressed and attested) and FAILS CLOSED
        unless the theorem exists and hash_lean matches ITS declaration hash. The attestation is
        SIGNED: `autor` must be a registered validator (pubkey:<autor>) and `firma` must be a
        valid active-scheme signature over (teorema, hash, estado, idioma, nota, autor) with domain
        'spec_ratificacion' (dictamen Fable 5.2, 2B). Only the human decides intent; the agent
        cannot invoke this op (GOVERNANCE_OPS) nor write the reserved spec_ratificacion: namespace."""
        import re
        theorem = op.get("teorema")
        state = op.get("estado")
        nota = op.get("nota", "")
        idioma = op.get("idioma")
        hash_lean = op.get("hash_lean")
        author = op.get("autor")
        signature = op.get("firma")
        if not isinstance(theorem, str) or not theorem:
            raise OpError("ratificar_teorema requires teorema str")
        if state not in ("ratificado", "ambiguo", "rechazado"):
            raise OpError("ratificar_teorema: estado must be 'ratificado' | 'ambiguo' | 'rechazado'")
        if not isinstance(nota, str):
            nota = str(nota)
        if idioma is None:
            idioma = "es"
        elif not isinstance(idioma, str) or not re.fullmatch(r"[A-Za-z]{2,3}(-[A-Za-z]{2,8})?", idioma):
            raise OpError("ratificar_teorema: idioma inválido (código de idioma, ej. 'es'/'en')")
        if hash_lean is not None and not isinstance(hash_lean, str):
            raise OpError("ratificar_teorema: hash_lean must be a string")
        if not isinstance(author, str) or not author.strip():
            raise OpError("ratificar_teorema: autor (validador) es obligatorio")
        if not isinstance(signature, str) or not signature.strip():
            raise OpError("ratificar_teorema: firma es obligatoria")
        # Manifiesto por declaración (commiteado + atestado): fuente de verdad, sin correr Lean.
        # Fail-closed si no está disponible (no se ratifica a ciegas).
        try:
            import lean_spec_audit as LSA
            manifest_path = os.environ.get("HCMA_LEAN_MANIFEST") or LSA.default_manifest_path()
            decl = LSA.explain_theorem(LSA.load_manifest(manifest_path), theorem)
        except Exception as e:
            return {"ok": False, "detalle": f"manifiesto de declaraciones no disponible: {e}"}
        if decl is None:
            return {"ok": False,
                    "detalle": f"ratificar_teorema: teorema inexistente en el spec: {theorem}"}
        if hash_lean and hash_lean.casefold() != decl["hash"].casefold():
            return {"ok": False,
                    "detalle": "ratificar_teorema: hash_lean no coincide con la declaración"}
        if state == "ratificado" and not hash_lean:
            raise OpError("ratificar_teorema: hash_lean es obligatorio para estado 'ratificado'")
        # canonicalizar: guardar siempre el hash de la declaración (versiona la decisión)
        hash_lean = decl["hash"]
        # Firma: el autor debe ser un validador registrado y firmar el contenido exacto.
        pub_hex = self.memory.public_key_for(author.strip())
        if pub_hex is None:
            return {"ok": False,
                    "detalle": f"ratificar_teorema: autor no es un validador registrado: {author}"}
        import multisignatures as FM
        import signature_scheme as SS
        if not FM.verify_ratification(theorem, hash_lean, state, idioma, nota,
                                      author.strip(), signature, pub_hex):
            return {"ok": False, "detalle": "ratificar_teorema: firma inválida"}
        try:
            version = self.memory.ratify_spec(theorem, state, nota=nota, idioma=idioma,
                                              hash_lean=hash_lean, author=author.strip(),
                                              session_id=session_id or "humano",
                                              firma=signature, pub_hex=pub_hex,
                                              esquema=SS.get()["name"])
        except Exception as e:
            return {"ok": False, "detalle": f"ratification rejected: {e}"}
        return {"ok": True, "version": version, "key": "spec_ratificacion:" + theorem,
                "detalle": (f"theorem {theorem} ratified as {state} by {author.strip()} "
                            f"(source ratificacion:humano, hash {hash_lean[:12]}...)")}

    def _op_create_skill(self, op, session_id=None):
        """Human explicit signal or automatic chat judge: create an unverified model-authored
        skill candidate that cannot be routed or executed. Accept `valor` (an LLM-generated spec
        dictionary) and `nombre` (explicit slug), or use raw context. Write directly: the monitor
        does not import the agent's dashboard router. m.write serializes the dictionary as JSON."""
        context = op.get("contexto")
        value = op.get("valor") or None
        name = op.get("nombre") or None
        if not isinstance(context, str) or not context.strip():
            raise OpError("crear_skill requires contexto str")
        base = name if isinstance(name, str) and name.strip() else context
        sid = _slug_skill(base)
        if not sid:
            return {"ok": False, "detalle": "crear_skill: context has no identifiable content"}
        # P0-2: validate the slug in code rather than trusting only the judge. slug_canon
        # already returns [a-z0-9_], but explicit validation is a safety net.
        import re as _re
        if not _re.fullmatch(r"[a-z][a-z0-9_]{2,63}", sid):
            return {"ok": False, "detalle": f"crear_skill: invalid slug {sid!r}"}
        import slug_canon
        meta = {"tipo": "skill", "costo": 0,
                "slug_algo": slug_canon.SLUG_ALGO,
                "slug_origen": "hash" if sid.startswith("sk_") else "legacy"}
        try:
            version = self.memory.write("skill:" + sid, value if value else base,
                                         unit="", source="modelo", verified=False,
                                         meta=meta, derived_from={})
        except Exception as e:
            return {"ok": False, "detalle": f"crear_skill: {e}"}
        return {"ok": True, "skill_id": sid, "version": version,
                "detalle": "skill candidate created (autor=modelo, unverified; requires human ratification via ratificar_skill)"}

    def _op_ratify_skill(self, op, session_id=None):
        """Human governance action (#295): ratify an unverified skill candidate (`skill:<id>`)
        into a canonical version (`verified=1, authority=1, fuente='ratificacion:humano'`) with
        lineage pointing to the candidate version and optional TOCTOU `expected_value_hash`."""
        from monitor_facade import OpError
        skill_id = op.get("skill_id")
        if isinstance(skill_id, str) and skill_id.startswith("skill:"):
            skill_id = skill_id[len("skill:"):]
        cand_ver = op.get("version")
        author = op.get("author", op.get("autor")) or "humano"
        note = op.get("note", op.get("nota")) or ""
        expected_value_hash = op.get("expected_value_hash", op.get("value_sha256"))
        if not isinstance(skill_id, str) or not skill_id.strip():
            raise OpError("ratificar_skill requires skill_id str")
        if cand_ver is not None and (
                not isinstance(cand_ver, int)
                or isinstance(cand_ver, bool)
                or cand_ver <= 0):
            raise OpError("ratificar_skill version must be a positive integer")
        try:
            version = self.memory.ratify_skill(
                skill_id.strip(),
                candidate_version=cand_ver,
                author=author,
                note=note,
                session_id=session_id or "humano",
                expected_value_hash=expected_value_hash,
            )
        except Exception as e:
            return {"ok": False, "detalle": f"skill ratification rejected: {e}"}
        cur = self.memory.current("skill:" + skill_id.strip())
        return {
            "ok": True,
            "skill_id": skill_id.strip(),
            "version": version,
            "current": cur,
            "detalle": "skill ratified to canonical (source ratificacion:humano)",
        }

    def _op_create_alias(self, op, session_id=None):
        """Human action or migration: materialize a typed `alias:<surface> -> target` edge.
        The default source is 'extractor'; backfill uses 'migration:alias_v2'. `verified` controls
        whether the edge is canonical (authoritative)."""
        surface = op.get("surface")
        target = op.get("target")
        source = op.get("fuente") or "extractor"
        verified = bool(op.get("verified"))
        if not isinstance(surface, str) or not surface.strip():
            raise OpError("crear_alias requires surface str")
        if not isinstance(target, str) or not target.strip():
            raise OpError("crear_alias requires target str")
        r = self.memory.create_alias(surface, target, source=source, verified=verified,
                                    session_id=session_id or "humano")
        if r is None:
            return {"ok": False, "detalle": "crear_alias: surface or target is empty after normalization"}
        return {"ok": True, "version": r,
                "detalle": f"alias edge alias:{surface} -> {target} created (verified={verified})"}

    def _op_create_prop(self, op, session_id=None):
        """Deprecated: a property such as a public synonym is knowledge the consuming LLM
        resolves across languages; it is not materialized as a `prop:*` edge. Only user-declared
        idiosyncratic vocabulary is modeled, as an alias through `crear_alias`."""
        raise OpError("crear_prop is deprecated: properties are semantic (LLM); use crear_alias "
                      "for user-specific vocabulary")

    def _op_retract(self, op, session_id=None):
        """Migration: mark a current fact superseded by an alias edge stale. This is not legal
        deletion: it adds no denylist entry and only migrates the legacy namespace."""
        key = op.get("key")
        reason = op.get("motivo") or "migracion:alias_v2"
        if not isinstance(key, str) or not key.strip():
            raise OpError("retirar requires key str")
        n = self.memory.retract(key, reason=reason, author="migracion:alias_v2",
                                session_id=session_id or "humano")
        return {"ok": True, "retirados": n, "detalle": f"fact {key} retracted (stale)"}

    # ── audited fact deletion and restoration (memory) ──────────────────────
    # Deletion is a multisignature human action: a user proposes it with a reason, N distinct
    # validators approve it, and quorum triggers the tombstone. The author always comes from
    # the authenticated dashboard session, not the body. The hash chain records every step.
    def _op_propose_fact_revocation(self, op, session_id=None):
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        category = op.get("categoria", "otro")
        if not isinstance(key, str) or not key:
            raise OpError("proponer_revocacion_hecho requires key str")
        if not isinstance(reason, str) or not reason.strip():
            raise OpError("proponer_revocacion_hecho requires motivo (reason for deletion)")
        try:
            r = self.memory.propose_revocation(key, author=author, reason=reason,
                                                 category=category)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, **r}

    def _op_vote_fact_revocation(self, op, session_id=None):
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        signature_hex = op.get("signature_hex", op.get("firma_hex"))
        ts_exp = op.get("ts_exp")
        if not isinstance(key, str) or not key:
            raise OpError("votar_revocacion_hecho requires key str")
        try:
            r = self.memory.vote_revocation(key, author=author, signature_hex=signature_hex,
                                              ts_exp=ts_exp)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, **r}

    def _op_register_fact_pubkey(self, op, session_id=None):
        """Human administrator: register a validator's active-scheme public key."""
        user = op.get("usuario")
        pubkey_hex = op.get("pubkey_hex")
        author = op.get("autor") or "admin"
        signature_hex = op.get("signature_hex", op.get("firma_hex"))
        ts_exp = op.get("ts_exp")
        endorser = op.get("endorser")
        if not isinstance(user, str) or not user:
            raise OpError("registrar_pubkey_hecho requires usuario str")
        if not isinstance(pubkey_hex, str) or not pubkey_hex:
            raise OpError("registrar_pubkey_hecho requires pubkey_hex str")
        try:
            version = self.memory.register_pubkey(user, pubkey_hex, author=author,
                                                  signature_hex=signature_hex, ts_exp=ts_exp,
                                                  endorser=endorser)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "usuario": user, "version": version}

    def _op_list_fact_pubkeys(self, op, session_id=None):
        return {"ok": True, "pubkeys": self.memory.registered_public_keys()}

    def _op_list_fact_revocations(self, op, session_id=None):
        return {"ok": True, "pendientes": self.memory.pending_revocations()}

    def _op_set_fact_revocation_quorum(self, op, session_id=None):
        n = op.get("quorum")
        author = op.get("author", op.get("autor")) or "humano"
        try:
            n = self.memory.set_revocation_quorum(n, author=author)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "quorum": n}

    def _op_restore_fact(self, op, session_id=None):
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        if not isinstance(key, str) or not key:
            raise OpError("restaurar_hecho requires key str")
        return {"ok": self.memory.restore(key, author=author, reason=reason)}

    def _op_delete_fact(self, op, session_id=None):
        """HUMAN: DIRECT governed deletion of a fact (without quorum). Only allowed when there are
        NOT MORE validators than the quorum (no co-validator can sign a proposal made by a
        validator). Otherwise deletion MUST go through propose → vote (quorum). The MONITOR enforces
        this (not just the dashboard): the validator registry lives in the monitor, so a compromised
        admin who disables co-validators in the dashboard does NOT remove their pubkeys and cannot
        bypass the quorum.

        (issue #2 auditoría) the condition is STRICT: with exactly `quorum` validators, a proposal
        made by one of them cannot reach quorum (the proposer cannot vote their own proposal), so the
        fact would be undeletable. Requiring the quorum path only when `n_val > quorum` guarantees it
        is reachable and keeps every fact deletable."""
        key = op.get("key")
        author = op.get("author", op.get("autor")) or "humano"
        reason = op.get("reason", op.get("motivo", ""))
        categoria = op.get("categoria", "otro")
        if not isinstance(key, str) or not key:
            raise OpError("eliminar_hecho requires key str")
        if not isinstance(reason, str) or not reason.strip():
            raise OpError("eliminar_hecho requires motivo (why it is deleted)")
        quorum = self.memory.revocation_quorum()
        n_val = len(self.memory.registered_public_keys())
        if n_val > quorum:
            return {"ok": False,
                    "detalle": (f"eliminar_hecho (borrado directo) requiere quórum: hay {n_val} "
                                f"validador(es) registrado(s) y el quórum es {quorum}; usá "
                                f"proponer_revocacion_hecho -> votar_revocacion_hecho")}
        try:
            self.memory.delete(key, author=author, reason=reason, category=categoria)
        except ValueError as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "key": key, "ejecutada": True}

    # ── Carril determinista: whitelist gobernada de verificadores no-LLM ──
    # Alta/rotación/revocación SOLO por gobernanza (GOVERNANCE_OPS). El autor es el usuario
    # autenticado (no el session_id). El agente (propuesta_write) jamás alcanza estas ops ni puede
    # declarar verified=1/proof_digest/verifier_config_hash (el monitor deriva la fuente).
    def _op_register_verifier(self, op, session_id=None):
        verifier = op.get("verifier")
        pin = op.get("pin")
        isolation = op.get("isolation", "reject")  # fail-closed por defecto
        axioms = op.get("axioms", [])
        author = op.get("author", op.get("autor")) or "humano"
        if not isinstance(verifier, str) or not verifier:
            raise OpError("registrar_verificador requires verifier str")
        try:
            config_hash = self.memory.register_verifier(
                verifier, pin, isolation, axioms, author=author,
                session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "verifier": verifier, "config_hash": config_hash}

    def _op_rotate_verifier(self, op, session_id=None):
        verifier = op.get("verifier")
        pin = op.get("pin")
        isolation = op.get("isolation", "reject")
        axioms = op.get("axioms", [])
        author = op.get("author", op.get("autor")) or "humano"
        if not isinstance(verifier, str) or not verifier:
            raise OpError("rotar_verificador requires verifier str")
        try:
            n = self.memory.rotate_verifier(verifier, pin, isolation, axioms,
                                            author=author,
                                            session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": str(e)}
        if not n:
            return {"ok": False, "detalle": f"verificador inexistente: {verifier}"}
        return {"ok": True, "verifier": verifier,
                "config_hash": self.memory.verifier_config_hash(verifier, pin, isolation, axioms)}

    def _op_revoke_verifier(self, op, session_id=None):
        verifier = op.get("verifier")
        author = op.get("author", op.get("autor")) or "humano"
        if not isinstance(verifier, str) or not verifier:
            raise OpError("revocar_verificador requires verifier str")
        n = self.memory.revoke_verifier(verifier, author=author,
                                        session_id=session_id or "humano")
        if not n:
            return {"ok": False, "detalle": f"verificador inexistente: {verifier}"}
        return {"ok": True, "verifier": verifier, "revocada": True}

    # ── Carril 2: fuentes preregistradas (independence_class 'source:<id>') ──
    # Alta/revocación SOLO por gobernanza (GOVERNANCE_OPS). El agente jamás las alcanza ni puede
    # declarar una clase de independencia (el monitor deriva source:<id> del registro gobernado).
    def _op_register_source(self, op, session_id=None):
        source_id = op.get("source_id")
        pubkey_hex = op.get("pubkey_hex", "")
        author = op.get("author", op.get("autor")) or "humano"
        try:
            source_id = self.memory.register_source(
                source_id, pubkey_hex, author=author, session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": str(e)}
        return {"ok": True, "source_id": source_id}

    def _op_revoke_source(self, op, session_id=None):
        source_id = op.get("source_id")
        author = op.get("author", op.get("autor")) or "humano"
        try:
            n = self.memory.revoke_source(source_id, author=author,
                                          session_id=session_id or "humano")
        except Exception as e:
            return {"ok": False, "detalle": str(e)}
        if not n:
            return {"ok": False, "detalle": f"fuente inexistente: {source_id}"}
        return {"ok": True, "source_id": source_id, "revocada": True}

