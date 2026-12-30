# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Spec ratification, validator pubkey registry, and multisignature quorum workflows.

Mixin for HCMAMemorySQLite implementing `ratify_spec`, `pubkey:*`,
`propose_revocation`/`vote_revocation`, `propose_quorum_change`/`vote_quorum_change`,
and `propose_governed_action`/`vote_governed_action`.
"""
import re
import time

from ._sqlite_helpers import (
    CATEGORIES_REVOCATION,
    GOVERNED_ACTION_PREFIX,
    PAYLOAD_VER,
    PUBLIC_KEY_PREFIX,
    QUORUM_REVOCATION_DEFAULT,
    _accept_legacy_user_keyword,
    _enc,
    _message_denylist,
    _validate_no_nul,
    _verify_skill_ratification,
)


class _SQLiteQuorumMixin:
    @_accept_legacy_user_keyword
    def ratify_spec(self, theorem, state, note="", language="es", hash_lean="",
                    author="humano", session_id=None, firma="", pub_hex="", esquema=""):
        """Human ratification of a Lean theorem's NL<->formal intent (skill explicar_lean).

        Writes a CANONICAL fact `spec_ratificacion:<teorema>` = {estado, nota, idioma, hash_lean}
        with source 'ratificacion:humano', verified=1, authority=1. Unlike promote_claim there is NO
        claim prerequisite: the human is the sole authority on INTENT, so the attestation is born
        canonical. The dedicated source distinguishes a real ratification from a promoted claim.
        Re-ratifying the same theorem writes a new version (the old loses authority via the
        partial unique index + the UPDATE below), preserving history in the hash chain.

        `estado` in {'ratificado','ambiguo','rechazado'}. `hash_lean` binds the decision to the
        exact audited spec (sha256 of spec/lean/HCMA.lean). The value is the human-readable
        payload; meta carries the typed fields (estado/idioma/hash_lean) for querying, plus the
        signature envelope (`firma`/`pub_hex`/`esquema` + `ratificado_por`) so the committed
        snapshot (ratification_coverage --export/--check-snapshot) can RE-VERIFY the signature
        (2B). `firma`/`pub_hex`/`esquema` are empty for legacy ratifications (pre-snapshot).
        """
        if not isinstance(theorem, str) or not re.fullmatch(r"[A-Za-z0-9_']+", theorem):
            raise ValueError("ratify_spec: teorema must match [A-Za-z0-9_']+")
        if state not in ("ratificado", "ambiguo", "rechazado"):
            raise ValueError("ratify_spec: estado must be 'ratificado' | 'ambiguo' | 'rechazado'")
        if not isinstance(note, str):
            note = str(note)
        if not isinstance(language, str) or not language:
            language = "es"
        if hash_lean and (not isinstance(hash_lean, str)
                          or not re.fullmatch(r"[0-9a-fA-F]{64}", hash_lean)):
            raise ValueError("ratify_spec: hash_lean must be a 64-char hex sha256")
        value = {"estado": state, "nota": note, "idioma": language, "hash_lean": hash_lean}
        key = "spec_ratificacion:" + theorem
        meta = {"tipo": "spec_ratificacion", "estado": state, "idioma": language,
                "hash_lean": hash_lean, "ratificado_por": author,
                "firma": firma, "pub_hex": pub_hex, "esquema": esquema}
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            self._invalidate_descendants(key, cause_key=key, cause_version=version)
            c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (key,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,1,1,0,?,?,'{}')",
                (version, key, _enc(value), "", "ratificacion:humano", _enc(meta)))
            self._log(version, key, value, "", True, "ratificacion:humano",
                      derived_from={}, authority=1, meta=meta, session_id=session_id)
            c.execute("COMMIT")
            self._anchor()
            return version
        except Exception:
            c.execute("ROLLBACK")
            raise

    @_accept_legacy_user_keyword
    def ratify_skill(self, skill_id, candidate_version=None, author="humano", note="",
                     session_id=None, expected_value_hash=None):
        """Human ratification of an unverified skill candidate (`skill:<id>`, #295).

        Promotes an unverified candidate (e.g. written by `crear_skill` with source `modelo`)
        into a new canonical version (`verified=1, authority=1, stale=0`) with source
        `ratificacion:humano` and explicit lineage `derived_from={skill:<id>: candidate_version}`.
        The original candidate row remains unverified as lineage evidence. Binds atomically
        inside `BEGIN IMMEDIATE` to `(candidate_version, claim_value_sha256)` against TOCTOU.
        """
        _validate_no_nul(skill_id, author, note)
        if (not isinstance(skill_id, str)
                or not re.fullmatch(r"[a-z][a-z0-9_]{2,63}", skill_id)
                or skill_id == "skill"):
            raise ValueError("ratify_skill: skill_id must match [a-z][a-z0-9_]{2,63} and != 'skill'")
        if candidate_version is not None and (
                not isinstance(candidate_version, int)
                or isinstance(candidate_version, bool)
                or candidate_version <= 0):
            raise ValueError("ratify_skill: candidate_version must be a positive integer")
        key = "skill:" + skill_id
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            if candidate_version is not None:
                cand = self.get_version(key, candidate_version)
            else:
                row = c.execute(
                    "SELECT * FROM facts WHERE key=? AND verified=0 AND authority=0 AND stale=0 "
                    "ORDER BY version DESC LIMIT 1",
                    (key,)).fetchone()
                cand = self._fact(row) if row is not None else None
            val_sha = _verify_skill_ratification(key, cand, expected_value_hash=expected_value_hash)
            m = self._denylist_match(key, cand["value"])
            if m is not None:
                raise ValueError(_message_denylist(m))
            cur = self.current(key)
            if cur is not None and cur["value"] == cand["value"] and cur["unit"] == cand["unit"]:
                c.execute("ROLLBACK")
                return cur["version"]
            cand_ver = cand["version"]
            derived_from = {key: cand_ver}
            meta = dict(cand.get("meta") or {})
            meta.update({
                "tipo": "skill",
                "ratificado_por": author,
                "ratificado_desde": cand_ver,
                "nota": str(note or ""),
                "claim_value_sha256": val_sha,
            })
            version = c.execute("SELECT COALESCE(MAX(version),0)+1 FROM facts").fetchone()[0]
            self._invalidate_descendants(key, cause_key=key, cause_version=version)
            c.execute("UPDATE facts SET authority=0 WHERE key=? AND authority=1", (key,))
            c.execute(
                "INSERT INTO facts(version,key,value,unit,verified,authority,stale,fuente,meta,derived_from) "
                "VALUES(?,?,?,?,1,1,0,?,?,?)",
                (version, key, _enc(cand["value"]), cand["unit"], "ratificacion:humano",
                 _enc(meta), _enc(derived_from)))
            c.execute("INSERT INTO lineage(child_version,dep_key,dep_version) VALUES(?,?,?)",
                      (version, key, cand_ver))
            self._log(version, key, cand["value"], cand["unit"], True, "ratificacion:humano",
                      derived_from=derived_from, authority=1, meta=meta, session_id=session_id)
            c.execute("COMMIT")
            self._anchor()
            return version
        except Exception:
            c.execute("ROLLBACK")
            raise

    # ── Multisignature deletion (validator quorum) ───────────────────────────
    # A human proposes deletion with a reason and quorum; N distinct validators vote, excluding
    # the proposer. On quorum, delete() creates a tombstone and denylist entry. Every proposal,
    # vote, execution and quorum change is recorded in the append-only hash chain.

    def revocation_quorum(self):
        """Return the number of distinct validators required to execute deletion (at least one)."""
        row = self.conn.execute("SELECT v FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum') ORDER BY CAST(v AS INTEGER) DESC LIMIT 1").fetchone()
        if row is None:
            return QUORUM_REVOCATION_DEFAULT
        try:
            return max(1, int(row[0]))
        except (ValueError, TypeError):
            return QUORUM_REVOCATION_DEFAULT

    def _distinct_registered_pubkeys(self):
        return {r.get("pubkey_hex") for r in self.registered_public_keys() if r.get("pubkey_hex")}

    def set_revocation_quorum(self, n, author=None):
        """Bootstrap the initial quorum (at least one) only if not already set.
        Subsequent changes use propose_quorum_change and vote_quorum_change under current quorum."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("quorum_revocacion must be an integer >= 1")
        # Check before opening the transaction to avoid a double rollback if already set.
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum')").fetchone():
            raise ValueError("quorum is already set; use propose_quorum_change to change it")
        # (issue #2 auditoría + #285) contar claves públicas DISTINTAS, no alias de username.
        n_val = len(self._distinct_registered_pubkeys())
        if n_val > 0 and n > n_val:
            raise ValueError(f"quorum {n} exceeds the {n_val} registered validator(s)")
        c = self.conn
        c.execute("BEGIN IMMEDIATE")
        try:
            self._append_log("set_revocation_quorum", "", -1, {
                "pv": PAYLOAD_VER, "op": "set_revocation_quorum",
                "autor": author, "quorum": n,
            })
            c.execute("INSERT INTO hcma_meta(k,v) VALUES('quorum_revocacion',?) "
                      "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
            c.execute("UPDATE hcma_meta SET v=? WHERE k='revocation_quorum'", (str(n),))
            c.execute("COMMIT")
        except Exception:
            c.execute("ROLLBACK")
            raise
        return n

    # ── Validator public-key registry (P0 A5, real multisignature) ────────────
    # A validator's identity is their active-scheme public key; votes require the corresponding private
    # signature. The governed registry is bootstrapped by an admin and stored in the anchored hash
    # chain. Key rotation creates an audited new version; rotation quorum is a follow-up.
    def register_pubkey(self, user, pubkey_hex, author="admin", signature_hex=None,
                        ts_exp=None, endorser=None):
        """Register a validator's active-scheme public key through administrator bootstrap.
        Validate its format and persist `pubkey:<usuario>` as a governed fact. Return its version;
        registration again rotates the key through a new audited version.

        Post-bootstrap (once the revocation quorum is set), the validator registry is
        GOVERNED: rotating an existing key requires a signature from the CURRENT key of
        that user, and adding a NEW validator requires an endorsement signed by an existing
        validator. This closes the quorum bypass where a compromised caller rotated (or
        added) validator keys and then forged quorum votes. During bootstrap (quorum not yet
        set) registration is free, matching the administrator bootstrap intent."""
        from . import multisignatures as FM
        if not isinstance(user, str) or not user.strip():
            raise ValueError("usuario is required to register a public key")
        if not FM.pubkey_valid(pubkey_hex):
            raise ValueError("invalid pubkey_hex for the active signature scheme")
        user = user.strip()
        existing = self.current(PUBLIC_KEY_PREFIX + user)
        if existing is not None and (existing.get("value") or {}).get("pubkey_hex") == pubkey_hex:
            return existing["version"]  # idempotente: misma clave ya registrada
        # (#285 / V9) una misma clave pública NO puede registrarse bajo dos usuarios distintos
        # (impedir alias Sybil donde una sola llave privada satisfaga quórum k-de-n o auto-vote).
        for reg in self.registered_public_keys():
            if reg.get("usuario") != user and reg.get("pubkey_hex") == pubkey_hex:
                raise ValueError(
                    f"pubkey_hex is already registered to validator '{reg.get('usuario')}'")
        quorum_set = self.conn.execute(
            "SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum')").fetchone() is not None
        if quorum_set:
            if not isinstance(signature_hex, str) or not signature_hex or ts_exp is None:
                raise ValueError("pubkey registration after bootstrap requires a signature from the active scheme")
            try:
                ts_exp = int(ts_exp)
            except (TypeError, ValueError) as err:
                raise ValueError("invalid ts_exp") from err
            if ts_exp <= int(time.time()):
                raise ValueError("signature has expired")
            proposal_hash = FM.hash_pubkey_rotation(user, pubkey_hex, ts_exp)
            if existing is not None:
                # Rotation: the CURRENT key of this user must sign the new key.
                current_pub = (existing.get("value") or {}).get("pubkey_hex")
                if not FM.verify_vote(FM.DOMAIN_ROTATE_PUBKEY, proposal_hash, user, ts_exp,
                                      signature_hex, current_pub):
                    raise ValueError("key rotation requires a signature from the current key")
            else:
                # Addition: an existing validator must endorse the new key.
                signer = endorser or author
                signer_pub = self.public_key_for(signer)
                if signer_pub is None:
                    raise ValueError("adding a validator after bootstrap requires endorsement "
                                     "by an existing validator")
                if not FM.verify_vote(FM.DOMAIN_ROTATE_PUBKEY, proposal_hash, signer, ts_exp,
                                      signature_hex, signer_pub):
                    raise ValueError("invalid endorsement signature for new validator")
        value = {
            "username": user,
            "pubkey_hex": pubkey_hex,
            "registrada_por": author or "admin",
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        version = self.write(PUBLIC_KEY_PREFIX + user, value, unit="", source="usuario",
                            verified=True, meta={"tipo": "pubkey_validator"})
        self.log_op("pubkey.registrada", key=PUBLIC_KEY_PREFIX + user, session_id=author or "admin",
                    payload={"usuario": user, "version": version})
        return version

    def public_key_for(self, user):
        """Return the registered active-scheme public key for usuario, or None."""
        f = self.current(PUBLIC_KEY_PREFIX + (user or ""))
        if f is None:
            return None
        v = f.get("value") or {}
        return v.get("pubkey_hex")

    def registered_public_keys(self):
        """List registered validator public keys for the dashboard."""
        out = []
        for k in self.keys(PUBLIC_KEY_PREFIX):
            f = self.current(k)
            if f is None:
                continue
            v = f.get("value") or {}
            out.append({"usuario": v.get("username"), "pubkey_hex": v.get("pubkey_hex"),
                        "registrada_por": v.get("registrada_por"), "ts": v.get("ts")})
        out.sort(key=lambda x: x.get("usuario", ""))
        return out

    # ── Signed-vote verification (P0 A5) ───────────────────────────────────────
    def _hash_proposal_revocation(self, value):
        from . import multisignatures as FM
        return FM.hash_proposal_revocation(
            value.get("key"), value.get("motivo"), value.get("categoria"),
            int(value.get("quorum") or 1), value.get("propuesta_por"), value.get("ts_propuesta"))

    def _hash_proposal_change_quorum(self, value):
        from . import multisignatures as FM
        return FM.hash_proposal_change_quorum(
            int(value.get("n") or 1), value.get("propuesta_por"),
            int(value.get("quorum_actual") or 1), value.get("ts_propuesta"))

    def _verified_voter_pubkey(self, domain, author, proposal_hash, signature_hex, ts_exp):
        """Verify vote signature + expiration against author's registered public key; return pubkey_hex."""
        from . import multisignatures as FM
        pub = self.public_key_for(author)
        if pub is None:
            raise ValueError(
                f"validator '{author}' has no registered public key (multisignature requires an active-scheme key)")
        if not isinstance(signature_hex, str) or not signature_hex:
            raise ValueError("vote has no signature")
        try:
            ts_exp = int(ts_exp)
        except (TypeError, ValueError) as err:
            raise ValueError("vote has no valid expiration (ts_exp)") from err
        if ts_exp <= int(time.time()):
            raise ValueError("vote has expired")
        if not FM.verify_vote(domain, proposal_hash, author, ts_exp, signature_hex, pub):
            raise ValueError("invalid signature for this proposal or validator")
        return pub

    def _verify_vote(self, domain, author, proposal_hash, signature_hex, ts_exp):
        """Fail closed: a vote is valid only if the validator has a registered public key,
        the signature is valid and bound to the proposal hash, and it has not expired."""
        self._verified_voter_pubkey(domain, author, proposal_hash, signature_hex, ts_exp)
        return True

    def _distinct_vote_pubkeys(self, votes):
        pubs = set()
        for u, v in (votes or {}).items():
            pub = (v or {}).get("pubkey_hex") or self.public_key_for(u)
            pubs.add(pub or f"user:{u}")
        return pubs

    def _record_distinct_vote(self, votes, proposal_by, author, voter_pub, vote_entry):
        """Enforce pubkey-level separation of duties and deduplication (#285 / V9); return distinct count."""
        proposer_pub = self.public_key_for(proposal_by) if proposal_by else None
        if proposer_pub is not None and proposer_pub == voter_pub:
            raise ValueError("the proposer public key cannot vote on their own proposal")
        voted_pubs = {
            ((v or {}).get("pubkey_hex") or self.public_key_for(u))
            for u, v in votes.items()
        } - {None}
        if voter_pub in voted_pubs:
            raise ValueError("this validator public key has already voted")
        entry = dict(vote_entry)
        entry["pubkey_hex"] = voter_pub
        votes[author] = entry
        return len(self._distinct_vote_pubkeys(votes))

    def propose_quorum_change(self, n, author=None):
        """Propose a new quorum n >= 1 after bootstrap. Create
        `quorum_cambio_pendiente`; execution requires the current quorum."""
        if isinstance(n, bool) or not isinstance(n, int) or n < 1:
            raise ValueError("quorum must be an integer >= 1")
        if self.conn.execute("SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum')").fetchone() is None:
            raise ValueError("quorum is not set; use set_revocation_quorum to bootstrap")
        if self.current_raw("quorum_cambio_pendiente") is not None:
            raise ValueError("a quorum change is already pending")
        author = author or "humano"
        # (issue #2 auditoría + #285) el nuevo quórum no puede exceder las pubkeys distintas registradas.
        n_val = len(self._distinct_registered_pubkeys())
        if n_val > 0 and n > n_val:
            raise ValueError(f"new quorum {n} exceeds the {n_val} registered validator(s)")
        quorum_actual = self.revocation_quorum()
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {"tipo": "cambio_quorum", "n": n, "propuesta_por": author,
                 "quorum_actual": quorum_actual, "votos": {}, "estado": "pendiente",
                 "ts_propuesta": ts_proposal}
        value["hash_propuesta"] = self._hash_proposal_change_quorum(value)
        version = self.write("quorum_cambio_pendiente", value, unit="", source="usuario",
                             verified=False, meta={"tipo": "cambio_quorum"})
        self.log_op("quorum_cambio.propuesta", key="quorum", session_id=author,
                    payload={"n": n, "quorum_actual": quorum_actual, "version": version})
        return {"n": n, "quorum_actual": quorum_actual, "propuesta_por": author,
                "n_votos": 0, "estado": "pendiente"}

    def vote_quorum_change(self, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves the change with an active-scheme
        signature. Apply the new quorum after reaching the current quorum; self-votes are
        disallowed. The vote append is CAS on the pending fact's version (no lost update)."""
        author = author or "humano"
        for _ in range(4):
            pend = self.current_raw("quorum_cambio_pendiente")
            if pend is None:
                raise ValueError("no quorum change is pending")
            value = dict(pend.get("value") or {})
            proposal_by = value.get("propuesta_por")
            quorum_actual = int(value.get("quorum_actual") or 1)
            n = int(value.get("n"))
            if proposal_by == author:
                raise ValueError("the proposer cannot vote on their own proposal")
            hash_proposal = value.get("hash_propuesta") or self._hash_proposal_change_quorum(value)
            voter_pub = self._verified_voter_pubkey(
                "voto_cambio_quorum", author, hash_proposal, signature_hex, ts_exp)
            votes = dict(value.get("votos") or {})
            if author in votes:
                raise ValueError("this user has already voted")
            n_distinct = self._record_distinct_vote(votes, proposal_by, author, voter_pub, {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "firma": signature_hex, "ts_exp": int(ts_exp),
                "hash_propuesta": hash_proposal,
            })
            new_value = dict(value)
            new_value["votos"] = votes
            alcanza = n_distinct >= quorum_actual
            if alcanza:
                new_value["estado"] = "aprobada"
                new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            version = self.write_cas("quorum_cambio_pendiente", new_value, pend["version"],
                                     unit="", source="usuario", verified=False,
                                     meta={"tipo": "cambio_quorum"})
            if version is None:
                continue
            self.log_op("quorum_cambio.voto", key="quorum", session_id=author,
                        payload={"n": n, "n_votos": n_distinct, "quorum_actual": quorum_actual,
                                 "alcanza_quorum": alcanza})
            if alcanza:
                c = self.conn
                c.execute("BEGIN IMMEDIATE")
                try:
                    self._append_log("set_revocation_quorum", "", -1, {
                        "pv": PAYLOAD_VER, "op": "set_revocation_quorum",
                        "autor": author, "quorum": n,
                    })
                    c.execute("INSERT INTO hcma_meta(k,v) VALUES('quorum_revocacion',?) "
                              "ON CONFLICT(k) DO UPDATE SET v=excluded.v", (str(n),))
                    c.execute("UPDATE hcma_meta SET v=? WHERE k='revocation_quorum'", (str(n),))
                    c.execute("COMMIT")
                except Exception:
                    c.execute("ROLLBACK")
                    raise
                self.log_op("quorum_cambio.ejecutado", key="quorum", session_id=author,
                            payload={"n": n, "votos": votes})
                return {"ejecutado": True, "n": n, "n_votos": n_distinct,
                        "quorum_actual": quorum_actual}
            return {"ejecutado": False, "n": n, "n_votos": n_distinct,
                    "quorum_actual": quorum_actual}
        raise ValueError("concurrent votes: could not apply vote after retries")

    def _pending_revocation(self, key):
        return self.current_raw("revocacion_pendiente:" + key)

    def propose_revocation(self, key, author=None, reason=None, category="otro"):
        """Propose deletion of key with a reason and category, creating an unverified
        `revocacion_pendiente:<key>` bookkeeping fact.

        The proposal is ALWAYS bound to the governed `revocation_quorum()`; a caller cannot
        override it (issue #111): a lower quorum would let a single actor execute deletion
        with fewer votes than the governed multisig requires."""
        if not isinstance(key, str) or not key:
            raise ValueError("key is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason for deletion is required")
        if category not in CATEGORIES_REVOCATION:
            category = "otro"
        author = author or "humano"
        q = self.revocation_quorum()
        if self.is_revoked(key):
            raise ValueError("key is already revoked")
        if self._pending_revocation(key) is not None:
            raise ValueError("a revocation is already pending for this key")
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {
            "tipo": "revocacion_pendiente",
            "key": key,
            "propuesta_por": author,
            "motivo": reason.strip(),
            "categoria": category,
            "quorum": q,
            "votos": {},
            "estado": "pendiente",
            "ts_propuesta": ts_proposal,
        }
        value["hash_propuesta"] = self._hash_proposal_revocation(value)
        version = self.write("revocacion_pendiente:" + key, value, unit="", source="usuario",
                             verified=False, meta={"tipo": "revocacion_pendiente"})
        self.log_op("revocacion.propuesta", key=key, session_id=author,
                    payload={"quorum": q, "version": version})
        return {"key": key, "quorum": q, "propuesta_por": author,
                "n_votos": 0, "estado": "pendiente", "version": version}

    def vote_revocation(self, key, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves deletion with a signed active-scheme
        vote. On quorum, execute delete() to create the tombstone and denylist. Recovery is
        idempotent: if quorum was reached but deletion did not run, execute it again.

        The vote append is a compare-and-swap on the pending fact's version (write_cas): if two
        validators vote concurrently, the loser re-reads and re-applies (no lost update)."""
        if not isinstance(key, str) or not key:
            raise ValueError("key is required")
        author = author or "humano"
        # Bounded retry: re-read the pending fact each iteration so a concurrent vote is not lost.
        for _ in range(4):
            pend = self._pending_revocation(key)
            if pend is None:
                raise ValueError("no revocation is pending for this key")
            value = dict(pend.get("value") or {})
            proposal_by = value.get("propuesta_por")
            quorum = int(value.get("quorum") or 1)
            reason = value.get("motivo", "")
            category = value.get("categoria", "otro")
            if category not in CATEGORIES_REVOCATION:
                category = "otro"
            if proposal_by == author:
                raise ValueError("the proposer cannot vote on their own proposal")
            hash_proposal = value.get("hash_propuesta") or self._hash_proposal_revocation(value)
            voter_pub = self._verified_voter_pubkey(
                "voto_revocacion", author, hash_proposal, signature_hex, ts_exp)
            if self.is_revoked(key):
                return {"key": key, "ejecutada": True, "ya_revocada": True,
                        "n_votos": len(self._distinct_vote_pubkeys(value.get("votos"))),
                        "quorum": quorum, "estado": "ejecutada"}
            votes = dict(value.get("votos") or {})
            if author in votes:
                # Already voted: if quorum was reached but not executed, retry deletion.
                n_existing = len(self._distinct_vote_pubkeys(votes))
                if n_existing >= quorum:
                    self.delete(key, author=proposal_by, reason=reason, category=category)
                    self.log_op("revocacion.ejecutada", key=key, session_id=author,
                                payload={"quorum": quorum, "votos": votes, "reintento": True})
                    return {"key": key, "ejecutada": True, "n_votos": n_existing,
                            "quorum": quorum, "estado": "ejecutada"}
                raise ValueError("this user has already voted")
            n_distinct = self._record_distinct_vote(votes, proposal_by, author, voter_pub, {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "firma": signature_hex, "ts_exp": int(ts_exp),
                "hash_propuesta": hash_proposal,
            })
            new_value = dict(value)
            new_value["votos"] = votes
            alcanza = n_distinct >= quorum
            if alcanza:
                new_value["estado"] = "aprobada"
                new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            version = self.write_cas("revocacion_pendiente:" + key, new_value, pend["version"],
                                     unit="", source="usuario", verified=False,
                                     meta={"tipo": "revocacion_pendiente"})
            if version is None:
                continue  # another validator voted concurrently: re-read and re-apply
            self.log_op("revocacion.voto", key=key, session_id=author,
                        payload={"version": version, "n_votos": n_distinct, "quorum": quorum,
                                 "alcanza_quorum": alcanza})
            if alcanza:
                self.delete(key, author=proposal_by, reason=reason, category=category)
                self.log_op("revocacion.ejecutada", key=key, session_id=author,
                            payload={"quorum": quorum, "votos": votes})
                return {"key": key, "ejecutada": True, "n_votos": n_distinct,
                        "quorum": quorum, "estado": "ejecutada"}
            return {"key": key, "ejecutada": False, "n_votos": n_distinct,
                    "quorum": quorum, "estado": "pendiente"}
        raise ValueError("concurrent votes: could not apply vote after retries")

    def pending_revocations(self):
        """List proposed and approved revocations that have not yet executed for the dashboard."""
        out = []
        for k in self.raw_keys("revocacion_pendiente:"):
            f = self.current_raw(k)
            if f is None:
                continue
            v = f.get("value") or {}
            if v.get("estado") == "ejecutada":
                continue
            # Already executed (tombstone/denylist exists): no attention is pending.
            if v.get("key") and self.is_revoked(v.get("key")):
                continue
            out.append({
                "key": v.get("key"),
                "propuesta_por": v.get("propuesta_por"),
                "motivo": v.get("motivo"),
                "categoria": v.get("categoria"),
                "quorum": v.get("quorum"),
                "hash_propuesta": v.get("hash_propuesta"),
                "votos": v.get("votos") or {},
                "n_votos": len(self._distinct_vote_pubkeys(v.get("votos"))),
                "estado": v.get("estado"),
                "ts_propuesta": v.get("ts_propuesta"),
            })
        out.sort(key=lambda x: x.get("ts_propuesta") or "")
        return out

    # ── Governed actions (quorum for actions degrading security) ──────────────
    # Reuse multisignature deletion machinery to propose a domain action such as incident
    # rehabilitation or tool approval. The monitor executes it on quorum; memory stores bookkeeping.
    def _hash_proposal_action_governed(self, value):
        from . import multisignatures as FM
        return FM.hash_proposal_action_governed(
            value.get("tipo_accion"), value.get("objetivo", value.get("objective")), value.get("motivo"),
            int(value.get("quorum") or 1), value.get("propuesta_por"),
            value.get("ts_propuesta"), value.get("payload"))

    def propose_governed_action(self, action_type, objective, author=None, reason=None,
                                  payload=None):
        """STEP 1: propose executing a GOVERNED ACTION on `objective`. Creates the internal fact
        `accion_gobernada:<hash>` (unverified, bookkeeping). Does NOT execute the domain: waits for
        N distinct validators (the proposer does not count). Returns {hash_propuesta, quorum, ...}.

        The proposal is ALWAYS bound to the governed `revocation_quorum()`; a caller cannot
        override it (issue #111)."""
        if not isinstance(action_type, str) or not action_type:
            raise ValueError("tipo_accion is required")
        if not isinstance(objective, str) or not objective:
            raise ValueError("objetivo is required")
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("reason for executing the action is required")
        author = author or "humano"
        q = self.revocation_quorum()
        ts_proposal = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        value = {
            "tipo": "accion_gobernada",
            "tipo_accion": action_type,
            "objetivo": objective,
            "propuesta_por": author,
            "motivo": reason.strip(),
            "payload": payload or {},
            "quorum": q,
            "votos": {},
            "estado": "pendiente",
            "ts_propuesta": ts_proposal,
        }
        value["hash_propuesta"] = self._hash_proposal_action_governed(value)
        version = self.write(GOVERNED_ACTION_PREFIX + value["hash_propuesta"], value, unit="",
                            source="usuario", verified=False,
                            meta={"tipo": "accion_gobernada"})
        self.log_op("accion_gobernada.propuesta", key=objective, session_id=author,
                    payload={"tipo_accion": action_type, "quorum": q, "version": version})
        return {"hash_propuesta": value["hash_propuesta"], "quorum": q,
                "propuesta_por": author, "n_votos": 0, "estado": "pendiente",
                "tipo_accion": action_type, "objetivo": objective}

    def _action_governed(self, proposal_hash):
        return self.current_raw(GOVERNED_ACTION_PREFIX + proposal_hash)

    def vote_governed_action(self, proposal_hash, author=None, signature_hex=None, ts_exp=None):
        """A validator other than the proposer approves with a signed active-scheme vote. On quorum, mark the action `aprobada` and return `ejecutable=True`; the monitor executes it and marks it complete. Idempotent when recovering an approved but unexecuted action.

        The vote append is a compare-and-swap on the pending fact's version (write_cas): if two
        validators vote concurrently, the loser re-reads and re-applies (no lost update)."""
        if not isinstance(proposal_hash, str) or not proposal_hash:
            raise ValueError("hash_propuesta is required")
        author = author or "humano"
        for _ in range(4):
            pend = self._action_governed(proposal_hash)
            if pend is None:
                raise ValueError("no governed action with that hash is pending")
            value = dict(pend.get("value") or {})
            proposal_by = value.get("propuesta_por")
            quorum = int(value.get("quorum") or 1)
            type_action = value.get("tipo_accion")
            objective = value.get("objetivo", value.get("objective"))
            payload = value.get("payload") or {}
            state = value.get("estado")
            if proposal_by == author:
                raise ValueError("the proposer cannot vote on their own proposal")
            if state == "ejecutada":
                return {"hash_propuesta": proposal_hash, "ejecutable": False, "ya_ejecutada": True,
                        "tipo_accion": type_action, "objetivo": objective, "quorum": quorum}
            hash_calc = value.get("hash_propuesta") or self._hash_proposal_action_governed(value)
            voter_pub = self._verified_voter_pubkey(
                "voto_accion_gobernada", author, hash_calc, signature_hex, ts_exp)
            votes = dict(value.get("votos") or {})
            if author in votes:
                n_existing = len(self._distinct_vote_pubkeys(votes))
                if n_existing >= quorum:
                    # Quorum reached but action not executed: recover.
                    return {"hash_propuesta": proposal_hash, "ejecutable": True,
                            "n_votos": n_existing, "quorum": quorum, "estado": state,
                            "tipo_accion": type_action, "objetivo": objective, "payload": payload,
                            "propuesta_por": proposal_by, "reintento": True}
                raise ValueError("this user has already voted")
            n_distinct = self._record_distinct_vote(votes, proposal_by, author, voter_pub, {
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "firma": signature_hex, "ts_exp": int(ts_exp),
                "hash_propuesta": hash_calc,
            })
            new_value = dict(value)
            new_value["votos"] = votes
            alcanza = n_distinct >= quorum
            if alcanza:
                new_value["estado"] = "aprobada"
                new_value["ts_aprobada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            version = self.write_cas(GOVERNED_ACTION_PREFIX + proposal_hash, new_value,
                                     pend["version"], unit="", source="usuario", verified=False,
                                     meta={"tipo": "accion_gobernada"})
            if version is None:
                continue  # another validator voted concurrently: re-read and re-apply
            self.log_op("accion_gobernada.voto", key=objective, session_id=author,
                        payload={"tipo_accion": type_action, "n_votos": n_distinct,
                                 "quorum": quorum, "alcanza_quorum": alcanza})
            return {"hash_propuesta": proposal_hash, "ejecutable": alcanza,
                    "n_votos": n_distinct, "quorum": quorum, "estado": new_value["estado"],
                    "tipo_accion": type_action, "objetivo": objective, "payload": payload,
                    "propuesta_por": proposal_by}
        raise ValueError("concurrent votes: could not apply vote after retries")

    def mark_governed_action_executed(self, proposal_hash, author=None, result=None):
        """After executing the domain action, the monitor marks it `aprobada` -> `ejecutada` and records the transition in the hash chain."""
        pend = self._action_governed(proposal_hash)
        if pend is None:
            return False
        value = dict(pend.get("value") or {})
        new_value = dict(value)
        new_value["estado"] = "ejecutada"
        new_value["resultado"] = result or {}
        new_value["ejecutada_por"] = author or "monitor"
        new_value["ts_ejecutada"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.write_cas(GOVERNED_ACTION_PREFIX + proposal_hash, new_value, pend["version"],
                       unit="", source="monitor", verified=False,
                       meta={"tipo": "accion_gobernada"})
        self.log_op("accion_gobernada.ejecutada", key=value.get("objetivo", ""),
                    session_id=author or "monitor",
                    payload={"tipo_accion": value.get("tipo_accion"), "objetivo": value.get("objetivo")})
        return True

    def pending_governed_actions(self):
        """List pending and approved governed actions that have not yet executed for the dashboard."""
        out = []
        for k in self.raw_keys(GOVERNED_ACTION_PREFIX):
            f = self.current_raw(k)
            if f is None:
                continue
            v = f.get("value") or {}
            if v.get("estado") == "ejecutada":
                continue
            out.append({
                "hash_propuesta": v.get("hash_propuesta"),
                "tipo_accion": v.get("tipo_accion"),
                "objective": v.get("objetivo", v.get("objective")),
                "propuesta_por": v.get("propuesta_por"),
                "motivo": v.get("motivo"),
                "quorum": v.get("quorum"),
                "votos": v.get("votos") or {},
                "n_votos": len(self._distinct_vote_pubkeys(v.get("votos"))),
                "estado": v.get("estado"),
                "ts_propuesta": v.get("ts_propuesta"),
            })
        out.sort(key=lambda x: x.get("ts_propuesta") or "")
        return out

