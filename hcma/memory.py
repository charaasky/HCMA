# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""GovernedMemory (vista del agente) + Operator (plano confiable).

Dos vistas del MISMO store, con privilegios distintos (dictamen de auditoría: la autoridad la
deriva el plano confiable, NUNCA la declara quien escribe):

- GovernedMemory — la vista que recibe el AGENTE. `write()` entra SIEMPRE como claim
  (source='base', verified=0, authority=0). Declarar source/verified/author/meta/derived_from es
  una escalada y levanta PermissionError. No escribe namespaces reservados y NO expone métodos de
  gobernanza (promote_claim/delete/register_pubkey/...).
- Operator       — el plano CONFIABLE (lo construye el host). Puede escribir con procedencia
  (source/verified), promover claims con su PROPIO nombre y ejecutar gobernanza.

ADVERTENCIA (modo research): todo corre en UN proceso. Esta separación es de API, no una frontera
de seguridad: código arbitrario en el mismo proceso puede abrir el .db directamente. La frontera
real es el modo `full` (monitor single-writer + Firecracker/vsock).
"""
from ._core.sqlite_memory import HCMAMemorySQLite as _HCMAMemorySQLite, is_private as _is_private
from ._core.sqlite_memory import is_inventory_key as _is_inventory_key
from ._core.agent_policy import agent_key_violation


class GovernedMemory:
    """Vista del AGENTE sobre el store gobernado: escribe claims, nunca autoridad."""

    MODES = ("research", "full")

    def __init__(self, path, mode="research", read_only=False, anchor_path=None):
        if mode not in self.MODES:
            raise ValueError(f"mode must be one of {self.MODES}, got {mode!r}")
        self.mode = mode
        self.path = path
        self._mem = _HCMAMemorySQLite(path, read_only=read_only, anchor_path=anchor_path)
        self._revoked_probe_counts = {}

    def write(self, key, value, unit="", session_id=None, *,
              source=None, author=None, verified=None, meta=None, derived_from=None):
        """Propone un claim (source='base', verified=0, authority=0).

        El agente NO declara procedencia ni autoridad: el monitor (o el Operator) las deriva.
        Pasar source/author/verified/meta/derived_from es una escalada -> PermissionError.
        """
        if any(v is not None for v in (source, author, verified, meta, derived_from)):
            raise PermissionError(
                "el agente no puede declarar source/author/verified/meta/derived_from")
        if not isinstance(key, str) or not key:
            raise ValueError("key must be a non-empty string")
        violacion = agent_key_violation(key)
        if violacion is not None:
            if violacion[0] == "reserved":
                raise PermissionError(violacion[1])
            raise ValueError(violacion[1])
        # (I13 anti-oracle) El agente no puede declarar intent='supersede' sobre una clave
        # revocada. Rechazar de forma uniforme ANTES de inspeccionar `value` elimina el oráculo
        # de confirmación sobre valores de baja entropía (p. ej. PINs) y oculta hash/motivo.
        if self._mem.is_revoked(key) and self._mem.memoized_intent(key) != "supersede":
            if not getattr(self._mem, "read_only", False):
                sid = str(session_id or "<anon>")
                probes = self._revoked_probe_counts.get((sid, key), 0) + 1
                self._revoked_probe_counts[(sid, key)] = probes
                if probes in (1, 5):
                    try:
                        self._mem.log_op("denylist.agent_blocked", key=key,
                                         session_id=session_id, payload={"probes": probes})
                    except Exception:
                        pass
            raise ValueError("write rejected: key is revoked (human governance required)")
        return self._mem.write(key, value, unit=unit, source="base", verified=False,
                               session_id=session_id)

    def current(self, key):
        """El hecho canónico (authority=1) para `key`, o None.

        El agente NO lee claves privadas (`u:<dueño>:<key>`): el scope por usuario es del plano
        confiable (Operator) o del monitor (full mode), nunca de la vista del agente (I9/IFC).
        """
        if _is_private(key):
            raise PermissionError("el agente no puede leer claves privadas (u:<usuario>:...)")
        if _is_inventory_key(key):
            raise PermissionError("el agente no puede leer claves de inventario (inventario:...)")
        return self._mem.current(key)

    def recall(self, query, top_k=5):
        """Gate determinista memory-first: RECALL_PURO / HIT_CONTEXTUAL / HIT_CLAIMED / NO_HIT.

        Scope: SOLO público. El agente no declara `usuario` (el scope por usuario es del Operator
        o del monitor); así research y full mode aplican la MISMA política I9."""
        from ._core.hcma_recall import resolve
        return resolve(query, self._mem, top_k=top_k)

    def search(self, query, top_k=5):
        """Búsqueda read-only de hechos canónicos (scope PÚBLICO; sin `usuario`)."""
        return self._mem.search(query, top_k=top_k)

    def search_claimed(self, query, top_k=5):
        """Búsqueda read-only de claims (scope PÚBLICO; sin `usuario`)."""
        return self._mem.search_claimed(query, top_k=top_k)

    def verify(self):
        """Replay de la cadena de hash + reconciliación -> {ok, problemas}."""
        r = dict(self._mem.verify())
        if self.mode == "full" and not getattr(self._mem, "anchor_path", ""):
            r["ok"] = False
            r.setdefault("problemas", []).append({
                "tipo": "sin_ancla_externa",
                "detalle": "full mode requires an external anchor"})
        return r

    def close(self):
        self._mem.close()

    # Sin __getattr__: el agente NO alcanza promote_claim/delete/register_pubkey/etc.


class Operator:
    """Plano CONFIABLE (host): escribe con procedencia y gobierna."""

    def __init__(self, path, name, read_only=False, anchor_path=None):
        if not isinstance(name, str) or not name.strip():
            raise ValueError("Operator requires a non-empty name")
        self.name = name.strip()
        self.path = path
        self._mem = _HCMAMemorySQLite(path, read_only=read_only, anchor_path=anchor_path)

    def write(self, key, value, source="ingeniero", verified=True, unit="",
              meta=None, derived_from=None, session_id=None):
        """Escribe un hecho con procedencia explícita (el plano confiable decide la autoridad)."""
        return self._mem.write(key, value, unit=unit, source=source, verified=verified,
                               meta=meta, derived_from=derived_from, session_id=session_id)

    def promote_claim(self, key, claimed_version, evidence=None, session_id=None,
                      expected_value_hash=None, admin_override=False):
        """Promueve un claim a verified usando el nombre del OPERATOR como autor (no acepta otro)."""
        return self._mem.promote_claim(key, claimed_version, self.name,
                                       evidence=evidence, session_id=session_id,
                                       expected_value_hash=expected_value_hash,
                                       admin_override=admin_override)

    def ratify_skill(self, skill_id, candidate_version=None, note="", session_id=None,
                     expected_value_hash=None):
        """Ratifica una skill candidata unverified usando el nombre del OPERATOR como autor (#295)."""
        return self._mem.ratify_skill(skill_id, candidate_version=candidate_version,
                                      author=self.name, note=note, session_id=session_id,
                                      expected_value_hash=expected_value_hash)

    def current(self, key):
        return self._mem.current(key)

    def verify(self):
        return self._mem.verify()

    def close(self):
        self._mem.close()

    def __getattr__(self, name):
        # El plano confiable puede gobernar (delete, register_pubkey, propose_revocation, …).
        return getattr(self._mem, name)
