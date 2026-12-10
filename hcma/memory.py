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
import os
import sys

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_SCRIPTS = os.path.join(_REPO, "architecture", "scripts")
if _SCRIPTS not in sys.path:
    sys.path.insert(0, _SCRIPTS)

from sqlite_memory import HCMAMemorySQLite as _HCMAMemorySQLite  # noqa: E402
from monitor_facade import RESERVADOS_AGENTE as _RESERVADOS  # noqa: E402
from monitor_facade import _norm_key_guard as _guard  # noqa: E402


class GovernedMemory:
    """Vista del AGENTE sobre el store gobernado: escribe claims, nunca autoridad."""

    MODES = ("research", "full")

    def __init__(self, path, mode="research", read_only=False, anchor_path=None):
        if mode not in self.MODES:
            raise ValueError(f"mode must be one of {self.MODES}, got {mode!r}")
        self.mode = mode
        self.path = path
        self._mem = _HCMAMemorySQLite(path, read_only=read_only, anchor_path=anchor_path)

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
        if _guard(key).startswith(_RESERVADOS):
            raise PermissionError(f"namespace reservado: {key.split(':', 1)[0]}")
        return self._mem.write(key, value, unit=unit, source="base", verified=False,
                               session_id=session_id)

    def current(self, key):
        """El hecho canónico (authority=1) para `key`, o None."""
        return self._mem.current(key)

    def recall(self, query, top_k=5, usuario=None):
        """Gate determinista memory-first: RECALL_PURO / HIT_CONTEXTUAL / HIT_CLAIMED / NO_HIT."""
        from hcma_recall import resolve
        return resolve(query, self._mem, top_k=top_k, usuario=usuario)

    def search(self, query, top_k=5, usuario=None):
        """Búsqueda read-only de hechos canónicos (scope público + privado de `usuario`)."""
        return self._mem.search(query, top_k=top_k, usuario=usuario)

    def search_claimed(self, query, top_k=5, usuario=None):
        """Búsqueda read-only de claims (scope público + privado de `usuario`)."""
        return self._mem.search_claimed(query, top_k=top_k, usuario=usuario)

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

    def promote_claim(self, key, claimed_version, evidence=None, session_id=None):
        """Promueve un claim a verified usando el nombre del OPERATOR como autor (no acepta otro)."""
        return self._mem.promote_claim(key, claimed_version, self.name,
                                       evidence=evidence, session_id=session_id)

    def current(self, key):
        return self._mem.current(key)

    def verify(self):
        return self._mem.verify()

    def close(self):
        self._mem.close()

    def __getattr__(self, name):
        # El plano confiable puede gobernar (delete, register_pubkey, propose_revocation, …).
        return getattr(self._mem, name)
