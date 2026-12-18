#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""mcp_ingestor.py — ingestor M3: proyección del resultado MCP a hechos `observed`.

Dictamen Fable 5.2 (M3): el daemon devuelve bytes+hash (nunca escribe el store); el MONITOR fija
fuente/keys/verified=0 y proyecta. Dos capas:

  snapshot  mcp_obs:<server>:<tool>:<args_hash>  -> {payload_hash, n_bytes}   (content-addressed)
  registro  mcp:<server>:<tool>:<record_id>      -> proyección tipada (dict)  (derived_from=snapshot)

Guardrails (Fable M3):
  - SOLO estructura: campos proyectados por la receta (allowlist), de tipos permitidos (número
    finito, bool, string corto NFC). NO texto libre largo, NO imágenes/recursos embebidos, NO
    dicts/listas anidados, NO None, NO NaN/inf.
  - Si la estructura no coincide (no hay array, tipo/tamaño inválido), se rechaza la CORRIDA ENTERA
    (no parcial).
  - Todo entra por `write(source='mcp:<server>:<tool>', verified=False)` => cae en la rama
    `observed` de M0 (idempotente + stale automático).
"""
import hashlib
import json
import math
import os
import re
import sys
import unicodedata

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# id de registro: allowlist positiva, acotado. Sin metadatos de red ni espacios.
_RE_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}\Z")
# control / bidi / zero-width (superficie de inyección): rechazadas en strings
_RE_CHARS_RAROS = re.compile(r"[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]")
_MAX_STR = 200


def _navegar(obj, path):
    """Navega una ruta JSON dot-separated. Lanza ValueError si no existe o no es dict."""
    cur = obj
    for seg in (path or "").split("."):
        if not seg:
            continue
        if not isinstance(cur, dict) or seg not in cur:
            raise ValueError("ruta '%s' no encontrada" % path)
        cur = cur[seg]
    return cur


def _sin_chars_raros(s):
    return unicodedata.is_normalized("NFC", s) and _RE_CHARS_RAROS.search(s) is None


def _allowed_value(v):
    """True solo si `v` es un escalar permitido: bool, número finito o string corto NFC."""
    if isinstance(v, bool):
        return True
    if isinstance(v, (int, float)):
        return math.isfinite(v)  # rechaza NaN/inf (y bool ya fue despachado arriba)
    if isinstance(v, str):
        return len(v) <= _MAX_STR and _sin_chars_raros(v)
    return False  # None / dict / list / otros


def _record_id(reg, id_campo):
    """record_id del registro: campo `id_campo` validado, o hash canónico del registro."""
    if id_campo:
        v = reg.get(id_campo)
        if not isinstance(v, str) or not _RE_ID.match(v):
            raise ValueError("id_campo '%s' no produce un id válido: %r" % (id_campo, v))
        return v
    return hashlib.sha256(json.dumps(reg, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:32]


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'contenido': 'content', 'recetas_pineadas': 'pinned_recipes'}


def _accept_legacy_api_keywords(function):
    """Accept historical keyword names without changing serialized fields."""
    @_api_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_API_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


@_accept_legacy_api_keywords
def ingest(m, content, pinned_recipes):
    """Proyecta el contenido del daemon ingest y escribe las dos capas.

    contenido = [{server_id, tool, result}] (el `result` JSON-RPC ya parseado).
    recetas_pineadas = {server_id: {tool: {proyeccion, args, ...}}} (snapshot_recetas del catálogo).
    Devuelve {ok, escritos, registros}. Lanza ValueError ante estructura/tipo inválido (rechaza
    toda la corrida: no hay escritura parcial)."""
    # Fase 1 (validación + plan): validar TODA la corrida ANTES de escribir nada. Un registro
    # inválido (o receta no pineada / result malformado) rechaza la corrida entera sin dejar
    # snapshot ni registros previos escritos (contrato "no parcial").
    plan = []
    for item in content:
        sid = item.get("server_id")
        tool = item.get("tool")
        result = item.get("result")
        recipe = (pinned_recipes.get(sid) or {}).get(tool)
        if recipe is None:
            raise ValueError("receta no pineada: %s/%s" % (sid, tool))
        if not isinstance(result, dict):
            raise ValueError("result MCP no es objeto: %s/%s" % (sid, tool))
        proy = recipe.get("proyeccion") or {}
        list_field = proy.get("campo_lista")
        if not list_field:
            raise ValueError("receta sin proyeccion.campo_lista: %s/%s" % (sid, tool))
        id_campo = proy.get("id_campo")
        campos = proy.get("campos") or []
        arr = _navegar(result, list_field)
        if not isinstance(arr, list):
            raise ValueError("campo_lista no apunta a un array: %s/%s -> %s" % (sid, tool, list_field))
        # snapshot content-addressed (key por args_hash de la receta)
        args_hash = hashlib.sha256(
            json.dumps(recipe.get("args") or {}, sort_keys=True, ensure_ascii=False, default=str).encode()).hexdigest()[:32]
        snap_key = "mcp_obs:%s:%s:%s" % (sid, tool, args_hash)
        payload = json.dumps(result, sort_keys=True, ensure_ascii=False, default=str)
        # content-addressing del payload (dedup/integridad); NO es hash de secretos/credenciales.
        payload_hash = hashlib.sha256(payload.encode()).hexdigest()  # lgtm[py/weak-sensitive-data-hashing]
        snap_value = {"payload_hash": payload_hash, "n_bytes": len(payload.encode("utf-8"))}
        records = []
        for reg in arr:
            if not isinstance(reg, dict):
                raise ValueError("registro no es dict: %s/%s" % (sid, tool))
            rid = _record_id(reg, id_campo)
            projected = {}
            for c in campos:
                if c not in reg:
                    continue
                if not _allowed_value(reg[c]):
                    raise ValueError("campo inválido (tipo/tamaño): %s.%s = %r" % (sid, c, reg[c]))
                projected[c] = reg[c]
            records.append(("mcp:%s:%s:%s" % (sid, tool, rid), projected))
        plan.append((sid, tool, snap_key, snap_value, records))

    # Fase 2 (escritura): solo tras validar TODO; recién acá se toca el store.
    escritos = []
    for sid, tool, snap_key, snap_value, records in plan:
        snap_v = m.write(snap_key, snap_value,
                         unit="", source="mcp:%s:%s" % (sid, tool), verified=False)
        for rec_key, projected in records:
            m.write(rec_key, projected, unit="", source="mcp:%s:%s" % (sid, tool),
                    verified=False, derived_from={snap_key: snap_v})
            escritos.append(rec_key)
    return {"ok": True, "escritos": len(escritos), "registros": escritos}


# Preserve the original public API for existing callers.
ingestar = ingest
legacy_ingestar = ingestar


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    recipes = {"proveedor-docs": {"search_docs": {
        "args": {"q": "hola"},
        "proyeccion": {"campo_lista": "structuredContent.resultados", "id_campo": "id",
                       "campos": ["nombre", "precio", "activo"]},
    }}}
    sample_content = [{"server_id": "proveedor-docs", "tool": "search_docs",
                  "result": {"structuredContent": {"resultados": [
                      {"id": "doc-1", "nombre": "Manual", "precio": 12.5, "activo": True}]}}}]
    r = ingest(m, sample_content, recipes)
    print("ingesta:", r)
    print("registro:", m.current_raw("mcp:proveedor-docs:search_docs:doc-1")["value"])
    print("fuente:", m.current_raw("mcp:proveedor-docs:search_docs:doc-1")["fuente"])
    print("derived_from:", m.current_raw("mcp:proveedor-docs:search_docs:doc-1")["derived_from"])
