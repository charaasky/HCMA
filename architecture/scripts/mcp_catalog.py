#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""mcp_catalog.py — catálogo GOBERNADO de servidores y tools MCP (sin red).

Dictamen Fable 5.2 (M1): antes de que exista un daemon de egreso MCP, debe existir el catálogo
gobernado que decide QUÉ tool de QUÉ server es invocable, con el MISMO patrón de ciclo de vida
single-writer/CAS que tool_lifecycle.py. La red (host/credencial) NO vive acá: vive en un archivo
root-owned (/etc/hcma/mcp.json) que solo lee el daemon de egreso. Acá solo se gobierna el CONTRATO
de la tool (server_id, tool, schema pineado, descripción, riesgo, estado).

Namespaces:
  mcp:<server_id>:server           -> {server_id, estado, descripcion, ...}
  mcp:<server_id>:tool:<tool>      -> {server_id, tool, hash_schema, input_schema, descripcion,
                                       riesgo, estado, ...}

Estados:
  server:  descubierto -> pineado -> revocado
  tool:    descubierta -> pineada -> deriva | revocada     (deriva -> pineada = re-pinear)

El hash cubre {name, description, inputSchema} (la DESCRIPCIÓN es el vector de inyección de prompt:
si el operador la cambia, el hash cambia y el daemon rechaza tools/call por deriva). Se guarda el
schema pineado (no solo el hash) para poder re-verificar y auditar.
"""
import hashlib
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import canonical_intent as IC  # noqa: E402  (single source del allowlist de IDs/hash)

_ID_RE = IC._MCP_ID_RE
_TOOL_RE = IC._MCP_TOOL_RE
_HASH_RE = IC._MCP_HASH_RE

MCP_PREFIX = "mcp:"
SERVER_SUFFIX = ":server"
TOOL_SUFFIX = ":tool:"
RECIPE_PREFIX = "mcp_receta:"   # recetas de INGESTA (distintas de tools de consulta)

# ── server states ────────────────────────────────────────────────────────────
SERVER_DISCOVERED = "descubierto"
SERVER_PINNED = "pineado"
SERVER_REVOKED = "revocado"

# ── tool states ──────────────────────────────────────────────────────────────
TOOL_DISCOVERED = "descubierta"
TOOL_PINNED = "pineada"
TOOL_DRIFTED = "deriva"
TOOL_REVOKED = "revocada"

# transiciones legales (single-writer)
S_TRANS = {
    SERVER_DISCOVERED: {SERVER_PINNED, SERVER_REVOKED},
    SERVER_PINNED: {SERVER_REVOKED},
    SERVER_REVOKED: set(),
}
T_TRANS = {
    TOOL_DISCOVERED: {TOOL_PINNED, TOOL_REVOKED},
    TOOL_PINNED: {TOOL_DRIFTED, TOOL_REVOKED},
    TOOL_DRIFTED: {TOOL_PINNED, TOOL_REVOKED},
    TOOL_REVOKED: set(),
}

VALID_RISKS = (0, 1, 2)


import functools as _api_compat_functools

_LEGACY_API_KEYWORDS = {'autor_humano': 'human_author', 'riesgo': 'risk', 'descripcion': 'description', 'motivo': 'reason', 'autor': 'author'}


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
def hash_tool(tool, description, input_schema):
    """Digest determinista del CONTRATO de la tool: {name, description, inputSchema}.

    La descripción es la superficie de inyección de prompt (el LLM la lee); entra al hash para que
    cualquier edición silenciosa de la descripción/schema sea detectada como deriva por el daemon."""
    obj = {"name": tool, "description": description or "", "inputSchema": input_schema or {}}
    d = hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()
    return "sha256:" + d


@_accept_legacy_api_keywords
def hash_recipe(tool, description, input_schema, output_schema):
    """Digest del CONTRATO de una RECETA de ingesta: {name, description, inputSchema, outputSchema}.

    A diferencia de la tool de consulta (que solo necesita la entrada), la ingesta depende del
    CONTRATO DE SALIDA: el server puede cambiar la forma de lo que devuelve sin generar deriva en
    la consulta. Incluirlo en el hash hace que cualquier cambio de outputSchema sea deriva => deny."""
    obj = {"name": tool, "description": description or "",
           "inputSchema": input_schema or {}, "outputSchema": output_schema or {}}
    d = hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()
    return "sha256:" + d


def _server_key(server_id):
    return MCP_PREFIX + server_id + SERVER_SUFFIX


def _tool_key(server_id, tool):
    return MCP_PREFIX + server_id + TOOL_SUFFIX + tool


def _validate_ids(server_id, tool=None):
    if not isinstance(server_id, str) or not _ID_RE.match(server_id):
        raise ValueError("invalid server_id: %r" % (server_id,))
    if tool is not None and (not isinstance(tool, str) or not _TOOL_RE.match(tool)):
        raise ValueError("invalid tool: %r" % (tool,))


def _validate_risk(risk):
    if isinstance(risk, bool) or risk not in VALID_RISKS:
        raise ValueError("invalid risk: %r (must be 0|1|2)" % (risk,))


def _validate_schema(input_schema):
    if not isinstance(input_schema, dict):
        raise ValueError("input_schema must be a dictionary")


def _read(m, key):
    f = m.current_raw(key)
    return f.get("value") if f else None


@_accept_legacy_api_keywords
def _transition(m, key, hacia, author, extra, op, trans):
    """Transición legal con CAS + journal (mismo patrón que tool_lifecycle)."""
    f = m.current_raw(key)
    if f is None:
        m.log_op("mcp." + op + ".rechazo", key=key, session_id=author,
                 payload={"razon": "inexistente"})
        return False
    t = f.get("value") or {}
    since = t.get("estado")
    if since not in trans or hacia not in trans.get(since, set()):
        m.log_op("mcp." + op + ".rechazo", key=key, session_id=author,
                 payload={"razon": "transicion_ilegal", "desde": since, "hacia": hacia})
        return False
    new_value = dict(t)
    new_value["estado"] = hacia
    new_value.update(extra)
    version = m.write_cas(key, new_value, f["version"], unit="", source="monitor",
                          verified=False, meta={"tipo": "mcp_catalogo"})
    if version is None:
        m.log_op("mcp." + op + ".rechazo", key=key, session_id=author,
                 payload={"razon": "carrera_version"})
        return False
    m.log_op("mcp." + op, key=key, session_id=author,
             payload={"hacia": hacia, "version": version, **extra})
    return True


# ── server ───────────────────────────────────────────────────────────────────
@_accept_legacy_api_keywords
def discover_server(m, server_id, description="", session_id=""):
    """OPERADOR/agente: registra un server (create-only -> descubierto). No lo pineo solo."""
    _validate_ids(server_id)
    key = _server_key(server_id)
    if _read(m, key) is not None:
        m.log_op("mcp.descubrir_server.rechazo", key=key, session_id=session_id,
                 payload={"razon": "ya_registrado"})
        raise ValueError("server MCP '%s' already registered" % server_id)
    value = {"server_id": server_id, "estado": SERVER_DISCOVERED,
             "descripcion": description or "", "descubierto_por": session_id or "operador"}
    version = m.write(key, value, unit="", source="monitor", verified=False,
                      meta={"tipo": "mcp_catalogo"})
    m.log_op("mcp.descubrir_server", key=key, session_id=session_id,
             payload={"version": version})
    return key


@_accept_legacy_api_keywords
def pin_server(m, server_id, human_author):
    """HUMANO: descubierto -> pineado."""
    _validate_ids(server_id)
    return _transition(m, _server_key(server_id), SERVER_PINNED, human_author,
                       {"pineado_por": human_author}, "pinear_server", S_TRANS)


@_accept_legacy_api_keywords
def revoke_server(m, server_id, human_author, reason=""):
    """HUMANO: cualquier estado -> revocado. Cascada: marca stale TODO lo ingerido de ese server."""
    _validate_ids(server_id)
    ok = _transition(m, _server_key(server_id), SERVER_REVOKED, human_author,
                     {"revocado_por": human_author, "motivo_revocacion": reason},
                     "revocar_server", S_TRANS)
    if ok:
        m.mark_stale_source("mcp:%s:" % server_id, session_id=human_author)
    return ok


def is_server_pinned(m, server_id):
    """DERIVADO fail-closed: True solo si el server está PINEADO."""
    t = _read(m, _server_key(server_id))
    return bool(t and t.get("estado") == SERVER_PINNED)


# ── tool ─────────────────────────────────────────────────────────────────────
@_accept_legacy_api_keywords
def register_tool(m, server_id, tool, input_schema, description="", risk=1, session_id=""):
    """OPERADOR: registra una tool candidata (create-only -> descubierta). No ejecutable aún."""
    _validate_ids(server_id, tool)
    _validate_risk(risk)
    _validate_schema(input_schema)
    key = _tool_key(server_id, tool)
    if _read(m, key) is not None:
        m.log_op("mcp.register_tool.rechazo", key=key, session_id=session_id,
                 payload={"razon": "ya_registrada"})
        raise ValueError("tool MCP '%s/%s' already registered" % (server_id, tool))
    value = {"server_id": server_id, "tool": tool, "estado": TOOL_DISCOVERED,
             "hash_schema": hash_tool(tool, description, input_schema),
             "input_schema": input_schema, "descripcion": description or "",
             "riesgo": risk, "registrada_por": session_id or "operador"}
    version = m.write(key, value, unit="", source="monitor", verified=False,
                      meta={"tipo": "mcp_catalogo"})
    m.log_op("mcp.register_tool", key=key, session_id=session_id,
             payload={"version": version, "hash_schema": value["hash_schema"]})
    return key


@_accept_legacy_api_keywords
def pin_tool(m, server_id, tool, input_schema, description="", risk=1, human_author=""):
    """HUMANO: pineo el CONTRATO exacto (descubierta|deriva -> pineada). Recalcula el hash."""
    _validate_ids(server_id, tool)
    _validate_risk(risk)
    _validate_schema(input_schema)
    hs = hash_tool(tool, description, input_schema)
    return _transition(m, _tool_key(server_id, tool), TOOL_PINNED, human_author,
                       {"hash_schema": hs, "input_schema": input_schema,
                        "descripcion": description or "", "riesgo": risk,
                        "pineada_por": human_author}, "pinear_tool", T_TRANS)


@_accept_legacy_api_keywords
def mark_drift(m, server_id, tool, author="detector", reason=""):
    """DETECTOR/daemon: pineada -> deriva (el schema observado difiere del pineado)."""
    _validate_ids(server_id, tool)
    return _transition(m, _tool_key(server_id, tool), TOOL_DRIFTED, author,
                       {"deriva_detectada_por": author, "motivo_deriva": reason},
                       "marcar_deriva", T_TRANS)


@_accept_legacy_api_keywords
def revoke_tool(m, server_id, tool, human_author, reason=""):
    """HUMANO: cualquier estado -> revocada. Cascada: marca stale TODO lo ingerido de esa tool."""
    _validate_ids(server_id, tool)
    ok = _transition(m, _tool_key(server_id, tool), TOOL_REVOKED, human_author,
                     {"revocada_por": human_author, "motivo_revocacion": reason},
                     "revocar_tool", T_TRANS)
    if ok:
        m.mark_stale_source("mcp:%s:%s" % (server_id, tool), exact=True, session_id=human_author)
    return ok


def is_tool_pinned(m, server_id, tool):
    """DERIVADO fail-closed: True solo si la tool está PINEADA (consumible por el daemon)."""
    t = _read(m, _tool_key(server_id, tool))
    return bool(t and t.get("estado") == TOOL_PINNED)


def list_tools(m):
    """CMDB: todos los servers y tools registrados con su estado/procedencia."""
    out = []
    for k in m.raw_keys(MCP_PREFIX):
        if not k.startswith(MCP_PREFIX):
            continue
        val = _read(m, k)
        if val:
            out.append(val)
    out.sort(key=lambda x: (x.get("server_id", ""), x.get("tool", "\x00")))
    return out


def snapshot_pinned(m):
    """Snapshot SOLO de lo pineado (para materializar en /etc/hcma/mcp.json, root).

    Devuelve {servers: {server_id: {...}}, tools: {server_id: {tool: {...}}}}. Un server/tool
    NO pineado NO aparece (default-deny). El daemon de egreso lee ESTE snapshot (materializado
    como root) para validar hash_schema ANTES de tools/call."""
    servers, tools = {}, {}
    for item in list_tools(m):
        sid = item.get("server_id")
        if "tool" in item and item.get("tool"):
            if item.get("estado") == TOOL_PINNED:
                tools.setdefault(sid, {})[item["tool"]] = {
                    "hash_schema": item.get("hash_schema"),
                    "input_schema": item.get("input_schema"),
                    "descripcion": item.get("descripcion"),
                    "riesgo": item.get("riesgo"),
                }
        else:
            if item.get("estado") == SERVER_PINNED:
                servers[sid] = {"server_id": sid, "descripcion": item.get("descripcion")}
    return {"servers": servers, "tools": tools}


# ── recetas de ingesta (M1, dictamen Fable) ─────────────────────────────────
# Una receta fija el CONTRATO COMPLETO de una ingesta desde un MCP: server/tool, schemas (entrada
# y salida), args FIJAS (no elegidas por el LLM), proyección, plantilla de key, ttl y topes. Solo
# un humano la cura y la pinea; deriva del outputSchema => deny. El hash cubre la SALIDA (lo que
# importa para ingestar).
RECIPE_LIMIT_KEYS = ("max_bytes", "max_registros")


def _validate_recipe(input_schema, output_schema, args, ttl, topes):
    _validate_schema(input_schema)
    _validate_schema(output_schema)
    if not isinstance(args, dict):
        raise ValueError("args must be a complete dictionary (without summaries)")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
        raise ValueError("invalid ttl (integer > 0)")
    if topes is not None:
        if not isinstance(topes, dict):
            raise ValueError("limits must be a dictionary")
        for k in RECIPE_LIMIT_KEYS:
            if k in topes and (not isinstance(topes[k], int) or isinstance(topes[k], bool) or topes[k] <= 0):
                raise ValueError("invalid limit: %s" % k)


def _recipe_key(server_id, tool):
    return RECIPE_PREFIX + server_id + ":" + tool


@_accept_legacy_api_keywords
def register_recipe(m, server_id, tool, input_schema, output_schema, args,
                     proyeccion=None, plantilla_key=None, ttl=3600, topes=None,
                     description="", session_id=""):
    """OPERADOR: registra una receta candidata (create-only -> descubierta). No ejecutable aún."""
    _validate_ids(server_id, tool)
    _validate_recipe(input_schema, output_schema, args, ttl, topes)
    key = _recipe_key(server_id, tool)
    if _read(m, key) is not None:
        m.log_op("mcp.register_recipe.rechazo", key=key, session_id=session_id,
                 payload={"razon": "ya_registrada"})
        raise ValueError("MCP recipe '%s/%s' already registered" % (server_id, tool))
    value = {"kind": "receta", "server_id": server_id, "tool": tool,
             "estado": TOOL_DISCOVERED,
             "hash_schema": hash_recipe(tool, description, input_schema, output_schema),
             "input_schema": input_schema, "output_schema": output_schema,
             "args": args, "proyeccion": proyeccion or {},
             "plantilla_key": plantilla_key or "", "ttl": ttl,
             "topes": topes or {"max_bytes": 1 << 20, "max_registros": 100},
             "descripcion": description or "", "registrada_por": session_id or "operador"}
    version = m.write(key, value, unit="", source="monitor", verified=False,
                      meta={"tipo": "mcp_receta"})
    m.log_op("mcp.register_recipe", key=key, session_id=session_id,
             payload={"version": version, "hash_schema": value["hash_schema"]})
    return key


@_accept_legacy_api_keywords
def pin_recipe(m, server_id, tool, input_schema, output_schema, args,
                  proyeccion=None, plantilla_key=None, ttl=3600, topes=None,
                  description="", human_author=""):
    """HUMANO: pineo el CONTRATO exacto de la receta (descubierta|deriva -> pineada)."""
    _validate_ids(server_id, tool)
    _validate_recipe(input_schema, output_schema, args, ttl, topes)
    hs = hash_recipe(tool, description, input_schema, output_schema)
    return _transition(m, _recipe_key(server_id, tool), TOOL_PINNED, human_author,
                       {"hash_schema": hs, "input_schema": input_schema,
                        "output_schema": output_schema, "args": args,
                        "proyeccion": proyeccion or {}, "plantilla_key": plantilla_key or "",
                        "ttl": ttl, "topes": topes or {"max_bytes": 1 << 20, "max_registros": 100},
                        "descripcion": description or "", "pineada_por": human_author},
                       "pinear_receta", T_TRANS)


@_accept_legacy_api_keywords
def mark_recipe_drift(m, server_id, tool, author="detector", reason=""):
    """DETECTOR/ingestor: pineada -> deriva (outputSchema observado difiere del pineado)."""
    _validate_ids(server_id, tool)
    return _transition(m, _recipe_key(server_id, tool), TOOL_DRIFTED, author,
                       {"deriva_detectada_por": author, "motivo_deriva": reason},
                       "marcar_deriva_receta", T_TRANS)


@_accept_legacy_api_keywords
def revoke_recipe(m, server_id, tool, human_author, reason=""):
    """HUMANO: cualquier estado -> revocada."""
    _validate_ids(server_id, tool)
    return _transition(m, _recipe_key(server_id, tool), TOOL_REVOKED, human_author,
                       {"revocada_por": human_author, "motivo_revocacion": reason},
                       "revocar_receta", T_TRANS)


def is_recipe_pinned(m, server_id, tool):
    """DERIVADO fail-closed: True solo si la receta está PINEADA (consumible por la ingesta)."""
    t = _read(m, _recipe_key(server_id, tool))
    return bool(t and t.get("estado") == TOOL_PINNED)


def list_recipes(m):
    """Recetas registradas (todas), con su estado/procedencia."""
    out = []
    for k in m.raw_keys(RECIPE_PREFIX):
        val = _read(m, k)
        if val:
            out.append(val)
    out.sort(key=lambda x: (x.get("server_id", ""), x.get("tool", "")))
    return out


def snapshot_recipes(m):
    """Snapshot SOLO de recetas PINEADAS, para el manifiesto de ingesta (M2/M3)."""
    out = {}
    for r in list_recipes(m):
        if r.get("estado") == TOOL_PINNED:
            sid, tool = r["server_id"], r["tool"]
            out.setdefault(sid, {})[tool] = {
                "hash_schema": r.get("hash_schema"),
                "input_schema": r.get("input_schema"),
                "output_schema": r.get("output_schema"),
                "args": r.get("args"),
                "proyeccion": r.get("proyeccion"),
                "plantilla_key": r.get("plantilla_key"),
                "ttl": r.get("ttl"),
                "topes": r.get("topes"),
                "descripcion": r.get("descripcion"),
            }
    return out


# Retain historical callable names for existing integrations.
descubrir_server = discover_server
legacy_descubrir_server = descubrir_server
pinear_server = pin_server
legacy_pinear_server = pinear_server
revocar_server = revoke_server
legacy_revocar_server = revocar_server
esta_pineado_server = is_server_pinned
legacy_esta_pineado_server = esta_pineado_server
pinear_tool = pin_tool
legacy_pinear_tool = pinear_tool
marcar_deriva = mark_drift
legacy_marcar_deriva = marcar_deriva
revocar_tool = revoke_tool
legacy_revocar_tool = revocar_tool
esta_pineada = is_tool_pinned
legacy_esta_pineada = esta_pineada
snapshot_pineado = snapshot_pinned
legacy_snapshot_pineado = snapshot_pineado
pinear_receta = pin_recipe
legacy_pinear_receta = pinear_receta
marcar_deriva_receta = mark_recipe_drift
legacy_marcar_deriva_receta = marcar_deriva_receta
revocar_receta = revoke_recipe
legacy_revocar_receta = revocar_receta
esta_pineada_receta = is_recipe_pinned
legacy_esta_pineada_receta = esta_pineada_receta
snapshot_recetas = snapshot_recipes
legacy_snapshot_recetas = snapshot_recetas


# Historical function names remain available.
hash_receta = hash_recipe
legacy_hash_receta = hash_receta


# Historical exported constant names.
PREFIJO = MCP_PREFIX
LEGACY_PREFIJO = PREFIJO
SUFIJO_SERVER = SERVER_SUFFIX
LEGACY_SUFIJO_SERVER = SUFIJO_SERVER
SUFIJO_TOOL = TOOL_SUFFIX
LEGACY_SUFIJO_TOOL = SUFIJO_TOOL
PREFIJO_RECETA = RECIPE_PREFIX
LEGACY_PREFIJO_RECETA = PREFIJO_RECETA
S_DESCUBIERTO = SERVER_DISCOVERED
LEGACY_S_DESCUBIERTO = S_DESCUBIERTO
S_PINEADO = SERVER_PINNED
LEGACY_S_PINEADO = S_PINEADO
S_REVOCADO = SERVER_REVOKED
LEGACY_S_REVOCADO = S_REVOCADO
T_DESCUBIERTA = TOOL_DISCOVERED
LEGACY_T_DESCUBIERTA = T_DESCUBIERTA
T_PINEADA = TOOL_PINNED
LEGACY_T_PINEADA = T_PINEADA
T_DERIVA = TOOL_DRIFTED
LEGACY_T_DERIVA = T_DERIVA
T_REVOCADA = TOOL_REVOKED
LEGACY_T_REVOCADA = T_REVOCADA
RIESGOS_VALIDOS = VALID_RISKS
LEGACY_RIESGOS_VALIDOS = RIESGOS_VALIDOS
RECETA_TOPE_KEYS = RECIPE_LIMIT_KEYS
LEGACY_RECETA_TOPE_KEYS = RECETA_TOPE_KEYS


if __name__ == "__main__":
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(":memory:")
    discover_server(m, "proveedor-docs", session_id="operador")
    print("server descubierto:", is_server_pinned(m, "proveedor-docs"))
    print("pinear server:", pin_server(m, "proveedor-docs", "humano"))
    print("server pineado:", is_server_pinned(m, "proveedor-docs"))
    register_tool(m, "proveedor-docs", "search_docs", {"type": "object", "properties": {"q": {"type": "string"}}},
                   descripcion="busca en la doc del proveedor", session_id="operador")
    print("tool pinned before:", is_tool_pinned(m, "proveedor-docs", "search_docs"))
    print("pin tool:", pin_tool(m, "proveedor-docs", "search_docs",
                                      {"type": "object", "properties": {"q": {"type": "string"}}},
                                      descripcion="busca en la doc del proveedor", autor_humano="humano"))
    print("tool pinned after:", is_tool_pinned(m, "proveedor-docs", "search_docs"))
    print("drift:", mark_drift(m, "proveedor-docs", "search_docs", motivo="hash difiere"))
    print("pinned snapshot:", json.dumps(snapshot_pinned(m), ensure_ascii=False, sort_keys=True))
