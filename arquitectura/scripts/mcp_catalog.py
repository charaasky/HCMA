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

import intent_canonico as IC  # noqa: E402  (single source del allowlist de IDs/hash)

_ID_RE = IC._MCP_ID_RE
_TOOL_RE = IC._MCP_TOOL_RE
_HASH_RE = IC._MCP_HASH_RE

PREFIJO = "mcp:"
SUFIJO_SERVER = ":server"
SUFIJO_TOOL = ":tool:"
PREFIJO_RECETA = "mcp_receta:"   # recetas de INGESTA (distintas de tools de consulta)

# ── server states ────────────────────────────────────────────────────────────
S_DESCUBIERTO = "descubierto"
S_PINEADO = "pineado"
S_REVOCADO = "revocado"

# ── tool states ──────────────────────────────────────────────────────────────
T_DESCUBIERTA = "descubierta"
T_PINEADA = "pineada"
T_DERIVA = "deriva"
T_REVOCADA = "revocada"

# transiciones legales (single-writer)
S_TRANS = {
    S_DESCUBIERTO: {S_PINEADO, S_REVOCADO},
    S_PINEADO: {S_REVOCADO},
    S_REVOCADO: set(),
}
T_TRANS = {
    T_DESCUBIERTA: {T_PINEADA, T_REVOCADA},
    T_PINEADA: {T_DERIVA, T_REVOCADA},
    T_DERIVA: {T_PINEADA, T_REVOCADA},
    T_REVOCADA: set(),
}

RIESGOS_VALIDOS = (0, 1, 2)


def hash_herramienta(tool, descripcion, input_schema):
    """Digest determinista del CONTRATO de la tool: {name, description, inputSchema}.

    La descripción es la superficie de inyección de prompt (el LLM la lee); entra al hash para que
    cualquier edición silenciosa de la descripción/schema sea detectada como deriva por el daemon."""
    obj = {"name": tool, "description": descripcion or "", "inputSchema": input_schema or {}}
    d = hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()
    return "sha256:" + d


def hash_receta(tool, descripcion, input_schema, output_schema):
    """Digest del CONTRATO de una RECETA de ingesta: {name, description, inputSchema, outputSchema}.

    A diferencia de la tool de consulta (que solo necesita la entrada), la ingesta depende del
    CONTRATO DE SALIDA: el server puede cambiar la forma de lo que devuelve sin generar deriva en
    la consulta. Incluirlo en el hash hace que cualquier cambio de outputSchema sea deriva => deny."""
    obj = {"name": tool, "description": descripcion or "",
           "inputSchema": input_schema or {}, "outputSchema": output_schema or {}}
    d = hashlib.sha256(json.dumps(obj, sort_keys=True, ensure_ascii=False, default=str).encode("utf-8")).hexdigest()
    return "sha256:" + d


def _clave_server(server_id):
    return PREFIJO + server_id + SUFIJO_SERVER


def _clave_tool(server_id, tool):
    return PREFIJO + server_id + SUFIJO_TOOL + tool


def _validar_ids(server_id, tool=None):
    if not isinstance(server_id, str) or not _ID_RE.match(server_id):
        raise ValueError("server_id inválido: %r" % (server_id,))
    if tool is not None and (not isinstance(tool, str) or not _TOOL_RE.match(tool)):
        raise ValueError("tool inválida: %r" % (tool,))


def _validar_riesgo(riesgo):
    if isinstance(riesgo, bool) or riesgo not in RIESGOS_VALIDOS:
        raise ValueError("riesgo inválido: %r (debe ser 0|1|2)" % (riesgo,))


def _validar_schema(input_schema):
    if not isinstance(input_schema, dict):
        raise ValueError("input_schema debe ser dict")


def _leer(m, key):
    f = m.current_raw(key)
    return f.get("value") if f else None


def _transicion(m, key, hacia, autor, extra, op, trans):
    """Transición legal con CAS + journal (mismo patrón que tool_lifecycle)."""
    f = m.current_raw(key)
    if f is None:
        m.log_op("mcp." + op + ".rechazo", key=key, session_id=autor,
                 payload={"razon": "inexistente"})
        return False
    t = f.get("value") or {}
    desde = t.get("estado")
    if desde not in trans or hacia not in trans.get(desde, set()):
        m.log_op("mcp." + op + ".rechazo", key=key, session_id=autor,
                 payload={"razon": "transicion_ilegal", "desde": desde, "hacia": hacia})
        return False
    nuevo = dict(t)
    nuevo["estado"] = hacia
    nuevo.update(extra)
    version = m.write_cas(key, nuevo, f["version"], unit="", fuente="monitor",
                          verified=False, meta={"tipo": "mcp_catalogo"})
    if version is None:
        m.log_op("mcp." + op + ".rechazo", key=key, session_id=autor,
                 payload={"razon": "carrera_version"})
        return False
    m.log_op("mcp." + op, key=key, session_id=autor,
             payload={"hacia": hacia, "version": version, **extra})
    return True


# ── server ───────────────────────────────────────────────────────────────────
def descubrir_server(m, server_id, descripcion="", session_id=""):
    """OPERADOR/agente: registra un server (create-only -> descubierto). No lo pineo solo."""
    _validar_ids(server_id)
    key = _clave_server(server_id)
    if _leer(m, key) is not None:
        m.log_op("mcp.descubrir_server.rechazo", key=key, session_id=session_id,
                 payload={"razon": "ya_registrado"})
        raise ValueError("server MCP '%s' ya registrado" % server_id)
    valor = {"server_id": server_id, "estado": S_DESCUBIERTO,
             "descripcion": descripcion or "", "descubierto_por": session_id or "operador"}
    version = m.write(key, valor, unit="", fuente="monitor", verified=False,
                      meta={"tipo": "mcp_catalogo"})
    m.log_op("mcp.descubrir_server", key=key, session_id=session_id,
             payload={"version": version})
    return key


def pinear_server(m, server_id, autor_humano):
    """HUMANO: descubierto -> pineado."""
    _validar_ids(server_id)
    return _transicion(m, _clave_server(server_id), S_PINEADO, autor_humano,
                       {"pineado_por": autor_humano}, "pinear_server", S_TRANS)


def revocar_server(m, server_id, autor_humano, motivo=""):
    """HUMANO: cualquier estado -> revocado. Cascada: marca stale TODO lo ingerido de ese server."""
    _validar_ids(server_id)
    ok = _transicion(m, _clave_server(server_id), S_REVOCADO, autor_humano,
                     {"revocado_por": autor_humano, "motivo_revocacion": motivo},
                     "revocar_server", S_TRANS)
    if ok:
        m.marcar_stale_fuente("mcp:%s:" % server_id, session_id=autor_humano)
    return ok


def esta_pineado_server(m, server_id):
    """DERIVADO fail-closed: True solo si el server está PINEADO."""
    t = _leer(m, _clave_server(server_id))
    return bool(t and t.get("estado") == S_PINEADO)


# ── tool ─────────────────────────────────────────────────────────────────────
def registrar_tool(m, server_id, tool, input_schema, descripcion="", riesgo=1, session_id=""):
    """OPERADOR: registra una tool candidata (create-only -> descubierta). No ejecutable aún."""
    _validar_ids(server_id, tool)
    _validar_riesgo(riesgo)
    _validar_schema(input_schema)
    key = _clave_tool(server_id, tool)
    if _leer(m, key) is not None:
        m.log_op("mcp.registrar_tool.rechazo", key=key, session_id=session_id,
                 payload={"razon": "ya_registrada"})
        raise ValueError("tool MCP '%s/%s' ya registrada" % (server_id, tool))
    valor = {"server_id": server_id, "tool": tool, "estado": T_DESCUBIERTA,
             "hash_schema": hash_herramienta(tool, descripcion, input_schema),
             "input_schema": input_schema, "descripcion": descripcion or "",
             "riesgo": riesgo, "registrada_por": session_id or "operador"}
    version = m.write(key, valor, unit="", fuente="monitor", verified=False,
                      meta={"tipo": "mcp_catalogo"})
    m.log_op("mcp.registrar_tool", key=key, session_id=session_id,
             payload={"version": version, "hash_schema": valor["hash_schema"]})
    return key


def pinear_tool(m, server_id, tool, input_schema, descripcion="", riesgo=1, autor_humano=""):
    """HUMANO: pineo el CONTRATO exacto (descubierta|deriva -> pineada). Recalcula el hash."""
    _validar_ids(server_id, tool)
    _validar_riesgo(riesgo)
    _validar_schema(input_schema)
    hs = hash_herramienta(tool, descripcion, input_schema)
    return _transicion(m, _clave_tool(server_id, tool), T_PINEADA, autor_humano,
                       {"hash_schema": hs, "input_schema": input_schema,
                        "descripcion": descripcion or "", "riesgo": riesgo,
                        "pineada_por": autor_humano}, "pinear_tool", T_TRANS)


def marcar_deriva(m, server_id, tool, autor="detector", motivo=""):
    """DETECTOR/daemon: pineada -> deriva (el schema observado difiere del pineado)."""
    _validar_ids(server_id, tool)
    return _transicion(m, _clave_tool(server_id, tool), T_DERIVA, autor,
                       {"deriva_detectada_por": autor, "motivo_deriva": motivo},
                       "marcar_deriva", T_TRANS)


def revocar_tool(m, server_id, tool, autor_humano, motivo=""):
    """HUMANO: cualquier estado -> revocada. Cascada: marca stale TODO lo ingerido de esa tool."""
    _validar_ids(server_id, tool)
    ok = _transicion(m, _clave_tool(server_id, tool), T_REVOCADA, autor_humano,
                     {"revocada_por": autor_humano, "motivo_revocacion": motivo},
                     "revocar_tool", T_TRANS)
    if ok:
        m.marcar_stale_fuente("mcp:%s:%s" % (server_id, tool), exact=True, session_id=autor_humano)
    return ok


def esta_pineada(m, server_id, tool):
    """DERIVADO fail-closed: True solo si la tool está PINEADA (consumible por el daemon)."""
    t = _leer(m, _clave_tool(server_id, tool))
    return bool(t and t.get("estado") == T_PINEADA)


def listar(m):
    """CMDB: todos los servers y tools registrados con su estado/procedencia."""
    out = []
    for k in m.keys_crudas(PREFIJO):
        if not k.startswith(PREFIJO):
            continue
        val = _leer(m, k)
        if val:
            out.append(val)
    out.sort(key=lambda x: (x.get("server_id", ""), x.get("tool", "\x00")))
    return out


def snapshot_pineado(m):
    """Snapshot SOLO de lo pineado (para materializar en /etc/hcma/mcp.json, root).

    Devuelve {servers: {server_id: {...}}, tools: {server_id: {tool: {...}}}}. Un server/tool
    NO pineado NO aparece (default-deny). El daemon de egreso lee ESTE snapshot (materializado
    como root) para validar hash_schema ANTES de tools/call."""
    servers, tools = {}, {}
    for item in listar(m):
        sid = item.get("server_id")
        if "tool" in item and item.get("tool"):
            if item.get("estado") == T_PINEADA:
                tools.setdefault(sid, {})[item["tool"]] = {
                    "hash_schema": item.get("hash_schema"),
                    "input_schema": item.get("input_schema"),
                    "descripcion": item.get("descripcion"),
                    "riesgo": item.get("riesgo"),
                }
        else:
            if item.get("estado") == S_PINEADO:
                servers[sid] = {"server_id": sid, "descripcion": item.get("descripcion")}
    return {"servers": servers, "tools": tools}


# ── recetas de ingesta (M1, dictamen Fable) ─────────────────────────────────
# Una receta fija el CONTRATO COMPLETO de una ingesta desde un MCP: server/tool, schemas (entrada
# y salida), args FIJAS (no elegidas por el LLM), proyección, plantilla de key, ttl y topes. Solo
# un humano la cura y la pinea; deriva del outputSchema => deny. El hash cubre la SALIDA (lo que
# importa para ingestar).
RECETA_TOPE_KEYS = ("max_bytes", "max_registros")


def _validar_receta(input_schema, output_schema, args, ttl, topes):
    _validar_schema(input_schema)
    _validar_schema(output_schema)
    if not isinstance(args, dict):
        raise ValueError("args debe ser dict completo (sin resúmenes)")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
        raise ValueError("ttl inválido (int > 0)")
    if topes is not None:
        if not isinstance(topes, dict):
            raise ValueError("topes debe ser dict")
        for k in RECETA_TOPE_KEYS:
            if k in topes and (not isinstance(topes[k], int) or isinstance(topes[k], bool) or topes[k] <= 0):
                raise ValueError("tope inválido: %s" % k)


def _clave_receta(server_id, tool):
    return PREFIJO_RECETA + server_id + ":" + tool


def registrar_receta(m, server_id, tool, input_schema, output_schema, args,
                     proyeccion=None, plantilla_key=None, ttl=3600, topes=None,
                     descripcion="", session_id=""):
    """OPERADOR: registra una receta candidata (create-only -> descubierta). No ejecutable aún."""
    _validar_ids(server_id, tool)
    _validar_receta(input_schema, output_schema, args, ttl, topes)
    key = _clave_receta(server_id, tool)
    if _leer(m, key) is not None:
        m.log_op("mcp.registrar_receta.rechazo", key=key, session_id=session_id,
                 payload={"razon": "ya_registrada"})
        raise ValueError("receta MCP '%s/%s' ya registrada" % (server_id, tool))
    valor = {"kind": "receta", "server_id": server_id, "tool": tool,
             "estado": T_DESCUBIERTA,
             "hash_schema": hash_receta(tool, descripcion, input_schema, output_schema),
             "input_schema": input_schema, "output_schema": output_schema,
             "args": args, "proyeccion": proyeccion or {},
             "plantilla_key": plantilla_key or "", "ttl": ttl,
             "topes": topes or {"max_bytes": 1 << 20, "max_registros": 100},
             "descripcion": descripcion or "", "registrada_por": session_id or "operador"}
    version = m.write(key, valor, unit="", fuente="monitor", verified=False,
                      meta={"tipo": "mcp_receta"})
    m.log_op("mcp.registrar_receta", key=key, session_id=session_id,
             payload={"version": version, "hash_schema": valor["hash_schema"]})
    return key


def pinear_receta(m, server_id, tool, input_schema, output_schema, args,
                  proyeccion=None, plantilla_key=None, ttl=3600, topes=None,
                  descripcion="", autor_humano=""):
    """HUMANO: pineo el CONTRATO exacto de la receta (descubierta|deriva -> pineada)."""
    _validar_ids(server_id, tool)
    _validar_receta(input_schema, output_schema, args, ttl, topes)
    hs = hash_receta(tool, descripcion, input_schema, output_schema)
    return _transicion(m, _clave_receta(server_id, tool), T_PINEADA, autor_humano,
                       {"hash_schema": hs, "input_schema": input_schema,
                        "output_schema": output_schema, "args": args,
                        "proyeccion": proyeccion or {}, "plantilla_key": plantilla_key or "",
                        "ttl": ttl, "topes": topes or {"max_bytes": 1 << 20, "max_registros": 100},
                        "descripcion": descripcion or "", "pineada_por": autor_humano},
                       "pinear_receta", T_TRANS)


def marcar_deriva_receta(m, server_id, tool, autor="detector", motivo=""):
    """DETECTOR/ingestor: pineada -> deriva (outputSchema observado difiere del pineado)."""
    _validar_ids(server_id, tool)
    return _transicion(m, _clave_receta(server_id, tool), T_DERIVA, autor,
                       {"deriva_detectada_por": autor, "motivo_deriva": motivo},
                       "marcar_deriva_receta", T_TRANS)


def revocar_receta(m, server_id, tool, autor_humano, motivo=""):
    """HUMANO: cualquier estado -> revocada."""
    _validar_ids(server_id, tool)
    return _transicion(m, _clave_receta(server_id, tool), T_REVOCADA, autor_humano,
                       {"revocada_por": autor_humano, "motivo_revocacion": motivo},
                       "revocar_receta", T_TRANS)


def esta_pineada_receta(m, server_id, tool):
    """DERIVADO fail-closed: True solo si la receta está PINEADA (consumible por la ingesta)."""
    t = _leer(m, _clave_receta(server_id, tool))
    return bool(t and t.get("estado") == T_PINEADA)


def listar_recetas(m):
    """Recetas registradas (todas), con su estado/procedencia."""
    out = []
    for k in m.keys_crudas(PREFIJO_RECETA):
        val = _leer(m, k)
        if val:
            out.append(val)
    out.sort(key=lambda x: (x.get("server_id", ""), x.get("tool", "")))
    return out


def snapshot_recetas(m):
    """Snapshot SOLO de recetas PINEADAS, para el manifiesto de ingesta (M2/M3)."""
    out = {}
    for r in listar_recetas(m):
        if r.get("estado") == T_PINEADA:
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


if __name__ == "__main__":
    from memoria_sqlite import HCMAMemoriaSQLite
    m = HCMAMemoriaSQLite(":memory:")
    descubrir_server(m, "proveedor-docs", session_id="operador")
    print("server descubierto:", esta_pineado_server(m, "proveedor-docs"))
    print("pinear server:", pinear_server(m, "proveedor-docs", "humano"))
    print("server pineado:", esta_pineado_server(m, "proveedor-docs"))
    registrar_tool(m, "proveedor-docs", "search_docs", {"type": "object", "properties": {"q": {"type": "string"}}},
                   descripcion="busca en la doc del proveedor", session_id="operador")
    print("tool pineada antes:", esta_pineada(m, "proveedor-docs", "search_docs"))
    print("pinear tool:", pinear_tool(m, "proveedor-docs", "search_docs",
                                      {"type": "object", "properties": {"q": {"type": "string"}}},
                                      descripcion="busca en la doc del proveedor", autor_humano="humano"))
    print("tool pineada después:", esta_pineada(m, "proveedor-docs", "search_docs"))
    print("deriva:", marcar_deriva(m, "proveedor-docs", "search_docs", motivo="hash difiere"))
    print("snapshot pineado:", json.dumps(snapshot_pineado(m), ensure_ascii=False, sort_keys=True))
