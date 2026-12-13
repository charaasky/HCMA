#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""canonical_intent.py — the canonical INTENT for network egress (web + MCP).

Fable 5.2 ruling (fable_red_mcp_gobernada_fable.md, consolidated in DISENO_RED_MCP.md): the
anti-deception invariant is EXECUTION BY RECONSTRUCTION: the bytes that go out on the wire are a
deterministic and exclusive function of the canonical intent the monitor evaluated (and the human
signed if risk >=1). Every field of the intent is EXECUTIVE; there are no descriptive fields.

This module defines the STRICT SCHEMA of the intent and the functions that validate/canonicalize
it. It does NOT execute network (hcma-proxy, another UID, will do that). It only defines the SHAPE
of the object that crosses the boundary and that gets signed.

Hard rules (Fable P0):
  - An UNKNOWN field is rejected (a field executed but not rendered is the attack).
  - There is no `url` nor `destino` (two fields for the same thing can diverge): the request is
    assembled by the proxy from structured components (avoids the parser differential -> SSRF).
  - There are no headers: the proxy sets them by allowlist entry.
  - There is no body in v1 (GET/HEAD); `body_resumen` is left OUT (leaves the body unbound).
  - There are no summaries in MCP: complete canonical args.
  - There are no descriptive fields (`resumen`, `descripcion`, `nota`): everything present executes.
"""
import math
import re

# ─────────────────────────────────────────────────────────────────────────────
# Schema: allowed fields PER intent TYPE.
# ─────────────────────────────────────────────────────────────────────────────
# The canonicalization (stable serialization for signing) only admits these keys.
# An extra field => ValueError (signature and execution cannot diverge).

HTTP_FIELDS = {
    "schema", "tipo", "metodo", "scheme", "host", "puerto", "path", "query",
}

MCP_FIELDS = {
    "schema", "tipo", "server_id", "tool", "hash_schema", "args",
}

# Allowed schema level in v1.
SCHEMA_V1 = 1

# Allowed methods in v1 (only GET/HEAD: read-only, no body).
HTTP_METHODS_V1 = ("GET", "HEAD")

# Required fields per type.
HTTP_OBLIGATORIOS = ("schema", "tipo", "metodo", "scheme", "host", "path")
MCP_OBLIGATORIOS = ("schema", "tipo", "server_id", "tool", "hash_schema", "args")


class InvalidIntentError(ValueError):
    """Invalid intent according to the canonical schema (rejected: not signed nor executed)."""


# (hallazgo 9) path/clave estrictos: el path se reensambla a mano en la request; sin '?','#',
# espacios ni dot-segments (parser differential / path traversal). La clave de query va quoted.
_PATH_RE = re.compile(r"^/[A-Za-z0-9._~!$&'()*+,;=:@%/-]*\Z")
_KEY_RE = re.compile(r"^[A-Za-z0-9._~-]+\Z")
_CLAVE_RE = _KEY_RE  # Legacy private alias.
_legacy_CLAVE_RE = _CLAVE_RE

# (MCP, Fable M0) IDs del catálogo gobernado: allowlist POSITIVA (no denylist). server_id y tool
# son IDs catalogados, no URLs ni metadatos de red. hash_schema es el digest del schema PINEADO
# (sha256:<64 hex>), no un prefijo suelto. Longitudes acotadas contra abuso de tamaño.
_MCP_ID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}\Z")
_MCP_TOOL_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,127}\Z")
_MCP_HASH_RE = re.compile(r"^sha256:[0-9a-f]{64}\Z")

# (RFC 1035) host labels: non-empty, <=63 chars, alphanumeric + hyphen, no leading/trailing hyphen.
_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def _validate_path(path):
    if not isinstance(path, str) or not path.startswith("/"):
        raise InvalidIntentError("path must be a string starting with /")
    if not _PATH_RE.match(path):
        raise InvalidIntentError(f"path contains forbidden characters (no question marks, hashes or spaces): {path!r}")
    for seg in path.split("/"):
        if seg in (".", ".."):
            raise InvalidIntentError(f"path contains dot segment '{seg}' not allowed")
    return path


def _normalize_host(host):
    """Validates/normalizes a host to ASCII (punycode for international domains).

    The host travels in punycode; percent-encoding is shown raw and decoded in the signer's render,
    but here we only require it to be a syntactically valid hostname (RFC 1035: labels non-empty,
    <=63 chars, no leading/trailing hyphen; total length <=253). We do not resolve DNS (the proxy
    does that); only shape.
    """
    if not isinstance(host, str) or not host:
        raise InvalidIntentError("host is empty")
    try:
        # punycode: if it comes as unicode, we convert it; if already ASCII (and valid), we keep it.
        if any(ord(ch) > 127 for ch in host):
            host = host.encode("idna").decode("ascii")
        else:
            host = host.encode("ascii").decode("ascii")
    except (UnicodeError, ValueError, AttributeError) as e:
        raise InvalidIntentError(f"invalid host: {e}")
    host = host.lower()
    if host.endswith("."):
        raise InvalidIntentError(f"invalid host (must not end with a dot): {host!r}")
    if len(host) > 253:
        raise InvalidIntentError(f"host exceeds 253 chars: {host!r}")
    for label in host.split("."):
        if not _LABEL_RE.match(label):
            raise InvalidIntentError(f"invalid host label: {label!r}")
    return host


def _normalize_query(query):
    """Validates the typed query: list of {clave, valor, tipo, max_len}. Each parameter is
    EXECUTIVE (sent as-is), so it is validated strictly and bounded."""
    if query is None:
        return []
    if not isinstance(query, list):
        raise InvalidIntentError("query must be a list")
    out = []
    for q in query:
        if not isinstance(q, dict):
            raise InvalidIntentError("each query parameter must be a dictionary")
        # ALLOWED query fields (strict schema also at this level)
        extra = set(q.keys()) - {"clave", "valor", "tipo", "max_len"}
        if extra:
            raise InvalidIntentError(f"unknown query field: {sorted(extra)}")
        key = q.get("clave")
        value = q.get("valor")
        kind = q.get("tipo", "string")
        max_len = q.get("max_len", 256)
        if not isinstance(key, str) or not key:
            raise InvalidIntentError("query parameter is missing a key")
        if not _KEY_RE.match(key):
            raise InvalidIntentError(f"invalid query key: {key!r}")
        if kind not in ("string", "int", "float"):
            raise InvalidIntentError(f"unsupported query type: {kind}")
        if isinstance(max_len, bool) or not isinstance(max_len, int) or max_len <= 0 or max_len > 1024:
            raise InvalidIntentError(f"query max_len out of range: {max_len}")
        # the value is validated by type and bounded by max_len (string) or range (num)
        if kind == "string":
            if not isinstance(value, str):
                raise InvalidIntentError("string parameter must be a string")
            if len(value) > max_len:
                raise InvalidIntentError(f"value exceeds max_len {max_len}")
        elif kind in ("int", "float"):
            if isinstance(value, bool):
                raise InvalidIntentError("boolean is not a valid query number")
            if kind == "int" and not isinstance(value, int):
                raise InvalidIntentError("int parameter must be an integer")
            if kind == "float":
                if not isinstance(value, (int, float)):
                    raise InvalidIntentError("float parameter must be numeric")
                if not math.isfinite(float(value)):
                    raise InvalidIntentError("float parameter must be finite")
        out.append({"clave": key, "valor": value, "tipo": kind, "max_len": max_len})
    return out


def _validate_json_pure(value, depth=0, where="args"):
    """Rejects non-JSON values (bytes/set/tuple), non-str dict keys, non-finite floats, and
    excessive nesting. Used for MCP args so the canonical serialization (what gets signed) is
    exactly the JSON that gets reconstructed and executed — no `default=str` fallback can diverge.
    """
    if depth > 32:
        raise InvalidIntentError(f"{where}: nesting too deep")
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise InvalidIntentError(f"{where}: non-finite float")
        return
    if isinstance(value, list):
        for item in value:
            _validate_json_pure(item, depth + 1, where)
        return
    if isinstance(value, dict):
        for k, v in value.items():
            if not isinstance(k, str):
                raise InvalidIntentError(f"{where}: dict keys must be strings")
            _validate_json_pure(v, depth + 1, where)
        return
    raise InvalidIntentError(f"{where}: value of type {type(value).__name__} is not pure JSON")


def validate_http(intent):
    """Validates an HTTP intent. Returns the normalized intent. Raises InvalidIntentError if it is
    not canonical. This is the ONLY shape that crosses the boundary: no descriptive fields, no
    body, no headers, no composite URL."""
    if not isinstance(intent, dict):
        raise InvalidIntentError("intent must be a dictionary")
    extra = set(intent.keys()) - HTTP_FIELDS
    if extra:
        raise InvalidIntentError(f"unknown field (not rendered = not executed): {sorted(extra)}")
    for k in HTTP_OBLIGATORIOS:
        if k not in intent:
            raise InvalidIntentError(f"missing required field: {k}")
    if intent.get("schema") != SCHEMA_V1:
        raise InvalidIntentError("unsupported schema")
    if intent.get("tipo") != "http":
        raise InvalidIntentError("tipo != http")
    method = intent.get("metodo")
    if method not in HTTP_METHODS_V1:
        raise InvalidIntentError(f"método not allowed en v1: {method}")
    scheme = intent.get("scheme")
    if scheme != "https":
        raise InvalidIntentError("only HTTPS is allowed in v1")
    host = _normalize_host(intent.get("host"))
    port = intent.get("puerto", 443)
    if not isinstance(port, int) or port != 443:  # v1: only 443 (explicit TLS)
        raise InvalidIntentError("port must be 443 in v1")
    path = _validate_path(intent.get("path"))
    query = _normalize_query(intent.get("query"))
    return {
        "schema": SCHEMA_V1,
        "tipo": "http",
        "metodo": method,
        "scheme": "https",
        "host": host,
        "puerto": 443,
        "path": path,
        "query": query,
    }


def validate_mcp(intent):
    """Validates an MCP intent. Returns the normalized intent. Raises InvalidIntentError if it is
    not canonical. args must be COMPLETE and a dict (validated by the proxy against the pinned
    schema); here we only validate the SHAPE and reject summaries/descriptive fields."""
    if not isinstance(intent, dict):
        raise InvalidIntentError("intent must be a dictionary")
    extra = set(intent.keys()) - MCP_FIELDS
    if extra:
        raise InvalidIntentError(f"unknown field (not rendered = not executed): {sorted(extra)}")
    for k in MCP_OBLIGATORIOS:
        if k not in intent:
            raise InvalidIntentError(f"missing required field: {k}")
    if intent.get("schema") != SCHEMA_V1:
        raise InvalidIntentError("unsupported schema")
    if intent.get("tipo") != "mcp":
        raise InvalidIntentError("tipo != mcp")
    server_id = intent.get("server_id")
    tool = intent.get("tool")
    hash_schema = intent.get("hash_schema")
    args = intent.get("args")
    if not isinstance(server_id, str) or not _MCP_ID_RE.match(server_id):
        raise InvalidIntentError("invalid server_id (allowlist [a-z0-9][a-z0-9_-]{0,63})")
    if not isinstance(tool, str) or not _MCP_TOOL_RE.match(tool):
        raise InvalidIntentError("invalid tool (allowlist [a-z0-9][a-z0-9._-]{0,127})")
    if not isinstance(hash_schema, str) or not _MCP_HASH_RE.match(hash_schema):
        raise InvalidIntentError("hash_schema must be sha256:<64 hex> (pinned schema digest)")
    if not isinstance(args, dict):
        raise InvalidIntentError("args must be a complete dictionary (no summaries)")
    _validate_json_pure(args, where="args")
    return {
        "schema": SCHEMA_V1,
        "tipo": "mcp",
        "server_id": server_id,
        "tool": tool,
        "hash_schema": hash_schema,
        "args": args,
    }


def validate_intent(intent):
    """Dispatcher: validates an intent by its `tipo` and returns the normalized intent."""
    if not isinstance(intent, dict):
        raise InvalidIntentError("intent must be a dictionary")
    kind = intent.get("tipo")
    if kind == "http":
        return validate_http(intent)
    if kind == "mcp":
        return validate_mcp(intent)
    raise InvalidIntentError(f"unknown intent type: {kind!r}")


def canon_intent(intent):
    """Stable canonical serialization of a VALIDATED intent (for hashing/signing).

    Requires that the intent already passed validate_intent() (it is re-validated defensively).
    sort_keys=True + ensure_ascii=False + compact separators => deterministic.
    """
    import json
    intent = validate_intent(intent)
    return json.dumps(intent, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"))


if __name__ == "__main__":
    import json
    ok = validate_http({
        "schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
        "host": "api.example.com", "puerto": 443, "path": "/v1/data",
        "query": [{"clave": "q", "valor": "texto", "tipo": "string", "max_len": 256}],
    })
    print("HTTP válido:", json.dumps(ok, ensure_ascii=False, sort_keys=True))
    print("canon:", canon_intent(ok)[:80], "...")

    # unknown descriptive field => rejection (demonstrates anti-deception)
    try:
        validate_http({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                      "host": "x.com", "path": "/", "resumen": "solo consulta"})
        print("ERROR: aceptó campo descriptivo")
    except InvalidIntentError as e:
        print("OK rechazo campo descriptivo:", e)

    # composite url => rejection
    try:
        validate_http({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                      "url": "https://x.com/", "destino": "x.com"})
        print("ERROR: aceptó url/destino")
    except InvalidIntentError as e:
        print("OK rechazo url/destino:", e)

    # valid MCP
    okm = validate_mcp({"schema": 1, "tipo": "mcp", "server_id": "proveedor-docs",
                       "tool": "search_docs", "hash_schema": "sha256:" + "0" * 64,
                       "args": {"q": "hola"}})
    print("MCP válido:", json.dumps(okm, ensure_ascii=False, sort_keys=True))
