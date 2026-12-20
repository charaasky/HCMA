#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_fuzz_frontera.py — fuzzing determinista de los parsers de frontera (issue #231, parte 1).

Invariante no-crash / fail-closed: para entradas malformadas/extremas, los parsers de frontera
NUNCA crashean con excepciones inesperadas (TypeError/RecursionError/OverflowError/MemoryError/
IndexError/KeyError/AttributeError/UnicodeEncodeError...). Sólo pueden:

  - devolver un valor (éxito o fail-closed), o
  - lanzar una subclase de ValueError (FrameError/ProtoError/InvalidIntentError).

`extract_math_docx` admite además `zipfile.BadZipFile` / `ET.ParseError` / `zlib.error` / `ValueError`
(fallo de formato de documento, no de proceso). Semilla FIJA para reproducibilidad (determinista).
"""
import os
import random
import socket
import struct
import sys
import tempfile
import zipfile
import zlib

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)
ROOT = os.path.abspath(os.path.join(SCRIPTS, "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import canonical_intent as CI  # noqa: E402
import hcma_proxy as HP  # noqa: E402
import monitor_ipc as MI  # noqa: E402
import llm_egress_proto as LE  # noqa: E402
import mcp_egress_proto as ME  # noqa: E402
import extract_omml as OM  # noqa: E402
from hcma._core import agent_policy as AP  # noqa: E402

SEED = 0x231231
rng = random.Random(SEED)
N = 400  # iteraciones por objetivo

FAIL = []


def _fuzz_call(name, fn, *args):
    """Invariante no-crash: sólo ValueError (fail-closed) o retorno; nada de TypeError/DoS/etc."""
    try:
        fn(*args)
    except (RecursionError, MemoryError, OverflowError) as e:
        FAIL.append(f"{name}: DoS {type(e).__name__}")
    except ValueError:
        pass
    except Exception as e:  # noqa: BLE001 — cualquier otra excepción es un crash inesperado
        FAIL.append(f"{name}: excepción inesperada {type(e).__name__}: {str(e)[:80]}")


def _rand_bytes(maxn=256):
    n = rng.randint(0, maxn)
    return bytes(rng.getrandbits(8) for _ in range(n))


def _rand_json(depth=0):
    """Valor JSON-ish aleatorio (incluye no-JSON types y no-finitos para ejercitar el rechazo)."""
    if depth >= 4:
        k = rng.choice(["none", "bool", "int", "str"])
    else:
        k = rng.choice(["none", "bool", "int", "float", "str", "list", "dict", "bytes", "set"])
    if k == "none":
        return None
    if k == "bool":
        return rng.choice([True, False])
    if k == "int":
        return rng.randint(-10 ** 6, 10 ** 6)
    if k == "float":
        return rng.choice([0.0, 1.5, -3.14, float("inf"), float("nan")])
    if k == "str":
        return "".join(rng.choice("abcXYZ 123") for _ in range(rng.randint(0, 20)))
    if k == "list":
        return [_rand_json(depth + 1) for _ in range(rng.randint(0, 5))]
    if k == "dict":
        return {("k%d" % i): _rand_json(depth + 1) for i in range(rng.randint(0, 5))}
    if k == "bytes":
        return b"raw"
    if k == "set":
        return {1, 2, 3}


def _close(*socks):
    for s in socks:
        try:
            s.close()
        except OSError:
            pass


# ── [1] hcma_proxy._dechunk: bytes arbitrarios (fail-open, nunca crashea) ─────
print("[1] _dechunk (bytes arbitrarios)")
for _ in range(N):
    _fuzz_call("_dechunk", HP._dechunk, _rand_bytes(512))

check_dechunk = (
    HP._dechunk(b"-1\r\n\r\n") == b"-1\r\n\r\n"
    and HP._dechunk(b"+A\r\nAAAAAAAAAA\r\n0\r\n\r\n") == b"+A\r\nAAAAAAAAAA\r\n0\r\n\r\n"
    and HP._dechunk(b"5\r\nhello\r\n0\r\n\r\n") == b"hello"
)
if not check_dechunk:
    FAIL.append("_dechunk: regresión chunk negativo/signo")
else:
    print("  [OK] _dechunk chunk negativo/signo -> fail-open")

# ── [2] canonical_intent: intents/dicts arbitrarios ──────────────────────────
print("[2] canonical_intent.validate_intent / canon_intent / _validate_json_pure")
for _ in range(N):
    _fuzz_call("validate_intent", CI.validate_intent, _rand_json())
for _ in range(N):
    _fuzz_call("_validate_json_pure", CI._validate_json_pure, _rand_json())
try:
    CI.validate_intent({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                        "host": "x.com", "path": "/", "resumen": "x"})
    FAIL.append("canonical_intent: aceptó campo descriptivo")
except CI.InvalidIntentError:
    pass
try:
    CI.validate_intent({"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
                        "host": "x.com", "path": "/", "query": [{"clave": "q", "valor": set()}]})
    FAIL.append("canonical_intent: aceptó query con valor no-JSON")
except (CI.InvalidIntentError, TypeError) as e:
    if isinstance(e, TypeError):
        FAIL.append(f"canonical_intent: TypeError en query no-JSON: {e}")

# ── [2b] hcma_proxy._snapshot: respuestas HTTP arbitrarias ───────────────────
print("[2b] hcma_proxy._snapshot (respuestas HTTP arbitrarias)")
SNAP_INTENT = {"schema": 1, "tipo": "http", "metodo": "GET", "scheme": "https",
               "host": "example.com", "puerto": 443, "path": "/", "query": []}
SNAP_REQ = {"metodo": "GET", "path": "/", "query_str": "", "host_header": "example.com"}
for _ in range(N):
    body = _rand_bytes(1024)
    variant = rng.choice(["raw", "http_ok", "http_100", "truncated", "chunked_bad"])
    if variant == "http_ok":
        body = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n" + body
    elif variant == "http_100":
        body = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
    elif variant == "truncated":
        body = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain"  # sin CRLFCRLF
    elif variant == "chunked_bad":
        body = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n-1\r\nX\r\n"
    try:
        r = HP._snapshot(SNAP_INTENT, SNAP_REQ, body)
        if not (isinstance(r, dict) and isinstance(r.get("ok"), bool)):
            FAIL.append(f"_snapshot: retorno sin ok bool: {r!r}")
    except ValueError:
        pass
    except Exception as e:  # noqa: BLE001
        FAIL.append(f"_snapshot: {type(e).__name__}: {str(e)[:80]}")
# intent inválido -> InvalidIntentError (fail-closed)
for _ in range(N):
    _fuzz_call("_snapshot(invalid_intent)", HP._snapshot, _rand_json(), SNAP_REQ, _rand_bytes(200))

# ── [3] monitor_ipc.receive_frame: frames binarios arbitrarios ───────────────
print("[3] monitor_ipc.receive_frame (frames arbitrarios)")


def _fuzz_monitor_frame():
    a, b = socket.socketpair()
    try:
        a.settimeout(1.0)
        b.settimeout(1.0)
        hlen = rng.choice([0, 1, rng.randint(0, MI.MAX_FRAME_BYTES + 10),
                           rng.randint(0, 0xFFFFFFFF)])
        header = struct.pack(">I", hlen & 0xFFFFFFFF)
        try:
            a.sendall(header + _rand_bytes(512))
        except OSError:
            pass
        a.close()  # EOF para el lector (evita hang si length > payload enviado)
        _fuzz_call("monitor_ipc.receive_frame", MI.receive_frame, b)
    finally:
        _close(a, b)


for _ in range(N):
    _fuzz_monitor_frame()

# ── [4] {llm,mcp}_egress_proto.receive: frames (2x u32) arbitrarios ──────────
print("[4] llm_egress_proto.receive_frame / mcp_egress_proto.receive")


def _fuzz_llm_frame():
    a, b = socket.socketpair()
    try:
        a.settimeout(1.0)
        b.settimeout(1.0)
        mlen = rng.choice([0, 1, rng.randint(0, LE.MAX_META_BYTES + 10), rng.randint(0, 0xFFFFFFFF)])
        blen = rng.choice([0, 1, rng.randint(0, LE.MAX_REQ_BODY + 10), rng.randint(0, 0xFFFFFFFF)])
        header = struct.pack(">II", mlen & 0xFFFFFFFF, blen & 0xFFFFFFFF)
        try:
            a.sendall(header + _rand_bytes(200) + _rand_bytes(200))
        except OSError:
            pass
        a.close()
        _fuzz_call("llm_egress_proto.receive_frame", LE.receive_frame, b)
    finally:
        _close(a, b)


def _fuzz_mcp_frame():
    a, b = socket.socketpair()
    try:
        a.settimeout(1.0)
        b.settimeout(1.0)
        mlen = rng.choice([0, 1, rng.randint(0, ME.MAX_META_BYTES + 10), rng.randint(0, 0xFFFFFFFF)])
        blen = rng.choice([0, 1, rng.randint(0, ME.MAX_REQ_BODY + 10), rng.randint(0, 0xFFFFFFFF)])
        header = struct.pack(">II", mlen & 0xFFFFFFFF, blen & 0xFFFFFFFF)
        try:
            a.sendall(header + _rand_bytes(200) + _rand_bytes(200))
        except OSError:
            pass
        a.close()
        _fuzz_call("mcp_egress_proto.receive", ME.receive, b)
    finally:
        _close(a, b)


for _ in range(N):
    _fuzz_llm_frame()
for _ in range(N):
    _fuzz_mcp_frame()

# ── [5] extract_omml: zips aleatorios (fail-closed, tmp en TemporaryDirectory) ─
print("[5] extract_omml.extract_math_docx (zips aleatorios + XML anidado)")
EXPECTED_OML = (ValueError, zipfile.BadZipFile, OM.ET.ParseError, zlib.error)


def _omml_expect(name, fn):
    try:
        r = fn()
        if r is not None and not isinstance(r, dict):
            FAIL.append(f"{name}: no devolvió dict")
    except (TypeError, IndexError, RecursionError) as e:
        FAIL.append(f"{name}: {type(e).__name__}")
    except EXPECTED_OML:
        pass
    except Exception as e:  # noqa: BLE001
        FAIL.append(f"{name}: {type(e).__name__}: {str(e)[:80]}")


with tempfile.TemporaryDirectory(prefix="hcma_fuzz_omml_") as td:
    # no-zip (bytes arbitrarios)
    for _ in range(60):
        p = os.path.join(td, f"nz{rng.randrange(1 << 20)}.docx")
        with open(p, "wb") as f:
            f.write(_rand_bytes(500))
        _omml_expect("extract_math_docx(no-zip)", lambda: OM.extract_math_docx(p))
    # zip válido con document.xml aleatorio (corrupto/no-OMML)
    for _ in range(40):
        p = os.path.join(td, f"z{rng.randrange(1 << 20)}.docx")
        with zipfile.ZipFile(p, "w") as z:
            z.writestr("word/document.xml", _rand_bytes(2000))
        _omml_expect("extract_math_docx(zip)", lambda: OM.extract_math_docx(p))
    # zip con document.xml profundamente anidado (sin RecursionError)
    deep = b"<a>" * 3000 + b"</a>" * 3000
    p_deep = os.path.join(td, "deep.docx")
    with zipfile.ZipFile(p_deep, "w") as z:
        z.writestr("word/document.xml", deep)
    _omml_expect("extract_math_docx(deep)", lambda: OM.extract_math_docx(p_deep))
    # zip sin document.xml -> error dict
    p_nodoc = os.path.join(td, "nodoc.docx")
    with zipfile.ZipFile(p_nodoc, "w") as z:
        z.writestr("word/_rels/document.xml.rels", b"x")
    r_nodoc = OM.extract_math_docx(p_nodoc)
    if not (isinstance(r_nodoc, dict) and "error" in r_nodoc):
        FAIL.append("extract_math_docx: zip sin document.xml no devolvió error dict")

# ── [6] agent_policy: namespaces reservados + Unicode arbitrario ─────────────
print("[6] agent_policy.agent_key_violation (reservados + Unicode)")
for ns in ("mcp:", "mcp_receta:", "mcp_obs:", "evidencia:", "obligacion:", "sim:",
           "registro_fuentes:", "evento:", "resultado:", "dominio:", "eval:", "plan:",
           "prop:", "uso:", "inventario:"):
    v = AP.agent_key_violation(ns + "x")
    if v is None or v[0] != "reserved":
        FAIL.append(f"agent_policy: {ns!r} no reservado -> {v}")

_UNI = ("abczABCZ0123:_-АаБбВвГгДдЕеЖжПривет"
        "\u0301\u0308\u0327"               # combining marks
        "\u200b\u200c\u200d\u2060"          # invisibles / format
        "\u0000\u0001\u0007\u001b\u001f"    # control chars
        "\uff21\uff22\uff23\uff10"          # full-width
        "\u00a0\u2000\u2001\u2007"          # espacios no-ASCII
        "\u0441\u0435\u0430\u043e")         # cirílicos look-alike
for _ in range(N):
    s = "".join(rng.choice(_UNI) for _ in range(rng.randint(0, 80)))
    try:
        v = AP.agent_key_violation(s)
        if v is not None and (not isinstance(v, tuple) or len(v) != 2
                              or v[0] not in ("reserved", "malformed")
                              or not isinstance(v[1], str)):
            FAIL.append(f"agent_policy(unicode): retorno {v!r} para {s!r}")
    except Exception as e:  # noqa: BLE001
        FAIL.append(f"agent_policy(unicode): {type(e).__name__}: {str(e)[:60]}")

print(f"\nRESULT: {'OK' if not FAIL else f'{len(FAIL)} FALLOS'}")
for f in FAIL[:30]:
    print("  ❌", f)
sys.exit(1 if FAIL else 0)
