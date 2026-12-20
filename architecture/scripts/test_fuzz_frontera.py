#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_fuzz_frontera.py — fuzzing determinista de los parsers de frontera (issue #231, parte 1).

Invariante no-crash / fail-closed: para entradas malformadas/extremas, los parsers de frontera
NUNCA crashean con excepciones inesperadas (TypeError/RecursionError/OverflowError/MemoryError/
IndexError/KeyError/AttributeError/UnicodeEncodeError...). Sólo pueden:

  - devolver un valor (éxito o fail-closed), o
  - lanzar una subclase de ValueError (FrameError/ProtoError/InvalidIntentError).

`extract_math_docx` y los zips admiten además `zipfile.BadZipFile` / `ET.ParseError` (fallo de
formato de documento, no de proceso). Semilla FIJA para reproducibilidad (determinista).
"""
import os
import random
import socket
import struct
import sys
import tempfile
import zipfile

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


# ── [1] hcma_proxy._dechunk: bytes arbitrarios (fail-open, nunca crashea) ─────
print("[1] _dechunk (bytes arbitrarios)")
for _ in range(N):
    _fuzz_call("_dechunk", HP._dechunk, _rand_bytes(512))

# regresión #229: tamaño chunk negativo / con signo explícito se rechaza sin crash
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
    intent = _rand_json()
    _fuzz_call("validate_intent", CI.validate_intent, intent)
for _ in range(N):
    _fuzz_call("_validate_json_pure", CI._validate_json_pure, _rand_json())
# regresión: campo descriptivo (resumen) y url/destino deben rechazarse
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

# ── [3] monitor_ipc.receive_frame: frames binarios arbitrarios ───────────────
print("[3] monitor_ipc.receive_frame (frames arbitrarios)")


def _fuzz_monitor_frame():
    a, b = socket.socketpair()
    a.settimeout(1.0)
    b.settimeout(1.0)
    hlen = rng.choice([0, 1, rng.randint(0, MI.MAX_FRAME_BYTES + 10),
                       rng.randint(0, 0xFFFFFFFF)])
    header = struct.pack(">I", hlen & 0xFFFFFFFF)
    try:
        a.sendall(header + _rand_bytes(512))
    except OSError:
        pass
    a.close()
    _fuzz_call("monitor_ipc.receive_frame", MI.receive_frame, b)
    b.close()


for _ in range(N):
    _fuzz_monitor_frame()

# ── [4] {llm,mcp}_egress_proto.receive: frames (2x u32) arbitrarios ──────────
print("[4] llm_egress_proto.receive_frame / mcp_egress_proto.receive")


def _fuzz_llm_frame():
    a, b = socket.socketpair()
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
    b.close()


def _fuzz_mcp_frame():
    a, b = socket.socketpair()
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
    b.close()


for _ in range(N):
    _fuzz_llm_frame()
for _ in range(N):
    _fuzz_mcp_frame()

# ── [5] extract_omml: zips aleatorios (fail-closed, sin crash de proceso) ────
print("[5] extract_omml.extract_math_docx (zips aleatorios)")


def _fuzz_omml_nozip():
    fd, path = tempfile.mkstemp(suffix=".docx")
    os.write(fd, _rand_bytes(500))
    os.close(fd)
    try:
        try:
            OM.extract_math_docx(path)
        except zipfile.BadZipFile:
            pass  # esperado: no es un zip
        except Exception as e:  # noqa: BLE001
            FAIL.append(f"extract_math_docx(no-zip): {type(e).__name__}: {str(e)[:80]}")
    finally:
        os.unlink(path)


def _fuzz_omml_zip():
    fd, path = tempfile.mkstemp(suffix=".docx")
    os.close(fd)
    try:
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("word/document.xml", _rand_bytes(2000))
        try:
            r = OM.extract_math_docx(path)
            if not isinstance(r, dict):
                FAIL.append("extract_math_docx(zip): no devolvió dict")
        except OM.ET.ParseError:
            pass  # esperado: XML no-OMML/malformado
        except Exception as e:  # noqa: BLE001
            FAIL.append(f"extract_math_docx(zip): {type(e).__name__}: {str(e)[:80]}")
    finally:
        os.unlink(path)


for _ in range(60):
    _fuzz_omml_nozip()
for _ in range(40):
    _fuzz_omml_zip()

# regresión #221: zip SIN document.xml -> error dict (no crash)
fd, path = tempfile.mkstemp(suffix=".docx")
os.close(fd)
try:
    with zipfile.ZipFile(path, "w") as z:
        z.writestr("word/_rels/document.xml.rels", b"x")
    r = OM.extract_math_docx(path)
    if not (isinstance(r, dict) and "error" in r):
        FAIL.append("extract_math_docx: zip sin document.xml no devolvió error dict")
finally:
    os.unlink(path)

# ── [6] agent_policy: namespaces reservados (regresión determinista) ─────────
print("[6] agent_policy.agent_key_violation (namespaces reservados)")
for ns in ("mcp:", "mcp_receta:", "mcp_obs:", "evidencia:", "obligacion:", "sim:",
           "registro_fuentes:", "evento:", "resultado:", "dominio:", "eval:", "plan:",
           "prop:", "uso:", "inventario:"):
    v = AP.agent_key_violation(ns + "x")
    if v is None or v[0] != "reserved":
        FAIL.append(f"agent_policy: {ns!r} no reservado -> {v}")

print(f"\nRESULT: {'OK' if not FAIL else f'{len(FAIL)} FALLOS'}")
for f in FAIL[:30]:
    print("  ❌", f)
sys.exit(1 if FAIL else 0)
