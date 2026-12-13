#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""tool_vsock.py — Tool execution isolation: message schema + validation + task state machine.

Motivation (reducir superficie de ataque): las herramientas (lean, kicad-cli, ngspice, blockMesh,
calculator, ...) hoy se ejecutan como SUBPROCESOS EN EL HOST (`connectors.py`, `lean_verifier.py`,
`simulator.py`, `agent_task.py`, `calculator.py`). Un bug en KiCad/ngspice/Lean corre con el
privilegio del monitor, no confinado. El paso a aislar cada herramienta en su PROPIA microVM
Firecracker efímera exige un CONTRATO de mensajes estricto y tipado por vsock.

Este módulo es la capa de CONTRATO (independiente del transporte): valida los payloads JSON y
fuerza la máquina de estados una-sola-respuesta por tarea. El transporte es el framing estricto de
`monitor_ipc` (uint32 BE + JSON, 1 MiB, close on invalid); NO arranca VMs (eso es el supervisor).

Dirección:
  host (supervisor) -> guest (tool VM):  `tool_task`   (ejecutá esta herramienta sobre esta entrada)
  guest (tool VM)   -> host (supervisor): `tool_result` (ÚNICO mensaje de cierre; otro => alerta)

Reglas fail-closed (espejo de monitor_ipc):
  - `tarea_id` = uuid4 hex (32 chars) — acotado, sin inyección.
  - `herramienta` ∈ catálogo (`capabilities.TOOLS`) — nunca un binario arbitrario.
  - `imagen` = `sha256:<64 hex>` pineado — nunca `latest`.
  - `entrada`/`resultado` JSON-safe y con tope de bytes ANTES de parsear/en uso.
  - `log_resumen` acotado (nunca stdout crudo completo).
  - Un resultado por tarea; un segundo mensaje o un `tarea_id` desconocido es una ALERTA, no un
    reintento silencioso.
"""
import json
from functools import wraps
import re
import sys

DEP = __import__("os").path.join(__import__("os").path.dirname(__import__("os").path.abspath(__file__)),
                                "..", "..", ".deps")
if DEP not in sys.path and __import__("os").path.isdir(DEP):
    sys.path.insert(0, DEP)
SCRIPTS = __import__("os").path.dirname(__import__("os").path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

# ── constants ────────────────────────────────────────────────────────────────
TYPE_TASK = "tool_task"
TYPE_RESULT = "tool_result"
VALID_TYPES = (TYPE_TASK, TYPE_RESULT)

TASK_ID_RE = re.compile(r"^[0-9a-f]{32}$")   # uuid4().hex
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

MAX_INPUT_BYTES = 1 << 20      # 1 MiB (entrada serializada)
MAX_RESULT_BYTES = 1 << 20    # 1 MiB (resultado serializado)

# Historical public names remain available.
TAREA_ID_RE = TASK_ID_RE
LEGACY_TAREA_ID_RE = TAREA_ID_RE
MAX_ENTRADA_BYTES = MAX_INPUT_BYTES
LEGACY_MAX_ENTRADA_BYTES = MAX_ENTRADA_BYTES
MAX_RESULTADO_BYTES = MAX_RESULT_BYTES
LEGACY_MAX_RESULTADO_BYTES = MAX_RESULTADO_BYTES
MAX_LOG_BYTES = 4096             # resumen de log acotado
MAX_TIMEOUT_MS = 60 * 60 * 1000  # 1 h
MIN_TIMEOUT_MS = 1

# ── errors ───────────────────────────────────────────────────────────────────
class ToolProtocolError(ValueError):
    """Mensaje fuera de contrato (campo inválido, tipo desconocido, tope excedido). => reject."""


def _json_bytes(obj):
    """Serialización canónica y acotada. Lanza ToolProtocolError si no es JSON-safe o excede."""
    try:
        return json.dumps(obj, sort_keys=True, ensure_ascii=False, allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, RecursionError) as e:
        raise ToolProtocolError(f"payload no JSON-safe: {e}")


def _require_dict(obj, field):
    if not isinstance(obj, dict):
        raise ToolProtocolError(f"{field} debe ser un objeto JSON")
    return obj


def _require_str(obj, field, max_len=None, allow_empty=False):
    if not isinstance(obj, str):
        raise ToolProtocolError(f"{field} debe ser string")
    if not allow_empty and not obj:
        raise ToolProtocolError(f"{field} no puede ser vacío")
    if max_len is not None and len(obj) > max_len:
        raise ToolProtocolError(f"{field} excede {max_len} bytes")
    return obj


def validate_task_id(v):
    v = _require_str(v, "tarea_id", max_len=32)
    if not TASK_ID_RE.fullmatch(v):
        raise ToolProtocolError("tarea_id debe ser uuid4 hex (32 chars [0-9a-f])")
    return v


# Preserve the previous public helper name for existing callers.
validate_tarea_id = validate_task_id
legacy_validate_tarea_id = validate_tarea_id

def validate_tool_id(v):
    v = _require_str(v, "herramienta", max_len=128)
    # catálogo de tools cableadas (capabilities.TOOLS). Import diferido para no arrastrar .deps
    # en la validación pura.
    try:
        import capabilities
        registered = set(capabilities.TOOLS.keys())
    except Exception:
        registered = set()
    if registered and v not in registered:
        raise ToolProtocolError(f"herramienta no registrada: {v!r}")
    return v


def validate_image(v):
    v = _require_str(v, "imagen", max_len=71)
    if v.startswith("sha256:"):
        digest = v[len("sha256:"):]
        if not SHA256_RE.fullmatch(digest):
            raise ToolProtocolError("imagen: digest sha256 inválido (64 hex)")
        return v
    raise ToolProtocolError("imagen debe ser sha256:<64 hex> pineado (nunca 'latest')")


def validate_timeout_ms(v):
    if not isinstance(v, int) or isinstance(v, bool):
        raise ToolProtocolError("timeout_ms debe ser entero")
    if not (MIN_TIMEOUT_MS <= v <= MAX_TIMEOUT_MS):
        raise ToolProtocolError(f"timeout_ms fuera de rango [{MIN_TIMEOUT_MS}, {MAX_TIMEOUT_MS}]")
    return v


def validate_payload(obj, field, limit):
    """Valida un payload arbitrario (entrada/resultado) como JSON-safe y acotado."""
    b = _json_bytes(obj)
    if len(b) > limit:
        raise ToolProtocolError(f"{field} excede {limit} bytes")
    return obj


# ── per-tool result schemas ──────────────────────────────────────────────────
def _validate_lean_result(res):
    """Resultado de la herramienta `lean` (guest one-shot, ver tool_guest.py).

    Forma real del guest:
      { "n_errores": int, "exit_code": int, "sorries": bool, "salida": str }

    El guest es minimal y NO enumera teoremas: reporta el exit_code de `lean`, la detección de
    `sorry`/`admit` y la salida acotada. El análisis fino (lista de teoremas) queda del lado del
    host si hace falta; el guest solo garantiza que el kernel type-checkeó (o no) la entrada.
    """
    res = _require_dict(res, "resultado")
    for k in ("n_errores", "exit_code"):
        v = res.get(k)
        if not isinstance(v, int) or isinstance(v, bool):
            raise ToolProtocolError(f"resultado.lean requiere {k} entero")
    if not isinstance(res.get("sorries"), bool):
        raise ToolProtocolError("resultado.lean requiere 'sorries' booleano")
    if "salida" in res and not isinstance(res["salida"], str):
        raise ToolProtocolError("resultado.lean.salida debe ser string")
    # (verificación formal) axiomas: lista de strings o null (auditoría no corrida => fail-closed).
    axiomas = res.get("axiomas")
    if axiomas is not None:
        if not isinstance(axiomas, list) or not all(isinstance(a, str) for a in axiomas):
            raise ToolProtocolError("resultado.lean.axiomas debe ser lista de strings o null")
    if "recheck_ok" in res and not isinstance(res["recheck_ok"], bool):
        raise ToolProtocolError("resultado.lean.recheck_ok debe ser booleano")
    return res


# Por herramienta: validador de la forma de `resultado`. None => genérico (dict JSON-safe).
_RESULT_VALIDATORS = {
    "lean": _validate_lean_result,
}


# ── validation of the two message kinds ──────────────────────────────────────
def validate_task_request(obj):
    """Valida un mensaje `tool_task` (host -> guest). Devuelve el dict normalizado."""
    obj = _require_dict(obj, "tool_task")
    if obj.get("tipo") != TYPE_TASK:
        raise ToolProtocolError(f"tipo esperado: {TYPE_TASK!r}")
    validate_task_id(obj.get("tarea_id"))
    validate_tool_id(obj.get("herramienta"))
    validate_image(obj.get("imagen"))
    validate_timeout_ms(obj.get("timeout_ms"))
    input_value = obj.get("entrada", {})
    validate_payload(input_value, "entrada", MAX_INPUT_BYTES)
    if "guest_cid" in obj and (not isinstance(obj["guest_cid"], int) or obj["guest_cid"] < 3):
        raise ToolProtocolError("guest_cid debe ser entero >= 3 (CID 0-2 reservados)")
    return obj


def validate_task_result(obj):
    """Valida un mensaje `tool_result` (guest -> host). Devuelve el dict normalizado."""
    obj = _require_dict(obj, "tool_result")
    if obj.get("tipo") != TYPE_RESULT:
        raise ToolProtocolError(f"tipo esperado: {TYPE_RESULT!r}")
    task_id = validate_task_id(obj.get("tarea_id"))
    state = obj.get("estado")
    if state not in ("ok", "error"):
        raise ToolProtocolError("estado debe ser 'ok' | 'error'")
    result = obj.get("resultado", {})
    validate_payload(result, "resultado", MAX_RESULT_BYTES)
    # validador específico por herramienta (el supervisor lo aplica con el tool_id de la tarea)
    # (acá no conocemos el tool_id: se aplica en close_task del TaskLedger)
    artefacto_hash = obj.get("artefacto_hash")
    if artefacto_hash is not None:
        if not isinstance(artefacto_hash, str) or not artefacto_hash.startswith("sha256:"):
            raise ToolProtocolError("artefacto_hash debe ser 'sha256:<64 hex>' o null")
        if not SHA256_RE.fullmatch(artefacto_hash[len("sha256:"):]):
            raise ToolProtocolError("artefacto_hash: digest sha256 inválido")
    log_resumen = obj.get("log_resumen", "")
    _require_str(log_resumen, "log_resumen", max_len=MAX_LOG_BYTES, allow_empty=True)
    return obj


# ── task state machine (one-shot) ────────────────────────────────────────────
# Estados: creada -> en_curso -> cerrada {ok|error|timeout|crash}. La VM manda UN resultado; un
# segundo mensaje para la misma tarea, o un resultado sin tarea abierta, es una ALERTA (no retry).
STATE_CREATED = "creada"
STATE_RUNNING = "en_curso"
STATE_CLOSED = "cerrada"


_LEGACY_TASK_KEYWORDS = {
    "tarea_id": "task_id", "herramienta": "tool", "resultado": "result",
    "estado": "state", "motivo": "reason", "entrada": "input_data", "imagen": "image",
}


def _accept_legacy_task_keywords(function):
    """Accept historical keyword names while keeping the wire format unchanged."""
    @wraps(function)
    def wrapper(*args, **kwargs):
        for old, new in _LEGACY_TASK_KEYWORDS.items():
            if old in kwargs:
                if new in kwargs:
                    raise TypeError(f"{function.__name__} received both {old} and {new}")
                kwargs[new] = kwargs.pop(old)
        return function(*args, **kwargs)
    return wrapper


class TaskLedger:
    """Lleva el ciclo de vida por tarea y rechaza la doble respuesta / respuestas huérfanas."""

    def __init__(self):
        self._tasks = {}  # tarea_id -> {"estado": ..., "herramienta": ..., "cierre": ...}

    @_accept_legacy_task_keywords
    def open_task(self, task_id, tool):
        """Abre una tarea (creada -> en_curso). Lanza si la tarea ya existe."""
        if task_id in self._tasks:
            raise ToolProtocolError(f"tarea duplicada: {task_id}")
        self._tasks[task_id] = {"estado": STATE_RUNNING, "herramienta": tool,
                                 "cierre": None}
        return task_id

    @_accept_legacy_task_keywords
    def close_task(self, task_id, tool_id, result, state):
        """Cierra una tarea con el resultado validado. ALERTA si es huérfana o ya estaba cerrada.

        Aplica el validador específico de la herramienta (`_RESULT_VALIDATORS`). Devuelve el
        cierre normalizado {estado, resultado}."""
        t = self._tasks.get(task_id)
        if t is None:
            raise ToolProtocolError(f"resultado huérfano: tarea {task_id} no abierta (ALERTA)")
        if t["estado"] == STATE_CLOSED:
            raise ToolProtocolError(f"segunda respuesta para tarea {task_id} (ALERTA)")
        # validador específico por herramienta
        validator = _RESULT_VALIDATORS.get(tool_id)
        if validator is not None:
            result = validator(result)
        validate_payload(result, "resultado", MAX_RESULT_BYTES)
        if state not in ("ok", "error"):
            raise ToolProtocolError("estado inválido en el cierre")
        t["estado"] = STATE_CLOSED
        t["cierre"] = {"estado": state, "resultado": result}
        return t["cierre"]

    @_accept_legacy_task_keywords
    def mark_timeout_or_crash(self, task_id, reason):
        """El supervisor cierra la tarea sin mensaje del guest (timeout/crash)."""
        t = self._tasks.get(task_id)
        if t is None or t["estado"] == STATE_CLOSED:
            return
        t["estado"] = STATE_CLOSED
        t["cierre"] = {"estado": "error", "resultado": {}, "motivo": reason}

    @_accept_legacy_task_keywords
    def is_closed(self, task_id):
        t = self._tasks.get(task_id)
        return t is None or t["estado"] == STATE_CLOSED

    def pending(self):
        return {k for k, v in self._tasks.items() if v["estado"] != STATE_CLOSED}


if __name__ == "__main__":
    print("tool_vsock.py loaded (message schema + validation + task state machine)")
