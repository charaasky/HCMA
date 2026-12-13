#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""execution_ledger.py — execution ledger (append-only, hash-chained).

Fable ruling (`fable_dashboard_fable.md`): the dashboard needs an EXTERNAL source of TRUTH of the
effects actually executed, not HCMA's own log (which would be judge and party). This ledger
records, at the execution point, each risk>=1 effect: `tool_id`, `hash_accion` (canonical identity
of what was executed), `nonce` and `epoca`.

Properties:
  - append-only: only appended; no deletion or rewriting.
  - hash-chained: each line = sha256(prev_hash | payload), and the last hash is stored in an
    anti-truncation `.head` file (same pattern as nonces_monitor).
  - in production this file lives in a MONITOR directory (UID 999, 0700), outside the agent's
    (101) write scope. The one that records is the execution point (proxy or monitor), NOT the
    agent.

See LEDGER_RECONCILIACION.md for the deployment design.
"""
import fcntl
import hashlib
import json
import os
import time


def _hash_line(prev_hash, payload):
    return hashlib.sha256((prev_hash + "|" + payload).encode("utf-8")).hexdigest()


import functools as _state_compat_functools


def _accept_legacy_state_keyword(function):
    """Preserve the historical estado keyword."""
    @_state_compat_functools.wraps(function)
    def wrapper(*args, **kwargs):
        if "estado" in kwargs:
            if "state" in kwargs:
                raise TypeError(f"{function.__name__} received both estado and state")
            kwargs["state"] = kwargs.pop("estado")
        return function(*args, **kwargs)
    return wrapper


class ExecutionLedger:
    def __init__(self, path):
        self.path = path
        self.head_path = path + ".head"

    def _last_hash(self):
        if os.path.exists(self.head_path):
            with open(self.head_path, "r", encoding="utf-8") as f:
                h = f.read().strip()
            return h if h else ""
        return ""

    def _write_head(self, h):
        tmp = self.head_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(h + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.head_path)

    @_accept_legacy_state_keyword
    def register(self, tool_id, action_hash, nonce, epoch, state="completado"):
        """Adds an execution to the ledger. Returns the line hash. Serializes with a lock.

        `estado` records the OUTCOME at the execution point: 'completado' (full success) or
        'enviado' (the request reached the wire but the response failed, e.g. oversized/timeout).
        A ledger that only records successes would hide an exfiltration whose response failed, so
        the egress point must record 'enviado' too.
        """
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "a", encoding="utf-8") as f:
            fcntl.flock(f, fcntl.LOCK_EX)
            try:
                prev = self._last_hash()
                entry = {
                    "ts": time.time(),
                    "tool_id": tool_id,
                    "hash_accion": action_hash,
                    "nonce": nonce,
                    "epoca": epoch,
                    "estado": state,
                }
                payload = json.dumps(entry, sort_keys=True, ensure_ascii=False)
                h = _hash_line(prev, payload)
                entry["prev"] = prev
                entry["hash"] = h
                f.write(json.dumps(entry, sort_keys=True, ensure_ascii=False) + "\n")
                f.flush()
                os.fsync(f.fileno())
                self._write_head(h)
            finally:
                fcntl.flock(f, fcntl.LOCK_UN)
        return h

    def read(self):
        """Reads all entries. Returns (entries, cadena_integra: bool)."""
        if not os.path.exists(self.path):
            return [], True
        inputs = []
        prev = ""
        integra = True
        with open(self.path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    e = json.loads(line)
                except json.JSONDecodeError:
                    integra = False
                    continue
                # recompute the line hash (without the hash nor prev field)
                payload = {k: v for k, v in e.items() if k not in ("hash", "prev")}
                payload_json = json.dumps(payload, sort_keys=True, ensure_ascii=False)
                expected = _hash_line(prev, payload_json)
                if e.get("hash") != expected or e.get("prev") != prev:
                    integra = False
                inputs.append(e)
                prev = e.get("hash", "")
        # verify against .head (anti-truncation)
        head = self._last_hash()
        if inputs and (head != inputs[-1].get("hash", "")):
            integra = False
        return inputs, integra


    # Historical public name.
    leer = read
    legacy_leer = leer


def get_ledger_path():
    """Path of the execution ledger configured via the environment, or '' if not set."""
    return os.environ.get("HCMA_EJECUCION_LEDGER", "")


@_accept_legacy_state_keyword
def register_if_configured(tool_id, action_hash, nonce, epoch, state="completado"):
    """Records an execution in the external ledger IF configured.

    Returns True if recorded, False if no ledger is configured (not an error). Raises OSError if
    the configured ledger is not writable: the caller decides whether that is a security failure
    (fail-closed) or a log. In production the ledger lives in /var/lib/hcma-monitor/ledger/ or
    /var/lib/hcma-proxy/ledger/ (0700 of the owner UID): the agent (101) cannot write it.
    """
    path = get_ledger_path()
    if not path:
        return False
    ExecutionLedger(path).register(tool_id, action_hash, nonce or "", epoch or 0, estado=state)
    return True


if __name__ == "__main__":
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        lg = ExecutionLedger(os.path.join(d, "ejecucion.log"))
        h1 = lg.register("http", "abc123", "n1", 1)
        h2 = lg.register("openfoam", "def456", "n2", 1)
        entries, integra = lg.read()
        print("entradas:", len(entries), "integra:", integra, "h1==h2:", h1 == h2)
