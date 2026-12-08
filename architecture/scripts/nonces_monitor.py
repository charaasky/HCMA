#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""nonces_monitor.py — MONOTONIC, append-only nonce registry, OUTSIDE the versioned store.

Fable P0 (6th revision + fable_nonce_fable.md query): an anti-replay registry must be MONOTONIC,
and a versioned store is REVERTIBLE by design. 'Putting monotonic state inside revertible state is
a category error.'

That is why the consumed nonce does NOT live in the SQLite `nonces_consumidos` table (which a
restore can revert), but in a separate APPEND-ONLY LOG owned by the MONITOR (outside the store).

Design (Fable's 'A formalized as C' option):
  1. Authoritative on-disk LOG, append + fsync BEFORE applying (crash => authorization burned
     without effect, the human re-signs). Never the reverse.
  2. Process memory = only a CACHÉ of the log; rebuilt on startup.
  3. FAIL-CLOSED startup: if the log is missing / corrupt / the chain does not verify, the monitor
     does NOT accept authorizations. An empty log never means 'no nonce consumed'.
  4. STATE BINDING: the authorization is bound to (operation hash, parent version of the store CAS,
     expiration, epoch). The nonce is the SECOND line of defense, not the only one.
  5. EPOCH is incremented on every restore/rollback, stored outside the store.

ARCHITECTURE NOTE: in the FULL MEDIATION model (see MEDIACION_COMPLETA.md), this module runs
INSIDE the `hcma-monitor` process (UID 103, host), NOT inside the agent runtime. This module is the
primitive; the next step is to extract the monitor into a separate process.
"""
import json
import os
import sys
import time
import hashlib

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

# Path of the authoritative log (outside the versioned store; owned by the monitor).
# Overridden via env for tests.
LOG_PATH = os.environ.get("HCMA_NONCE_LOG", "/var/lib/hcma-monitor/nonces.log")


class NonceLogError(RuntimeError):
    """The nonces log is missing, corrupt, or its chain does not verify (fail-closed)."""


def _hash_line(prev_hash, nonce, tool_id, action_hash, ts, epoch):
    canon = json.dumps({"prev": prev_hash, "nonce": nonce, "tool_id": tool_id,
                        "hash_accion": action_hash, "ts": ts, "epoca": epoch},
                       sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


class NonceRegistry:
    """Append-only log of consumed nonces, with hash chain and fail-closed startup."""

    def __init__(self, path=None, current_epoch=0):
        self.path = path or LOG_PATH
        self.head_path = self.path + ".head"  # anchored head (detects tail truncation)
        self._consumidos = set()   # in-memory cache
        self._cabeza = ""          # hash of the last record (head of chain)
        self._cabeza_previa = ""  # hash del registro anterior (para reparar crash append/ancla)
        self._epoch = current_epoch
        self._open = False
        self._offset = 0           # byte offset ya sincronizado (lectura incremental de la cola)

    def open_registry(self, fail_closed=True):
        """Loads the log and verifies the chain. If corrupt/missing and fail_closed, ABORTS.

        Fable P0: fail-closed startup — an empty log NEVER means 'no nonce consumed'. In
        production, the absence of the log is a reason to block (not to open 'empty').
        """
        if os.path.exists(self.path):
            try:
                with open(self.path, "r", encoding="utf-8") as f:
                    lines = [l for l in f.read().splitlines() if l.strip()]
            except OSError as e:
                raise NonceLogError(f"log de nonces inaccesible: {e}")
            prev = ""
            prev_prev = ""
            for i, line in enumerate(lines):
                try:
                    rec = json.loads(line)
                except (ValueError, TypeError):
                    if fail_closed:
                        raise NonceLogError(f"linea {i} corrupta (no JSON)")
                    continue
                expected = _hash_line(prev, rec.get("nonce", ""), rec.get("tool_id", ""),
                                       rec.get("hash_accion", ""), rec.get("ts", ""),
                                       rec.get("epoca", 0))
                if rec.get("hash") != expected:
                    if fail_closed:
                        raise NonceLogError(f"cadena rota en linea {i}")
                self._consumidos.add(rec.get("nonce", ""))
                prev_prev = prev
                prev = rec.get("hash", "")
            self._cabeza = prev
            self._cabeza_previa = prev_prev
            self._offset = os.path.getsize(self.path)
            # TAIL TRUNCATION DETECTION (Fable 7th): the head must match an anchor stored apart.
            # If the log was truncated (the last N lines were deleted), the internal chain remains
            # 'valid' but the head does not match the anchor => fail-closed.
            self._verify_cabeza_anclada(fail_closed)
            self._open = True
            return self
        # log missing
        if fail_closed:
            raise NonceLogError("log de nonces ausente: el monitor no acepta autorizaciones "
                                "(arranque fail-closed). Crear el log vacío explícitamente.")
        # dev/test mode: missing log => opens empty (but explicit, not silent)
        self._open = True
        return self

    def _ensure_open(self):
        if not self._open:
            raise NonceLogError("registro de nonces no abierto")

    def _escribir_ancla(self, head):
        """Escribe el ancla de forma ATÓMICA (temp + os.replace): nunca deja un .head vacío/parcial
        si el proceso muere a mitad de la escritura."""
        os.makedirs(os.path.dirname(self.head_path), exist_ok=True)
        tmp = self.head_path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                f.write(head + "\n")
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.head_path)
        except OSError as e:
            raise NonceLogError(f"no se pudo fijar el ancla: {e}")

    def _verify_cabeza_anclada(self, fail_closed=True):
        """Compara la cabeza del log con el ancla aparte (detecta truncado de cola).

        - Ancla ausente + log no vacío: primera vez, la fija.
        - Ancla == cabeza_previa (log 1 registro adelante): crash entre append y ancla; se acepta y repara.
        - Ancla vacía + log no vacío: escritura interrumpida => fail-closed.
        - Ancla != cabeza (y no cabeza_previa): log truncado => fail-closed.
        """
        if os.path.exists(self.head_path):
            try:
                with open(self.head_path, "r", encoding="utf-8") as f:
                    anchor = f.read().strip()
            except OSError as e:
                raise NonceLogError(f"ancla de cabeza inaccesible: {e}")
            if not anchor:
                if self._cabeza and fail_closed:
                    raise NonceLogError("ancla de cabeza vacía (escritura interrumpida)")
                return
            if anchor != self._cabeza:
                if anchor == self._cabeza_previa:
                    self._escribir_ancla(self._cabeza)
                elif fail_closed:
                    raise NonceLogError(
                        f"log truncado: cabeza actual '{self._cabeza[:12]}...' != ancla "
                        f"'{anchor[:12]}...' (borraron la cola)")
        else:
            if self._cabeza:
                self._escribir_ancla(self._cabeza)

    def consumido(self, nonce):
        """Was the nonce already consumed? (in-memory cache, synchronized with the log)."""
        self._ensure_open()
        return nonce in self._consumidos

    def consumir(self, nonce, tool_id, action_hash):
        """Consumes a nonce: append + fsync BEFORE returning True (monotonic content).

        Fable P0 (consume before apply + exclusive lock): first the nonce is written to the log and
        fsynced; ONLY then does the caller apply the effect. A crash between the two burns the
        authorization without effect (safe). `fcntl.flock` prevents TWO processes from spending the
        same nonce (Fable 7th: while the monitor is a library, the append needs an exclusive lock).
        Returns False if the nonce was already present (replay).
        """
        import fcntl
        self._ensure_open()
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(self.path, "a+", encoding="utf-8") as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)  # exclusive lock: a single consumer
            # Re-sync ONLY the TAIL appended since the last read, not the whole log. The previous
            # whole-file re-read + re-parse made every consume O(n) (quadratic cumulative) and
            # serialized all consumers under the lock.
            cur_size = os.fstat(f.fileno()).st_size
            if cur_size < self._offset:
                # log truncado/reemplazado: reconstruir la caché desde cero. La tamper-evidence
                # (cabeza vs ancla) se impone en open_registry, no acá.
                f.seek(0)
                self._consumidos.clear()
            else:
                f.seek(self._offset)
            for l in f.read().splitlines():
                l = l.strip()
                if not l.startswith("{"):
                    continue
                try:
                    rec = json.loads(l)
                    n = rec.get("nonce")
                    if n:
                        self._consumidos.add(n)
                    h = rec.get("hash", "")
                    if h:
                        self._cabeza = h
                except (ValueError, TypeError):
                    pass
            self._offset = cur_size
            if nonce in self._consumidos:
                return False
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            new_hash = _hash_line(self._cabeza, nonce, tool_id, action_hash, ts, self._epoch)
            line = json.dumps({"nonce": nonce, "tool_id": tool_id, "hash_accion": action_hash,
                                "ts": ts, "epoca": self._epoch, "hash": new_hash},
                               sort_keys=True, ensure_ascii=False)
            f.write(line + "\n")
            f.flush()
            os.fsync(f.fileno())
            self._consumidos.add(nonce)
            self._cabeza = new_hash
            self._offset = os.fstat(f.fileno()).st_size  # avanzar tras nuestro append
            # update the head anchor (same dir, atómico)
            self._escribir_ancla(new_hash)
            fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return True


# per-process singleton (the monitor keeps ONE live instance)
_instance = None


def registry(current_epoch=0):
    global _instance
    if _instance is None:
        _instance = NonceRegistry(current_epoch=current_epoch)
    return _instance


if __name__ == "__main__":
    # self-contained demo
    import tempfile
    tmp = tempfile.mkdtemp(prefix="nonces_")
    p = os.path.join(tmp, "nonces.log")
    r = NonceRegistry(path=p)
    r.open_registry(fail_closed=False)
    print("consumir abc:", r.consumir("abc", "openfoam", "h1"))
    print("consumir abc de nuevo (replay):", r.consumir("abc", "openfoam", "h1"))
    print("consumir def:", r.consumir("def", "openfoam", "h2"))
    # reopen (persistence + chain)
    r2 = NonceRegistry(path=p)
    r2.open_registry(fail_closed=True)
    print("tras reabrir, consumido abc:", r2.consumido("abc"))
    print("tras reabrir, consumido def:", r2.consumido("def"))
