#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""epoch.py — governed EPOCH (outside the store) for the anti-replay binding of authorizations.

Fable P0 (fable_nonce_fable.md): 'epoch that increments on every restore or rollback, stored
outside the store. This invalidates at once all authorizations issued before.'

The nonce alone is NOT enough against a full host restore: the nonces log goes back together with
the store. The EPOCH closes that gap: any restore/rollback increments the epoch, and any
authorization signed with an old epoch stops verifying (it stays bound to the current epoch).

The epoch lives OUTSIDE the versioned store (the monitor's own file), so a store restore does not
revert it. It is a monotonic counter that only the operator (or the monitor, on an explicit
restore) increments.
"""
import fcntl
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

# Epoch file, outside the store. Overridden via env for tests.
EPOCH_PATH = os.environ.get("HCMA_EPOCA_FILE", "/var/lib/hcma-monitor/epoca")


class EpochError(RuntimeError):
    """The epoch is missing or is not a monotonic integer (fail-closed)."""


def _read_epoch(path=None):
    path = path or EPOCH_PATH
    if not os.path.exists(path):
        raise EpochError("archivo de época ausente (fail-closed)")
    try:
        with open(path, "r", encoding="utf-8") as f:
            v = f.read().strip()
    except OSError as e:
        raise EpochError(f"época inválida: {e}")
    # Solo un contador monótono de dígitos ASCII (rechaza '-5', '1_0', '²', vacío...).
    if not v or not all("0" <= ch <= "9" for ch in v):
        raise EpochError(f"época inválida: no es un entero de dígitos ASCII: {v!r}")
    return int(v)


def current_epoch(path=None):
    """Returns the current epoch. Fail-closed: missing/invalid => EpochError."""
    return _read_epoch(path)


def increment_epoch(path=None):
    """Increments the epoch (called by the operator/monitor on restore/rollback).

    Fail-closed: if the file is missing, it does NOT create a new one by magic (that would reset
the counter and re-enable old authorizations). It requires the epoch to already exist.
    The read-modify-write is serialized with fcntl.flock on a stable lock file, and the new value
    is written to a temp file and atomically moved with os.replace (readers never see a truncated
    file). Returns the new epoch.
    """
    path = path or EPOCH_PATH
    lock_path = path + ".lock"
    lock_fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        current = _read_epoch(path)
        new_value = current + 1
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(str(new_value) + "\n")
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        return new_value
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


if __name__ == "__main__":
    import tempfile
    tmp = tempfile.mkdtemp(prefix="epoca_")
    p = os.path.join(tmp, "epoca")
    with open(p, "w") as f:
        f.write("0\n")
    print("época actual:", current_epoch(p))
    print("incrementar:", increment_epoch(p))
    print("época tras incrementar:", current_epoch(p))
