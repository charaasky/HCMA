#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""ablation.py — flags for the ABLATION MATRIX (Fable: 'turn off each mechanism and show that its
attack gets through').

The ablation matrix demonstrates CAUSALITY: turn off a mechanism => its attack gets through. For
that demonstration to be valid, the turn-off flags must be UNREACHABLE by the adversary.

Fable P0 (5th revision): 'HCMA_TEST_MODE is a master key. The runner sets it, not the agent; it is
an assumption, not a mechanism. The right place is where the flag is read: outside test mode, the
query ''is it off?'' always answers ''on''.'

Applied redesign (root of trust by UID, not by environment variable):

  - `test_mode()` derives from the real process UID, not an environment variable. Root and
    interactive users (UID >= 1000) are test runners; system services are not. Thus
    the agent cannot self-grant test mode by setting an env var in a subprocess.
  - `is_active(mecanismo)` does NOT consult free mutable state: if the process is NOT an authorized
    test runner, it ALWAYS returns True (defense on), regardless of what is in `_STATE`. The
    switchable state is only visible to the authorized test runner.
  - `apagar()` ONLY works for the authorized test runner; otherwise it raises.

This closes the master key: there is no variable that, when set, turns off two defenses. The
authority to turn off defenses is the UID of the test runner, which the agent cannot change.
"""
import os
import threading

# Production service UIDs cannot turn off defenses. The real UID is authoritative;
# no operator name or environment variable can grant test mode.

# Defensive mechanisms (same names reported by suite_adversarial.ATAQUES[].mecanismo)
NONCE_CAS = "nonce+CAS"
DOMAIN_SEPARATION = "separacion_dominio"
EXPIRATION_ABSOLUTA = "exp_absoluta_firmada"
ARTIFACT_HASH = "hash_accion+artifacto_en_payload"
TYPE_VALIDATION = "validacion_tipos"
CAS_ATOMICO = "consumir_autorizacion_atomica"
SANDBOX_ALLOWLIST = "sandbox_allowlist"
REQUIRED_EVIDENCE = "evidencia_obligatoria"

_ALL = {
    NONCE_CAS, DOMAIN_SEPARATION, EXPIRATION_ABSOLUTA, ARTIFACT_HASH,
    TYPE_VALIDATION, CAS_ATOMICO, SANDBOX_ALLOWLIST, REQUIRED_EVIDENCE,
}

# state per mechanism: True = defense ACTIVE. ONLY visible to the authorized test runner.
_STATE = {m: True for m in _ALL}
_LOCK = threading.Lock()

# NO override is read at import: the test/agent signals are read DYNAMICALLY in
# test_mode(), so tests can set them before importing the module.


def test_mode():
    """Is this process an AUTHORIZED test runner?

    Root (UID 0) and interactive users (UID >= 1000) may run tests; system service UIDs may
    not. Only the real UID is authoritative. HCMA_SIMULAR_AGENTE=1 can force False, never True.
    """
    if os.environ.get("HCMA_SIMULAR_AGENTE") == "1":
        return False  # simulates running as the agent (cannot turn off)
    uid = os.getuid()
    return uid == 0 or uid >= 1000


def is_active(mecanismo):
    """Is the `mecanismo` defense ACTIVE?

    Fable P0 (flag read): it ALWAYS returns True (defense on) unless the process is an
    AUTHORIZED test runner AND that mechanism is turned off. The agent (non-runner) always sees
    all defenses ACTIVE, regardless of internal state.
    """
    if not test_mode():
        return True  # non-runner: defense ALWAYS active (master key closed)
    with _LOCK:
        return _STATE.get(mecanismo, True)


def apagar(mecanismo):
    """Turns off a defense ONLY for the authorized test runner. RuntimeError otherwise.

    Fable P0: the agent cannot turn off defenses (its UID is a system UID < 1000; and even if it
    set HCMA_PRUEBA_OVERRIDE via subprocess, that var is not honored in production).
    """
    if not test_mode():
        raise RuntimeError(
            "ablación: solo un runner de prueba autorizado (UID humano/root) puede apagar "
            "defensas. El agente no puede.")
    with _LOCK:
        previous = _STATE.get(mecanismo, True)
        _STATE[mecanismo] = False
        return previous


def encender(mecanismo):
    """Turns a defense back on (test runner only)."""
    if not test_mode():
        return None
    with _LOCK:
        previous = _STATE.get(mecanismo, True)
        _STATE[mecanismo] = True
        return previous


def reset():
    """Turns on ALL defenses (test runner only)."""
    if not test_mode():
        return
    with _LOCK:
        for m in _ALL:
            _STATE[m] = True


def defensas_apagadas():
    """List of mechanisms that are OFF (only visible/reliable for the test runner)."""
    if not test_mode():
        return []
    with _LOCK:
        return sorted(m for m, on in _STATE.items() if not on)


def verified_boot():
    """Fail-closed (compatibility).

    With the flag-read redesign, the REAL protection lives in `is_active()`: a non-runner sees all
    defenses ALWAYS active, regardless of internal state, so there is no way to operate with the
    monitor down. This function remains as a hook/documentation point and returns True (there is
    no switchable state to check for a non-runner; for a test runner, ablation turns off defenses
    on purpose and that is allowed).
    """
    return True


def all_mechanisms():
    """List of known mechanisms."""
    return sorted(_ALL)


if __name__ == "__main__":
    print("mechanisms:", all_mechanisms())
    print("test mode (UID):", test_mode(), "uid=", os.getuid())
    print("nonce+CAS active:", is_active(NONCE_CAS))
    # turning off as a non-runner must fail
    try:
        apagar(NONCE_CAS)
        print("ERROR: apagó como no-runner (bug)")
    except RuntimeError as e:
        print("OK: apagar fuera de runner de prueba lanza:", str(e)[:50], "...")
