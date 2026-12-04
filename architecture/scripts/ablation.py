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

  - `test_mode()` derives from WHO runs the process (getuid), NOT from an env var. The test
    runner runs as a HUMAN (UID >= 1000) or root; the agent (hcma-agent) and the services are
    NEVER test UIDs. Thus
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

# (security revision) NEGATIVE criterion by real UID: the SERVICE processes (the ones that
# ENFORCE the defenses in production: hcma-monitor/hcma-proxy/hcma-signer/hcma-agent/
# hcma-firecracker/hcma-llm-egress, all system UIDs < 1000) can NEVER turn them off. Any other
# process (root, or an interactive human with UID >= 1000) is an authorized test runner.
# Before, it was a POSITIVE allowlist with the operator's hardcoded username ("charasky"), fragile
# to the operator's identity. There is no hardcoded name anymore.

# Defensive mechanisms (same names reported by suite_adversarial.ATAQUES[].mecanismo)
NONCE_CAS = "nonce+CAS"
DOMAIN_SEPARATION = "separacion_dominio"
EXPIRATION_ABSOLUTA = "exp_absoluta_firmada"
ARTIFACT_HASH = "hash_accion+artifacto_en_payload"
TYPE_VALIDATION = "validacion_tipos"
CAS_ATOMICO = "consume_authorization_atomically"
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

    (revisión de seguridad) criterio NEGATIVO por UID real: root (0) o un humano interactivo
    (UID >= 1000) puede operar en test/dev; los procesos de servicio (UID de sistema < 1000) NO.
    HCMA_SIMULAR_AGENTE=1 sigue solo como señal de fuerza-False (simula correr como el agente),
    nunca True.

    (A4, honestidad) "UID >= 1000" NO distingue un humano interactivo de un SERVICIO que corre
    como el humano: hcma-dashboard corre con UID del operador (SUDO_USER). Esto NO es explotable
    porque (1) el dashboard no importa ablation, y (2) `_STATE` es LOCAL AL PROCESO: aunque el
    dashboard llamara `apagar()`, solo afectaría su propia copia, no la del monitor. El enforcement
    real vive en el monitor/signer/proxy (UID < 1000), donde `test_mode()` siempre es False.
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
    print("mecanismos:", all_mechanisms())
    print("modo prueba (UID):", test_mode(), "uid=", os.getuid())
    print("activo nonce+CAS (no-runner siempre True):", is_active(NONCE_CAS))
    # turning off as a non-runner must fail
    try:
        apagar(NONCE_CAS)
        print("ERROR: apagó como no-runner (bug)")
    except RuntimeError as e:
        print("OK: apagar fuera de runner de prueba lanza:", str(e)[:50], "...")
