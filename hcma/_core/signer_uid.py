#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""signer_uid.py — UID boundary for the human signer (Fable P0 "UID boundary").

PROBLEM it solves: Fable ruled that asymmetric signature alone is NOT enough, because the private
key with mode 600 in `~/.config/hcma/` can be read by the AGENT (it runs with the SAME UID as the
user). "Asymmetric signature alone adds nothing against that adversary."

SOLUTION: user separation (not file separation). The PRIVATE key lives in the HOME of a SEPARATE
signer user (`hcma-signer`), with mode 600 and a different owner. The runtime/agent (another UID)
can NOT read it due to filesystem permissions (not just by convention).

3-UID model (Fable 5th revision ruling):
  humano   : the interactive user (the operator, whoever installs) — reviews on THEIR TTY.
  agente   : hcma-agent  — runs the runtime. WITHOUT access to the private key NOR sudo to the
             signer.
  firmante : hcma-signer — owns the active-scheme private key. Only signs; no login shell.

Invariant: the AGENT has no sudo route to the SIGNER. The private key lives in the signer's home
(mode 600, owned by hcma-signer). Any attempt by the agent to read it fails with filesystem EACCES.

This module decides, according to the current UID, which path is used:
  - If running as `hcma-signer`: accesses the PRIVATE key (to sign).
  - If running as another user: ONLY the public key (to verify).

It does NOT replace `asymmetric_signature.py` (which keeps the signing mechanics): this layer decides
WHERE keys live by UID and avoids the "the agent reads the same user's private key" vector.
"""
import os

# El nombre del firmante es un usuario de SISTEMA FIJO (creado por setup_users.sh). NO se lee de
# HCMA_SIGNER_USER en el entorno: `_es_signer()` compara el UID real contra este nombre, y si viniera
# del env un proceso hijo podría forjarlo (HCMA_SIGNER_USER=<su usuario> => cree ser el firmante).
# Para el PATH (dónde están las claves) sí se honra HCMA_SIGNER_HOME/USER en `_signer_home()`.
SIGNER_USER = "hcma-signer"
AGENT_USER = os.environ.get("HCMA_AGENT_USER", "hcma-agent")
SIGNER_HOME = os.environ.get("HCMA_SIGNER_HOME", f"/var/lib/{SIGNER_USER}")

# Paths by role
PRIVATE_SIGNER = os.path.join(SIGNER_HOME, "humano_ed25519.key")
PUBLIC_SIGNER = os.path.join(SIGNER_HOME, "humano_ed25519.pub")

# Override for testing (tests only; in production the signer's real home is used). Se inicializa
# VACÍO y se setea SOLO vía monkeypatch del atributo de módulo: NO se lee de HCMA_SIGNER_TEST_DIR
# (cualquier proceso puede forjar el entorno y desactivar la frontera UID — hallazgo auditoría).
_DIR_TEST_OVERRIDE = ""


def _current_uid():
    return os.getuid()


_uid_actual = _current_uid  # Historical alias.
_legacy_uid_actual = _uid_actual


def _test_dir_override():
    """Override de test: SOLO el atributo de módulo `_DIR_TEST_OVERRIDE` (monkeypatch de tests).
    No lee env: `HCMA_SIGNER_TEST_DIR` en el entorno es un kill-switch espoofeable en producción."""
    return _DIR_TEST_OVERRIDE


def _is_signer():
    """Does this process run as the signer user? (determines whether it can read the private key).

    Deriva el nombre del UID REAL (`pwd.getpwuid(os.getuid())`), NO de variables de entorno:
    `getpass.getuser()` lee LOGNAME/USER/LNAME/USERNAME, que cualquier proceso puede forjar sin
    correr con ese UID. Compara contra `SIGNER_USER` (atributo de módulo, fijado al import por el
    entorno del servicio), NO contra `HCMA_SIGNER_USER` en runtime (spoofeable por un hijo)."""
    import pwd
    try:
        name = pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return False  # UID sin entrada en /etc/passwd: NO es el firmante (fail-closed)
    return name == SIGNER_USER


_es_signer = _is_signer  # Historical alias.
_legacy_es_signer = _es_signer


def _signer_home():
    """HOME del firmante resuelto en cada llamada: `HCMA_SIGNER_HOME` (env) > derivado de
    `HCMA_SIGNER_USER` (env) > atributo `SIGNER_HOME` (default / monkeypatch de tests)."""
    home = os.environ.get("HCMA_SIGNER_HOME")
    if home:
        return home
    user = os.environ.get("HCMA_SIGNER_USER")
    if user:
        return "/var/lib/" + user
    return SIGNER_HOME


def private_path():
    """Path of the PRIVATE key. ONLY accessible by the signer user (EACCES for others).

    `HCMA_SIGNER_HOME`/`HCMA_SIGNER_USER` (env) se resuelven en cada llamada (runtime dinámico);
    si no están, se usa el atributo `PRIVATE_SIGNER` (que los tests monkeypatchean)."""
    override = _test_dir_override()
    if override:
        return os.path.join(override, "humano_ed25519.key")
    if os.environ.get("HCMA_SIGNER_HOME") or os.environ.get("HCMA_SIGNER_USER"):
        return os.path.join(_signer_home(), "humano_ed25519.key")
    return PRIVATE_SIGNER


def public_path():
    """Path of the PUBLIC key. Readable by the runtime (any UID)."""
    override = _test_dir_override()
    if override:
        return os.path.join(override, "humano_ed25519.pub")
    if os.environ.get("HCMA_SIGNER_HOME") or os.environ.get("HCMA_SIGNER_USER"):
        return os.path.join(_signer_home(), "humano_ed25519.pub")
    return PUBLIC_SIGNER


def verify_uid_boundary():
    """Checks that the UID boundary is correctly set. Returns (ok, reason).

    ok=False if the current process (non-signer) can read the private key => the boundary is BROKEN.
    """
    priv_path = private_path()
    if not _is_signer():
        if os.path.exists(priv_path):
            try:
                with open(priv_path, "rb") as f:
                    f.read(1)
                return False, f"el UID actual ({_current_uid()}) PUEDE leer la privada de {SIGNER_USER}"
            except PermissionError:
                return True, "frontera UID OK: este UID no puede leer la privada"
            except OSError:
                return True, "privada inaccesible (no existe o sin permiso)"
        return True, "frontera UID OK: privada no existe en este alcance"
    return True, "corriendo como firmante (acceso legítimo a la privada)"


def require_uid_boundary():
    """FAIL-CLOSED (Fable P0 4th revision): ABORTS if the UID boundary is BROKEN.

    Fable: 'verificar_frontera_uid() only warns; if it only warns, it is fail-open'. Here it
    requires: if the current process (non-signer) can read the signer's private key, it raises
    RuntimeError instead of operating with the human channel broken.

    In TEST with HCMA_SIGNER_TEST_DIR (ephemeral keys) it is allowed; it does NOT depend on the
    ablation permission (Fable separation: the permission to turn off defenses is distinct from
    the UID exemption).
    """
    if _test_dir_override():
        return True
    ok, reason = verify_uid_boundary()
    if not ok:
        raise RuntimeError(
            f"frontera UID ROTA, negándose a operar (fail-closed): {reason}. "
            f"Correr el setup:\n{setup_instructions()}")
    return True


# ─────────────────────────────────────────────────────────────────────────────
# Assisted setup (run by a human/admin with sudo, ONCE)
# ─────────────────────────────────────────────────────────────────────────────
def setup_instructions():
    """Returns the EXACT instructions to create the signer user and move the key.

    The system does NOT create the user by itself (that would be self-elevating privileges). It
    prints the commands that the human runs manually with sudo. The agent only PROPOSES them.
    """
    return f"""# Crear el usuario firmante separado (frontera UID, P0 de Fable):
sudo useradd --system --create-home --home {SIGNER_HOME} --shell /usr/sbin/nologin {SIGNER_USER}

# Generar el par de claves COMO ese usuario (la privada nace en su home, dueño correcto):
sudo -u {SIGNER_USER} python3 {os.path.join(os.path.dirname(__file__), 'human_signature_cli.py')} generate-keys

# Ajustar permisos: privada 600, pública 644 (el runtime lee la pública, no la privada):
sudo chmod 600 {PRIVATE_SIGNER}
sudo chmod 644 {PUBLIC_SIGNER}

# (opcional) para que el runtime del agente lea la pública sin asumir ruta:
#   export HCMA_HUMANO_ED25519_PUB=$(cat {PUBLIC_SIGNER})
"""


if __name__ == "__main__":
    ok, reason = verify_uid_boundary()
    print(f"frontera UID: {'OK' if ok else 'ROTA'} — {reason}")
    if not ok:
        print("\n" + setup_instructions())
