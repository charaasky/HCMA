#!/bin/sh
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
#
# setup_users.sh — set up the privilege boundary (Fable P0).
#
# Three-UID model: the interactive human reviews and confirms on their TTY;
# hcma-agent runs the agent without access to the private key or signer sudo;
# hcma-signer owns the active-scheme private key and has no login shell.
# The agent must have no sudo path to the signer. The private key belongs to the
# signer (mode 600). Only the human can invoke the signer after confirmation.
#
# By default this prints commands for the human to run; it does not elevate itself.
# To apply changes, the human runs: sh setup_users.sh --apply
set -u

SIGNER_USER="hcma-signer"
AGENT_USER="hcma-agent"
MONITOR_USER="hcma-monitor"
SIGNER_HOME="/var/lib/${SIGNER_USER}"
AGENT_HOME="/var/lib/${AGENT_USER}"
MONITOR_HOME="/var/lib/${MONITOR_USER}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
. "${SCRIPT_DIR}/i18n.sh"
hcmai_parse_lang "$@"

print_instructions() {
  echo "================================================================================"
  echo " Three-UID boundary (agent / human / signer)"
  echo "================================================================================"
  echo ""
  echo "# 1) Create the SIGNER user (signing only, no login shell):"
  echo "sudo /usr/sbin/useradd --system --create-home --home ${SIGNER_HOME} --shell /usr/sbin/nologin ${SIGNER_USER}"
  echo ""
  echo "# 2) Create the AGENT user (runs the runtime, no login shell):"
  echo "sudo /usr/sbin/useradd --system --create-home --home ${AGENT_HOME} --shell /usr/sbin/nologin ${AGENT_USER}"
  echo ""
  echo "# 2b) Create the MONITOR user (separate owner of the store, nonces, and epoch):"
  echo "sudo /usr/sbin/useradd --system --create-home --home ${MONITOR_HOME} --shell /usr/sbin/nologin ${MONITOR_USER}"
  echo "sudo chmod 0700 ${MONITOR_HOME}"
  echo ""
  echo "# 3) Generate the key pair as root, then change ownership to the signer:"
  echo "sudo env HCMA_SIGNER_USER=${SIGNER_USER} PYTHONPATH=${SCRIPT_DIR}/../../.deps python3 ${SCRIPT_DIR}/human_signature_cli.py generate-keys"
  echo "sudo chown -R ${SIGNER_USER}:${SIGNER_USER} ${SIGNER_HOME}"
  echo ""
  echo "# 4) Set permissions (private key 600 for signer only; public key 644 readable by agent):"
  echo "sudo chmod 600 ${SIGNER_HOME}/humano_ed25519.key"
  echo "sudo chmod 644 ${SIGNER_HOME}/humano_ed25519.pub"
  echo ""
  echo "# 5) Public key (optional, so the runtime can read it without assuming a path):"
  echo "cat ${SIGNER_HOME}/humano_ed25519.pub"
  echo ""
  echo "# 6) VERIFY that the agent cannot read the private key:"
  echo "sudo -u ${AGENT_USER} cat ${SIGNER_HOME}/humano_ed25519.key 2>&1 | head -1"
  echo "   # must return 'Permission denied'"
  echo ""
  echo "# 7) Verify there is no agent-to-signer sudo path (must be empty):"
  echo "sudo grep -R '${AGENT_USER}' /etc/sudoers /etc/sudoers.d 2>/dev/null || echo 'no sudo rule for the agent (OK)'"
  echo ""
  echo "================================================================================"
  echo " NOTE: the AGENT must not have sudo access to the SIGNER. If step 6 does not return"
  echo " 'Permission denied', or step 7 shows a rule, the boundary is BROKEN."
  echo "================================================================================"
}

apply_changes() {
  t "Applying three-UID configuration (requires a sudo password)..." "Aplicando configuración de tres UIDs (requiere contraseña de sudo)..."
  set -e
  if ! id "${SIGNER_USER}" >/dev/null 2>&1; then
    sudo /usr/sbin/useradd --system --create-home --home "${SIGNER_HOME}" --shell /usr/sbin/nologin "${SIGNER_USER}"
    echo "created ${SIGNER_USER}"
  else
    echo "${SIGNER_USER} already exists"
  fi
  if ! id "${AGENT_USER}" >/dev/null 2>&1; then
    sudo /usr/sbin/useradd --system --create-home --home "${AGENT_HOME}" --shell /usr/sbin/nologin "${AGENT_USER}"
    echo "created ${AGENT_USER}"
  else
    echo "${AGENT_USER} already exists"
  fi
  if ! id "${MONITOR_USER}" >/dev/null 2>&1; then
    sudo /usr/sbin/useradd --system --create-home --home "${MONITOR_HOME}" --shell /usr/sbin/nologin "${MONITOR_USER}"
    echo "created ${MONITOR_USER}"
  else
    echo "${MONITOR_USER} already exists"
  fi
  sudo chmod 0700 "${MONITOR_HOME}"
  echo "monitor home: ${MONITOR_HOME} (0700)"
  # Generate keys as root without relying on the desktop PATH/PYTHONPATH, then
  # transfer ownership to the signer. The private key remains in the signer home.
  if [ ! -f "${SIGNER_HOME}/humano_ed25519.key" ]; then
    sudo env HCMA_SIGNER_USER="${SIGNER_USER}" PYTHONPATH="${SCRIPT_DIR}/../../.deps" \
      python3 "${SCRIPT_DIR}/human_signature_cli.py" generate-keys \
      && sudo chown -R "${SIGNER_USER}:${SIGNER_USER}" "${SIGNER_HOME}"
  else
    echo "keys already generated in ${SIGNER_HOME}"
  fi
  sudo chmod 600 "${SIGNER_HOME}/humano_ed25519.key"
  sudo chmod 644 "${SIGNER_HOME}/humano_ed25519.pub"
  # TRUST ANCHOR: root-owned public-key hash outside the agent's write access.
  # The agent could replace the public key; this pin binds it.
  if [ -z "${HCMA_PUBLICA_PIN:-}" ]; then
    PIN="$(sudo cat "${SIGNER_HOME}/humano_ed25519.pub" | tr -d '\n' | sha256sum | cut -d' ' -f1)"
  else
    PIN="${HCMA_PUBLICA_PIN}"
  fi
  sudo install -d -m 0755 -o root -g root /etc/hcma
  printf '%s\n' "${PIN}" | sudo install -m 0644 -o root -g root /dev/stdin /etc/hcma/publica.pin
  echo "publica.pin trust anchor = ${PIN}"
  t "done." "listo."
}

case "${1:-}" in
  --apply)
    apply_changes
    ;;
  *)
    print_instructions
    ;;
esac
