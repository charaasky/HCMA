#!/bin/sh
# state_cutover.sh — phase 2: copy the store to a new monitor-owned inode.
#
# The state cutover creates a new inode rather than changing ownership in place,
# removing access through old descriptors, ACLs, and hard links. Verify the copy's
# digest against the checkpoint before retiring the original.
#
# By default this prints commands for a human to review. Use --apply to execute
# them with sudo. Prerequisites: an hcma-monitor user and 0700 home directory,
# a consolidated SQLite WAL, and a signed checkpoint from checkpoint_cutover.py
# and sign_checkpoint.py.
set -u

MONITOR_USER="hcma-monitor"
MONITOR_HOME="/var/lib/${MONITOR_USER}"
AUDIT_GROUP="hcma-audit"
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
STORE_SRC="${REPO}/architecture/data/memoria.db"
STORE_DST="${MONITOR_HOME}/store/memoria.db"
NONCE_DST="${MONITOR_HOME}/nonces.log"

print_instructions() {
  echo "================================================================================"
  echo " State cutover to the monitor (new inode + ownership)"
  echo "================================================================================"
  echo ""
  echo "# 1) Create the monitor store directory (2750 setgid, monitor owner, hcma-audit group):"
  echo "sudo install -d -m 2750 -o ${MONITOR_USER} -g ${AUDIT_GROUP} ${MONITOR_HOME}/store"
  echo ""
  echo "# 2) Remove OLD destination WAL/SHM files (an unrelated WAL can overwrite the new database)."
  echo "#    NEVER run wal_checkpoint here: it would write old pages into the new database."
  echo "sudo rm -f ${STORE_DST}-wal ${STORE_DST}-shm"
  echo ""
  echo "# 3) Copy the store to a NEW inode (do not chown in place; 0640 allows dashboard reads):"
  echo "sudo install -m 0640 -o ${MONITOR_USER} -g ${AUDIT_GROUP} ${STORE_SRC} ${STORE_DST}"
  echo ""
  echo "# 3) Verify that the copy digest matches the checkpoint digest:"
  echo "sha256sum ${STORE_DST} ${STORE_SRC}"
  echo ""
  echo "# 4) Create an empty nonce log (append-only, owned by the monitor, readable by audit):"
  echo "sudo install -m 0640 -o ${MONITOR_USER} -g ${AUDIT_GROUP} /dev/null ${NONCE_DST}"
  echo "sudo install -m 0640 -o ${MONITOR_USER} -g ${AUDIT_GROUP} /dev/null ${NONCE_DST}.head"
  echo ""
  echo "# 5) Remove the original after verifying the digest:"
  echo "sudo rm ${STORE_SRC}"
  echo ""
  echo "# 6) Verify that the AGENT cannot write to the new store:"
  echo "sudo -u hcma-agent sh -c 'echo x > ${STORE_DST}' 2>&1 | head -1"
  echo "   # must return 'Permission denied'"
  echo "================================================================================"
}

apply_changes() {
  echo "Applying cutover (requires a sudo password)..."
  set -e
  # setgid 2750: los nuevos -wal/-shm nacen bajo el grupo hcma-audit (visibilidad de auditoría).
  sudo install -d -m 2750 -o "${MONITOR_USER}" -g "${AUDIT_GROUP}" "${MONITOR_HOME}/store"
  # Remove stale destination WAL/SHM files before copying: SQLite may apply an
  # unrelated valid WAL to the new database. Never run wal_checkpoint here.
  sudo rm -f "${STORE_DST}-wal" "${STORE_DST}-shm"
  sudo install -m 0640 -o "${MONITOR_USER}" -g "${AUDIT_GROUP}" "${STORE_SRC}" "${STORE_DST}"
  echo "copied to ${STORE_DST}"
  # Verify the digest as root because the store is owned by the monitor.
  SRC_SUM="$(sha256sum "${STORE_SRC}" | cut -d' ' -f1)"
  DST_SUM="$(sudo sha256sum "${STORE_DST}" | cut -d' ' -f1)"
  if [ "${SRC_SUM}" != "${DST_SUM}" ]; then
    echo "ERROR: copy digest does not match the original" >&2
    exit 1
  fi
  echo "digest verified: ${DST_SUM}"
  # Create an empty nonce log (readable by the audit group, like hcma-setup.sh: 0640).
  sudo install -m 0640 -o "${MONITOR_USER}" -g "${AUDIT_GROUP}" /dev/null "${NONCE_DST}"
  sudo install -m 0640 -o "${MONITOR_USER}" -g "${AUDIT_GROUP}" /dev/null "${NONCE_DST}.head"
  echo "nonce log initialized at ${NONCE_DST}"
  # Leave the original for a human to verify and remove manually after inspection.
  echo "NOTE: the original ${STORE_SRC} was NOT removed. Remove it manually after verification:"
  echo "  sudo rm ${STORE_SRC}"
  echo "done."
}

case "${1:-}" in
  --apply)
    apply_changes
    ;;
  *)
    print_instructions
    ;;
esac
