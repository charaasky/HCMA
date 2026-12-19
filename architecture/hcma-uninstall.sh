#!/bin/sh
# hcma-uninstall.sh — uninstalls the HCMA architecture idempotently and fail-safe.
# SPDX-License-Identifier: Apache-2.0
#
# Reverses what `hcma-install.sh` installs: systemd services, users/groups,
# directories, binaries, auditd rules, and the nftables firewall.
#
# Does NOT uninstall package-manager packages (firecracker/clang/golang/...):
# they are listed at the end for manual removal because they may be shared.
#
# Usage:  sudo sh hcma-uninstall.sh
set -u   # no set -e: continue cleanup even if a step fails

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root access required)..."
  exec sudo sh "$0" "$@"
fi

paso() { echo ""; echo "=== $1 ==="; }

paso "[1/6] Stop and disable services"
for s in hcma-firecracker hcma-px-motor hcma-audit-watcher hcma-dashboard \
         hcma-proxy hcma-monitor hcma-agent-sandbox hcma-lean-sandbox hcma-dense; do
  systemctl stop "$s.service" 2>/dev/null || true
  systemctl disable "$s.service" 2>/dev/null || true
  echo "  stopped/disabled: $s"
done
# Monitor drop-in (vsock mode)
rm -f /etc/systemd/system/hcma-monitor.service.d/vsock.conf
rmdir /etc/systemd/system/hcma-monitor.service.d 2>/dev/null || true

paso "[2/6] Remove systemd units"
rm -f /etc/systemd/system/hcma-monitor.service \
      /etc/systemd/system/hcma-proxy.service \
      /etc/systemd/system/hcma-dashboard.service \
      /etc/systemd/system/hcma-firecracker.service \
      /etc/systemd/system/hcma-px-motor.service \
      /etc/systemd/system/hcma-audit-watcher.service \
      /etc/systemd/system/hcma-agent-sandbox.service \
      /etc/systemd/system/hcma-lean-sandbox.service \
      /etc/systemd/system/hcma-dense.service
systemctl daemon-reload
echo "  units removed and daemon reloaded"

paso "[3/6] Remove nftables firewall (hcma_egreso table)"
if command -v nft >/dev/null 2>&1; then
  nft delete table inet hcma_egreso 2>/dev/null || true
  echo "  hcma_egreso table removed (if present)"
fi

paso "[4/6] Remove users and groups"
for u in hcma-firecracker hcma-agent hcma-signer hcma-proxy hcma-monitor hcma-dense; do
  if id "$u" >/dev/null 2>&1; then
    userdel "$u" 2>/dev/null && echo "  user removed: $u" || echo "  warning: could not remove $u"
  fi
done
for g in hcma-red hcma-audit hcma-vsock hcma-dense; do
  if getent group "$g" >/dev/null 2>&1; then
    groupdel "$g" 2>/dev/null && echo "  group removed: $g" || echo "  warning: could not remove group $g"
  fi
done

paso "[5/6] Remove directories, binaries, and auditd rules"
rm -rf /var/lib/hcma-agent /var/lib/hcma-signer /var/lib/hcma-monitor \
       /var/lib/hcma-proxy /var/lib/hcma-firecracker /var/lib/px-motor \
       /var/lib/hcma-lean /var/lib/hcma-dense /var/lib/hcma-dashboard /etc/hcma
# Firecracker: remove the apt package if installed, or delete the GitHub binary.
if command -v apt-get >/dev/null 2>&1; then
  apt-get remove -y firecracker 2>/dev/null || true
fi
rm -f /usr/bin/firecracker /usr/local/bin/px-motor /usr/local/bin/policygen
rm -f /etc/audit/rules.d/hcma.rules
echo "  directories, binaries, and auditd rules removed"

paso "[6/6] Reload auditd and verify"
if command -v augenrules >/dev/null 2>&1; then
  augenrules --load 2>/dev/null || true
elif command -v auditctl >/dev/null 2>&1; then
  auditctl -D 2>/dev/null || true
fi
echo "  HCMA service status:"
for s in hcma-monitor hcma-proxy hcma-dashboard hcma-firecracker hcma-px-motor hcma-audit-watcher; do
  st="$(systemctl is-active "$s.service" 2>/dev/null || echo inactivo)"
  printf '    %-22s %s\n' "$s" "$st"
done

echo ""
echo "================================================================================"
echo " Uninstallation complete."
echo ""
echo " Package-manager packages you can remove manually if they are not shared:"
echo "   firecracker, golang-go (or golang), clang, bpftool, nftables, auditd,"
echo "   linux-headers-* (or kernel-devel), qemu-* (only if you used the VM test on this host)"
echo "================================================================================"
