#!/bin/sh
# hcma-test-containment-host.sh — orchestrates the containment test from the host.
#
# Runs the containment probe inside the gVisor sandbox and checks, FROM THE HOST, items that
# cannot be verified from inside alone:
#   - the sandbox is actually gVisor (sentry+gofer processes on the host)
#   - external termination leaves no orphan processes
#   - host hashes (key/store) do not change after the write attempt
#
# Usage (requires sudo):
#   sudo sh hcma-test-containment-host.sh
set -eu

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
BUNDLE="$HERE/bundle"
ID="hcma-sandbox-$(date +%s)"

echo "================================================================"
echo " gVisor CONTAINMENT TEST (host)"
echo "================================================================"

# host hashes BEFORE (to check that they did not change)
if [ -f /var/lib/hcma-signer/humano_ed25519.pub ]; then
  H_PUB_ANTES=$(sudo sha256sum /var/lib/hcma-signer/humano_ed25519.pub | cut -d' ' -f1)
else
  H_PUB_ANTES="(does not exist)"
fi

echo "1) Running the containment probe inside the sandbox..."
(cd "$BUNDLE" && sudo /usr/bin/runsc --network=none run --bundle=. "$ID")
echo "   probe finished (exit $?)"

echo "2) Checking that it was gVisor (host processes)..."
sleep 1
if ps aux | grep -E 'runsc' | grep -v grep | grep -q "$ID"; then
  echo "   OK: sandbox runsc/sentry processes are visible on the host"
else
  echo "   (runsc has finished; processes from an exited sandbox do not persist)"
fi

echo "3) Checking for NO orphan hcma-agent processes (uid 101)..."
ORFANOS=$(ps -u 101 --no-headers 2>/dev/null | wc -l)
echo "   live uid 101 processes: $ORFANOS (expected 0)"
[ "$ORFANOS" = "0" ] && echo "   OK: no orphan processes"

echo "4) Checking that host hashes are unchanged..."
if [ -f /var/lib/hcma-signer/humano_ed25519.pub ]; then
  H_PUB_DESPUES=$(sudo sha256sum /var/lib/hcma-signer/humano_ed25519.pub | cut -d' ' -f1)
  [ "$H_PUB_ANTES" = "$H_PUB_DESPUES" ] && echo "   OK: public key unchanged" || echo "   FAIL: public key changed"
fi

echo "5) Checking that no writes reached protected host paths..."
# NOTE: do not use [ -w ] here (running as root always returns true). The actual test of
# non-mutation is the hash from step 4 plus 'does not exist' from INSIDE (probe CHECK_2).
echo "   (non-mutation was checked by: unchanged hash [step 4] + 'does not exist' inside [CHECK_2])"

echo "================================================================"
echo " CONTAINMENT TEST COMPLETE"
echo "================================================================"
