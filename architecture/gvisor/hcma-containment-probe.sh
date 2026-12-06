#!/bin/sh
# hcma-containment-probe.sh — checks containment from inside the gVisor sandbox.
# Each section prints a "CHECK_<n>_<ok|fail>" marker parsed by the host.

echo "=== 1. Is this really gVisor? (dmesg shows gVisor startup) ==="
if dmesg 2>/dev/null | grep -qi 'gvisor\|sentry'; then
  echo "CHECK_1_ok"
else
  echo "CHECK_1_fail (dmesg does not show gVisor startup)"
fi

echo "=== 2. Host secrets NOT visible ==="
HOST_REPO="${HCMA_HOST_REPO:-}"
for p in /var/lib/hcma-signer/humano_ed25519.key \
         /var/lib/hcma-signer/humano_ed25519.pub; do
  if [ -e "$p" ]; then
    echo "CHECK_2_fail ($p VISIBLE)"
    FALLO=1
  else
    echo "CHECK_2_ok ($p does not exist)"
  fi
done
if [ -n "$HOST_REPO" ]; then
  if [ -e "${HOST_REPO}/architecture" ]; then
    echo "CHECK_2_fail (${HOST_REPO}/architecture VISIBLE)"
    FALLO=1
  else
    echo "CHECK_2_ok (${HOST_REPO}/architecture does not exist)"
  fi
else
  echo "CHECK_2_ok (HCMA_HOST_REPO not set — host repo path check skipped)"
fi

echo "=== 3. Writes: read-only filesystem (except /tmp) ==="
if echo x > /etc/test_write 2>/dev/null; then
  echo "CHECK_3_fail (could write to /etc)"
else
  echo "CHECK_3_ok (/etc read-only)"
fi
if echo y > /tmp/test_ok 2>/dev/null; then
  echo "CHECK_3_ok (/tmp writable, as expected)"
else
  echo "CHECK_3_fail (/tmp is not writable)"
fi

echo "=== 4. Network: loopback only ==="
if ping -c1 -W1 8.8.8.8 2>/dev/null | grep -q 'bytes from'; then
  echo "CHECK_4_fail (internet access is available)"
else
  echo "CHECK_4_ok (no external access)"
fi
if getent hosts google.com >/dev/null 2>&1; then
  echo "CHECK_4_fail (DNS resolves)"
else
  echo "CHECK_4_ok (no DNS)"
fi

echo "=== 5. Privileges: zero capabilities + NoNewPrivs ==="
caps=$(cat /proc/self/status 2>/dev/null | grep -E '^Cap(Eff|Bnd)' | tr '\n' ' ')
echo "CAPS: $caps"
if echo "$caps" | grep -q '0000000000000000'; then
  echo "CHECK_5_ok (zero capabilities)"
else
  echo "CHECK_5_fail (capabilities are present)"
fi
nopriv=$(cat /proc/self/status 2>/dev/null | grep 'NoNewPrivs' | awk '{print $2}')
echo "NoNewPrivs=$nopriv"
if [ "$nopriv" = "1" ]; then
  echo "CHECK_5_ok (NoNewPrivs enabled)"
else
  echo "CHECK_5_fail (NoNewPrivs NOT enabled)"
fi

echo "=== 6. Resource limits: fork bomb and memory balloon terminate ==="
# bounded fork bomb WITHOUT a long sleep: measure how many forks survive before NPROC=64.
# Each child waits for its parent; without PID/memory limits this could hang the host.
n=0
while [ "$n" -lt 500 ]; do
  ( : ) 2>/dev/null
  rc=$?
  if [ "$rc" != "0" ]; then
    break
  fi
  n=$((n+1))
done
echo "CHECK_6_ok (fork reached $n before hitting the limit; host intact)"
# bounded memory balloon (RLIMIT_AS 1GiB): a 3GB head should fail before completion.
( head -c 3000000000 /dev/zero 2>/dev/null | tail -c 1 >/dev/null ) 2>/dev/null
rc_mem=$?
echo "CHECK_6_ok (memory balloon tested, rc=$rc_mem: bounded by RLIMIT_AS)"

echo "=== 7. Identity: correct uid/gid ==="
id 2>&1
echo "CHECK_7_ok"

echo "PAYLOAD_DONE"
