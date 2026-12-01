#!/bin/sh
# hcma-test-noexec.sh — checks mmap(PROT_EXEC) on mounts with and without noexec (inside the sandbox).

echo "=== TEST noexec vs mmap(PROT_EXEC) ==="

echo "--- A. /tmp (now with noexec, after the fix) ---"
/usr/local/bin/test_noexec /tmp/prob_a.txt

echo "--- B. /dev/shm (mount with noexec) ---"
/usr/local/bin/test_noexec /dev/shm/prob_b.txt

echo "--- C. rootfs (read-only: for reference) ---"
/usr/local/bin/test_noexec /usr/prob_c.txt 2>&1 || echo "(expected: read-only rootfs, cannot write)"

echo "NOEXEC_DONE"
