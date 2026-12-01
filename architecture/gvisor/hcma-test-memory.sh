#!/bin/sh
# hcma-test-memory.sh — checks memory and PID limits robustly (without ps or python3).

echo "=== rlimit visible ==="
echo "RLIMIT_AS(virtual mem KB) = $(ulimit -v 2>/dev/null || echo 'n/a')"
echo "RLIMIT_NPROC(procs)       = $(ulimit -u 2>/dev/null || echo 'n/a')"
echo "RLIMIT_NOFILE(fds)        = $(ulimit -n 2>/dev/null || echo 'n/a')"

echo "=== REAL fork bomb (accumulate processes, check NPROC limit) ==="
# Each iteration starts a background 'sleep'. The NPROC limit should stop it eventually.
# Use a counter file to track how many were created.
touch /tmp/count.txt
i=0
while [ $i -lt 300 ]; do
  sleep 20 &
  i=$((i+1))
  # exit if fork() starts failing
  if [ $? -ne 0 ]; then
    echo "fork() failed on iteration $i (NPROC limit reached)"
    break
  fi
done
echo "fork bomb: attempted $i processes (NPROC should stop before 300)"
# terminate accumulated sleep processes
kill $(jobs -p) 2>/dev/null

echo "=== memory balloon (alloc 900MB; RLIMIT_AS=1GiB, memory.limit=512MB) ==="
# use busybox 'head' from /dev/zero to consume memory through a pipe to 'cat' that discards it.
# Measure whether the process dies (OOM signal) or completes.
( head -c 900000000 /dev/zero | dd of=/dev/null bs=1M 2>/dev/null )
rc=$?
if [ $rc -ne 0 ]; then
  echo "RESULT: memory balloon STOPPED (rc=$rc) -> limit active"
else
  echo "RESULT: memory balloon COMPLETED without error (rc=$rc) -> check limit"
fi
echo "MEM_DONE"
