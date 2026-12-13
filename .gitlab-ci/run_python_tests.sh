#!/bin/sh
# run_python_tests.sh — run the HCMA core Python test suite and fail on errors.
#
# Runs test_*.py in architecture/scripts/, architecture/dashboard/, architecture/benchmark/,
# spec/thread/, architecture/firecracker/, architecture/px-motor/ and tests/. Domain and formal
# tests skip when optional ngspice/OpenFOAM/Mathlib tools under the ignored .deps/ directory are
# unavailable. firecracker/ and px-motor/ tests are UNIT tests (no KVM/eBPF needed) except the
# firecracker END-TO-END test, which SKIPS (with an ADVERTENCIA) when Firecracker//dev/kvm is absent.
# Requires Python 3 and dependencies from requirements.txt (pint, cryptography, psutil, PyMuPDF).
#
# SKIP policy (auditoría): a test that SKIPS on a missing optional tool exits 0 but prints a line
# starting with `SKIP:`; it is counted as an ADVERTENCIA (visible in the summary) so a "green" suite
# cannot silently pass while verifying nothing. Only a non-zero exit fails the run.
#
# Usage: sh .gitlab-ci/run_python_tests.sh
# Exit: 0 when no test fails; 1 if any test fails.
set -u

# Contain tempfile artifacts (mkdtemp/mkstemp) from the tests in a scratch dir wiped on exit, so
# repeated runs don't accumulate directories under /tmp (tmpfs). A SIGKILL mid-run can leave a
# stale hcma_tests_* dir; sweep those older than 24h before creating a fresh one.
find /tmp -maxdepth 1 -name 'hcma_tests_*' -mtime +0 -exec rm -rf -- {} + 2>/dev/null
TMPDIR=$(mktemp -d /tmp/hcma_tests_XXXXXX)
export TMPDIR
cleanup() { rm -rf -- "$TMPDIR"; }
trap cleanup EXIT

fail=0
warn=0
count=0
# tests/ también se corre (auditoría: el CI solo ejecutaba architecture/scripts y dashboard).
# benchmark, spec/thread, firecracker y px-motor son parte del gate: los tests son UNITARIOS (sin
# KVM/eBPF/red); el end-to-end de Firecracker SKIPea cuando no hay /dev/kvm. Incluyen el red-team
# SSRF que quedó roto por un rename sin que el runner lo notara.
for d in architecture/scripts architecture/dashboard architecture/benchmark spec/thread architecture/firecracker architecture/px-motor tests; do
  for f in "$d"/test_*.py; do
    [ -f "$f" ] || continue
    count=$((count + 1))
    echo "── $f"
    out=$(python3 "$f" 2>&1)
    rc=$?
    printf '%s\n' "$out"
    if [ "$rc" -ne 0 ]; then
      echo "❌ FAILED: $f (exit $rc)" >&2
      fail=1
    elif printf '%s\n' "$out" | grep -q '^SKIP:'; then
      echo "⚠️  SKIPPED (advertencia): $f" >&2
      warn=$((warn + 1))
    fi
  done
done

echo ""
echo "Python core tests: $count files, $fail failures, $warn skipped (advertencia)"
[ "$fail" -eq 0 ]
