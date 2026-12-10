#!/bin/sh
# run_python_tests.sh — run the HCMA core Python test suite and fail on errors.
#
# Runs test_*.py in architecture/scripts/ and architecture/dashboard/.
# Domain and formal tests skip when optional ngspice/OpenFOAM/Mathlib tools under
# the ignored .deps/ directory are unavailable.
# Requires Python 3 and dependencies from requirements.txt (pint, cryptography,
# psutil, and PyMuPDF).
#
# Usage: sh .gitlab-ci/run_python_tests.sh
# Exit: 0 when all tests pass; 1 if any test fails.
set -u

fail=0
count=0
# tests/ también se corre (auditoría: el CI solo ejecutaba architecture/scripts y dashboard).
for d in architecture/scripts architecture/dashboard tests; do
  for f in "$d"/test_*.py; do
    [ -f "$f" ] || continue
    count=$((count + 1))
    echo "── $f"
    if ! python3 "$f"; then
      echo "❌ FAILED: $f" >&2
      fail=1
    fi
  done
done

echo ""
echo "Python core tests: $count files, $([ "$fail" -eq 0 ] && echo '0 failures' || echo 'FAILURES')"
exit "$fail"
