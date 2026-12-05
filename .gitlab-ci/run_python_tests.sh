#!/bin/sh
# run_python_tests.sh — corre la suite CORE de tests Python de HCMA y falla si alguno falla.
#
# Recorre todos los test_*.py de architecture/scripts/ y architecture/dashboard/.
# Los tests de dominio/formal (ngspice/OpenFOAM/Mathlib, árbol .deps/ gitignored) hacen
# skip gracioso cuando esas herramientas no están (no ImportError): no son regresión del core.
# Requiere: python3 + `pip install -r requirements.txt` (pint, cryptography, psutil, PyMuPDF).
#
# Uso:  sh .gitlab-ci/run_python_tests.sh
# Exit: 0 = todo OK, 1 = al menos un test falló.
set -u

fail=0
count=0
for d in architecture/scripts architecture/dashboard; do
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
echo "Python core tests: $count archivos, $([ "$fail" -eq 0 ] && echo '0 fallos' || echo 'CON FALLOS')"
exit "$fail"
