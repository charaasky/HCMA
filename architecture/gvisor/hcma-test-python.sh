#!/bin/sh
# hcma-test-python.sh — checks python3+numpy+scipy+sympy inside the sandbox.

echo "=== python3 + numpy + scipy + sympy in sandbox ==="
cd /tmp
python3 -c "
import sys, numpy, scipy, sympy
print('python', sys.version.split()[0])
print('numpy', numpy.__version__)
print('scipy', scipy.__version__)
print('sympy', sympy.__version__)
# smoke test: actual numpy calculation (used by simulator.py)
import numpy as np
a = np.array([1.0, 2.0, 3.0])
print('numpy mean:', a.mean())
# sympy: symbolic integral (used by the formula domain)
x = sympy.symbols('x')
print('sympy integral x^2 =', sympy.integrate(x**2, x))
print('PYTHON_OK')
" 2>&1

echo "PY_DONE"
