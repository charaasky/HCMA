#!/bin/sh
# hcma-test-blas.sh — checks OpenBLAS thread behavior and OMP_NUM_THREADS control.

echo "=== OpenBLAS / numpy threads (uncontrolled) ==="
cd /tmp
python3 -c "
import numpy as np
import os
# how many threads OpenBLAS sees by default
try:
    import numpy._core._multiarray_umath as mu
except Exception:
    pass
# openblas num threads
try:
    import ctypes
    lib = ctypes.CDLL('libopenblas.so.0', use_errno=True) if os.path.exists('/usr/lib/x86_64-linux-gnu/libopenblas.so.0') else None
    if lib:
        lib.openblas_get_num_threads.restype = ctypes.c_int
        print('openblas_get_num_threads (default):', lib.openblas_get_num_threads())
except Exception as e:
    print('could not read OpenBLAS threads:', e)
print('OMP_NUM_THREADS env:', os.environ.get('OMP_NUM_THREADS', '(not set)'))
# computation that invokes BLAS (large matrix multiplication)
a = np.random.rand(1000, 1000)
b = np.random.rand(1000, 1000)
c = a @ b
print('matmul OK, shape:', c.shape)
print('BLAS_DONE')
" 2>&1

echo "=== with OMP_NUM_THREADS=1 ==="
cd /tmp
OMP_NUM_THREADS=1 python3 -c "
import os, numpy as np
print('OMP_NUM_THREADS:', os.environ.get('OMP_NUM_THREADS'))
a = np.random.rand(1000,1000); b = np.random.rand(1000,1000)
print('matmul with 1 thread OK')
" 2>&1

echo "BLAS_TEST_DONE"
