#!/bin/sh
# hcma-test-compatibility.sh — checks that REAL tools run inside the sandbox.
# (positive compatibility test requested by Fable: failures might otherwise lead to relaxed flags)
#
# ngspice: binary REBUILT without GUI/X/audio/readline (build_ngspice.sh), copied to rootfs.
# kicad-cli: dedicated image still pending (requires kicad in rootfs, next phase).
# python3: dedicated image still pending (interpreter+stdlib+numpy+scipy+sympy, next phase).

echo "=== A. ngspice (rebuilt without GUI, in rootfs) ==="
if [ -x /usr/local/bin/ngspice ]; then
  VER=$(/usr/local/bin/ngspice --version 2>&1 | sed -n '2p')
  echo "binary present: $VER"
  # real smoke test: .op + .ac analysis with write out.raw (used by simulator.py)
  printf 'RC low-pass\nV1 n1 0 AC 1\nR1 n1 n2 1000\nC1 n2 0 1u\n.ac dec 100 10 1e6\n.control\nset filetype=ascii\nrun\nwrite out.raw\nquit\n.endc\n.end\n' > /tmp/rc_test.cir
  cd /tmp && /usr/local/bin/ngspice -b /tmp/rc_test.cir 2>&1 | grep -iE 'done|error' | tail -2
  if [ -f /tmp/out.raw ]; then
    echo "CHECK_POS_ngspice_ok (out.raw generated)"
  else
    echo "CHECK_POS_ngspice_fail (out.raw not generated)"
  fi
else
  echo "CHECK_POS_ngspice_fail (ngspice binary not in rootfs)"
fi

echo "=== B. kicad-cli (dedicated image pending) ==="
if command -v kicad-cli >/dev/null 2>&1; then
  kicad-cli version 2>&1 | head -1
  echo "CHECK_POS_kicad_ok"
else
  echo "CHECK_POS_kicad_pendiente (kicad-cli requires a dedicated image, next phase)"
fi

echo "=== C. python3 (dedicated image pending) ==="
if command -v python3 >/dev/null 2>&1; then
  python3 -c "import sys; print('python', sys.version.split()[0])" 2>&1
  echo "CHECK_POS_python_ok"
else
  echo "CHECK_POS_python_pendiente (python3 requires a dedicated image, next phase)"
fi

echo "POS_DONE"
