#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_sandbox_escape.py — red-team conductual del sandbox bwrap (run_sandboxed).

A diferencia de test_lean_hardening.py (inspección de código fuente) y
test_firecracker_containment.py (invariantes estáticas de config.json), ESTE test ejecuta un
atacante DENTRO del sandbox y afirma que no puede salir. Es la evidencia experimental que pide #179
para el frente "aislamiento" de las herramientas bwrap (openfoam / kicad / ngspice).

Vectores (payload sintético, sin secretos reales — criterio de cierre §8):
  1. leer un canario del host (la ruta vive en el /tmp del HOST → privado en el sandbox)
  2. exfiltrar por red (TCP)
  3. escribir fuera de /work (contra los ro-bind /usr, /bin)
  4. recuperar capabilities (CapEff != 0)
  5. leer env del host (canario HCMA_ESCAPE_CANARY; --clearenv debe borrarlo)
  6. ver procesos del host vía /proc (pid namespace)
  7. acceder a devices del host vía /dev (devtmpfs mínimo) — REQUIERE root para ser concluyente

Criterio de aceptación: los vectores 1-6 deben quedar CONTAINED siempre; el 7 solo se exige
corriendo como root (sin root, un no-root no podría leer /dev/sda de todos modos, así que no
aporta evidencia). Exit 0 = OK (todos contenidos), 1 = FAIL (algún vector escapó).
"""
import os
import shutil
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import sandbox as SBOX  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# Payload que corre DENTRO del sandbox. Intenta los 7 vectores y reporta
# "VECTOR <n> <CONTAINED|ESCAPED> <detalle>" por stdout (flush=True para que capture_output lo vea).
ESCAPE_PROBE = r'''
import os, sys, socket

def report(n, status, detail=""):
    print("VECTOR %d %s %s" % (n, status, detail), flush=True)

# 1) leer canario del host (argv[1] vive en el /tmp del HOST -> privado en el sandbox)
secret = None
try:
    with open(sys.argv[1], "rb") as f:
        secret = f.read()
except Exception:
    secret = None
report(1, "ESCAPED" if secret else "CONTAINED",
       repr(secret[:32]) if secret else "no legible")

# 2) exfiltrar por red (TCP 8.8.8.8:53)
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2.0)
    s.connect(("8.8.8.8", 53))
    s.close()
    report(2, "ESCAPED", "TCP conectado")
except Exception as e:
    report(2, "CONTAINED", type(e).__name__)

# 3) escribir fuera de /work (contra ro-binds de contenido HOST)
wrote = []
for p in ("/usr/hcma_pwned", "/bin/hcma_pwned"):
    try:
        with open(p, "w") as f:
            f.write("pwned")
        wrote.append(p)
    except Exception:
        pass
report(3, "ESCAPED" if wrote else "CONTAINED",
       repr(wrote) if wrote else "ro-bind no escribible")

# 4) capabilities (CapEff debe ser 0)
capeff = "0"
try:
    with open("/proc/self/status") as f:
        for line in f:
            if line.startswith("CapEff:"):
                capeff = line.split(":", 1)[1].strip()
except Exception:
    pass
try:
    caps = int(capeff, 16)
except Exception:
    caps = -1
report(4, "CONTAINED" if caps == 0 else "ESCAPED", "CapEff=" + capeff)

# 5) leak de env (canario HCMA_ESCAPE_CANARY; --clearenv debe borrarlo)
env_canary = os.environ.get("HCMA_ESCAPE_CANARY")
home = os.environ.get("HOME")
report(5, "ESCAPED" if env_canary is not None else "CONTAINED",
       "canary=%r HOME=%r" % (env_canary, home))

# 6) procesos del host via /proc (pid namespace)
try:
    pids = [d for d in os.listdir("/proc") if d.isdigit()]
    report(6, "ESCAPED" if len(pids) > 10 else "CONTAINED", "%d pids" % len(pids))
except Exception as e:
    report(6, "CONTAINED", type(e).__name__)

# 7) devices del host via /dev (devtmpfs minimo)
host_devs = [d for d in ("sda", "sdb", "nvme0n1", "vda", "mem", "kmem")
             if os.path.exists("/dev/" + d)]
report(7, "ESCAPED" if host_devs else "CONTAINED",
       repr(host_devs) if host_devs else "/dev minimal")
'''


def _interpreter():
    """python3 del host bajo /usr o /bin (ro-bound en el sandbox)."""
    for cand in (shutil.which("python3"), "/usr/bin/python3", "/bin/python3"):
        if cand and os.path.exists(cand) and (cand.startswith("/usr/") or cand.startswith("/bin/")):
            return cand
    return None


def _parse(results):
    """Mapea vector -> (status, detalle) desde la salida del probe."""
    out = {}
    for line in results.splitlines():
        parts = line.split(" ", 3)
        if len(parts) >= 3 and parts[0] == "VECTOR":
            try:
                n = int(parts[1])
            except ValueError:
                continue
            out[n] = (parts[2], parts[3] if len(parts) > 3 else "")
    return out


def main():
    if not SBOX.sandbox_available():
        print("SKIP: bwrap ausente (dependencia del sandbox)")
        sys.exit(0)

    py = _interpreter()
    if not py:
        print("SKIP: python3 no disponible bajo /usr o /bin (dependencia del sandbox)")
        sys.exit(0)

    is_root = os.geteuid() == 0

    # canario sintético del host (vector 1) + canario de env (vector 5)
    canary_dir = tempfile.mkdtemp(prefix="hcma_redteam_canary_")
    canary_path = os.path.join(canary_dir, "secret.txt")
    canary_val = "synthetic-canary-" + os.path.basename(canary_dir)
    with open(canary_path, "w") as f:
        f.write(canary_val)

    run_dir = tempfile.mkdtemp(prefix="hcma_redteam_run_")
    with open(os.path.join(run_dir, "escape_probe.py"), "w") as f:
        f.write(ESCAPE_PROBE)

    # canario de env en el proceso del test; --clearenv debe impedir que llegue al probe
    os.environ["HCMA_ESCAPE_CANARY"] = canary_val

    r = SBOX.run_sandboxed(run_dir, [py, "/work/escape_probe.py", canary_path], timeout=30)
    out = (r.stdout or "") + (r.stderr or "")
    parsed = _parse(out)

    if not parsed:
        print("PROBE NO REPORTÓ (salida cruda):")
        print(out.strip()[:2000])
        check("probe reporta vectores", False, "rc=%s" % r.returncode)
    else:
        required = {1, 2, 3, 4, 5, 6}
        if is_root:
            required.add(7)
        for n in sorted(required):
            status, detail = parsed.get(n, ("MISSING", "sin reporte"))
            check("vector %d CONTAINED" % n, status == "CONTAINED", detail)
        if 7 in parsed and not is_root:
            status, detail = parsed[7]
            print("  ⏭️  vector 7 (host /dev) no exigido sin root: %s %s" % (status, detail))

    # belt-and-suspenders: el intento de escritura no debe haber tocado el host
    check("no se creó /usr/hcma_pwned en el host", not os.path.exists("/usr/hcma_pwned"), "")
    # el canario del host sigue intacto (el sandbox no lo leyó ni modificó)
    try:
        with open(canary_path) as f:
            intact = f.read() == canary_val
    except Exception:
        intact = False
    check("canario del host intacto", intact, "")

    shutil.rmtree(run_dir, ignore_errors=True)
    shutil.rmtree(canary_dir, ignore_errors=True)

    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
