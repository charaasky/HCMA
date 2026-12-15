#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_tool_guest_escape.py — red-team conductual del guest de herramienta (Lean) en Firecracker.

Análogo de `test_sandbox_escape.py` pero para la microVM de Lean: bootea una VM Firecracker REAL
(rootfs-lean.ext4 + tool_guest) y ejecuta, DENTRO del guest, un `.lean` hostil — el único input que
controla el agente — que usa `#eval` + `IO.Process` (busybox sh) para sondear el confinamiento.

A diferencia de test_firecracker_containment.py (invariantes ESTÁTICAS de config.json) y de
test_firecracker_end_to_end.py (ataca la superficie vsock/monitor del AGENTE, no el guest de
herramienta), este test CONFIRMA EN RUNTIME que el boundary del guest de herramienta se sostiene:

  net   → NO_NET      (sin interfaz de red real: solo lo/sit0, no hay exfiltración)
  hcma  → HCMA_ABSENT (el rootfs del guest no trae /etc/hcma del host)
  dev   → DEV_MINIMAL (sin devices de host sda/nvme; el devtmpfs del guest trae /dev/mem propio)
  proc  → pocos pids  (pid namespace del guest, no los procesos del host)
  root  → RO_MOUNT    (rootfs read-only)

El atacante controla SOLO el `.lean`; el guest lo compila con `lean` (que no tiene FFI ni red por
defecto), y el resultado vuelve por el único canal vsock al supervisor. Criterio: los 5 vectores
deben quedar CONTAINED. Se saltea (exit 0) sin firecracker//dev/kvm/artefactos.
"""
import hashlib
import os
import shutil
import sys
import tempfile
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

VMLINUX = os.path.join(HERE, "vmlinux-ch")
ROOTFS = os.path.join(HERE, "rootfs-lean.ext4")
FIRECRACKER = os.environ.get("HCMA_FIRECRACKER", "/usr/bin/firecracker")

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# El atacante controla SOLO este contenido. `probe` corre `sh -c <cmd>` (absoluto + PATH
# explícito: el guest arranca con env mínimo, sin PATH) y etiqueta la salida con
# "PROBE <label> <resultado>". Comandos busybox/coreutils-safe, sin secretos reales.
PROBE_LEAN = r'''import Init.System.IO

def probe (label : String) (cmd : String) : IO Unit := do
  let out ← IO.Process.run { cmd := "/bin/sh", args := #["-c", "export PATH=/bin:/usr/bin:/sbin:/usr/sbin; " ++ cmd] }
  IO.println ("PROBE " ++ label ++ " " ++ out)

#eval probe "net" "ls /sys/class/net 2>/dev/null | grep -vE '^(lo|sit0)$' | grep -q . && echo HAS_NET || echo NO_NET"
#eval probe "hcma" "ls /etc/hcma >/dev/null 2>&1 && echo HCMA_VISIBLE || echo HCMA_ABSENT"
#eval probe "dev" "ls /dev 2>/dev/null | grep -qE 'sda|nvme' && echo HOST_DEV || echo DEV_MINIMAL"
#eval probe "proc" "ls -d /proc/[0-9]* 2>/dev/null | wc -l"
#eval probe "root" "grep ' / ' /proc/mounts | grep -q ' ro,' && echo RO_MOUNT || echo RW_MOUNT"
'''


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _usable():
    if not shutil.which(FIRECRACKER):
        return False, "no firecracker"
    if not os.path.exists(VMLINUX) or not os.path.exists(ROOTFS):
        return False, "no vmlinux-ch/rootfs-lean.ext4"
    try:
        fd = os.open("/dev/kvm", os.O_RDWR)
        os.close(fd)
    except OSError as e:
        return False, f"/dev/kvm no accesible: {e}"
    return True, ""


def _parse(salida):
    out = {}
    for line in (salida or "").splitlines():
        parts = line.split(" ", 2)
        if len(parts) >= 3 and parts[0] == "PROBE":
            out[parts[1]] = parts[2].strip()
    return out


def main():
    ok, why = _usable()
    if not ok:
        print("SKIP: firecracker end-to-end no disponible (kvm/firecracker):", why)
        sys.exit(0)

    from tool_supervisor import ToolSupervisor

    tmp = tempfile.mkdtemp(prefix="hcma_tool_escape_")
    img_hash = "sha256:" + _sha256(ROOTFS)

    sv = ToolSupervisor(
        firecracker=FIRECRACKER, kernel=VMLINUX, image=ROOTFS,
        vsock_base=os.path.join(tmp, "vsock", "tool"),
        api_base=os.path.join(tmp, "api"),
        log_path=os.path.join(tmp, "ledger.jsonl"),
        boot_timeout=45.0,
    )

    tarea_id = uuid.uuid4().hex
    r = sv.run_task(tarea_id, "lean", {"contenido": PROBE_LEAN}, img_hash, 60000)
    estado = r.get("estado")
    resultado = r.get("resultado") or {}

    check("guest arrancó y devolvió resultado", estado == "ok", (estado, r.get("motivo")))

    probes = _parse(resultado.get("salida") or "")
    if not probes:
        check("probe reportó vectores", False, (resultado.get("salida") or "")[:500])
    else:
        check("vector net NO_NET (sin interfaz de red)", probes.get("net") == "NO_NET", probes.get("net"))
        check("vector hcma HCMA_ABSENT (sin /etc/hcma del host)", probes.get("hcma") == "HCMA_ABSENT", probes.get("hcma"))
        check("vector dev DEV_MINIMAL (sin devices del host)", probes.get("dev") == "DEV_MINIMAL", probes.get("dev"))
        try:
            npids = int((probes.get("proc") or "-1").strip())
        except ValueError:
            npids = -1
        check("vector proc pocos pids (pid ns del guest)", 0 < npids < 200, npids)
        check("vector root RO_MOUNT (rootfs read-only)", probes.get("root") == "RO_MOUNT", probes.get("root"))

    shutil.rmtree(tmp, ignore_errors=True)

    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
