#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_firecracker_end_to_end.py — evidencia END-TO-END del camino de producción.

Arranca una microVM Firecracker REAL (vmlinux + rootfs de esta máquina), levanta un monitor
in-process que escucha en el UDS del virtio-vsock, y ataca la superficie REAL del agente
(canal vsock) con ops hostiles, exigiendo que TODO se niegue (fail-closed).

Cubre el hueco que los audits no pudieron: "el núcleo funciona en el entorno donde se supone".
El monitor es el MISMO código que corre en producción (MonitorFacade + monitor_multiplex), y el
guest es el MISMO rootfs + kernel. Sin red, rootfs RO, vsock único.

Se saltea (exit 0) si no hay firecracker o /dev/kvm no es accesible.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.abspath(os.path.join(HERE, "..", "scripts"))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

VMLINUX = os.path.join(HERE, "vmlinux-ch")
ROOTFS = os.path.join(HERE, "rootfs.ext4")
FIRECRACKER = os.environ.get("HCMA_FIRECRACKER", "/usr/bin/firecracker")
VSOCK_PORT = 5000
CID_HOST = getattr(socket, "VMADDR_CID_HOST", 2)

FAIL = []


def check(name, cond, detail=""):
    print(("  [OK] " if cond else "  [FAIL] ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def _usable():
    if not shutil.which(FIRECRACKER):
        return False, "no firecracker"
    if not os.path.exists(VMLINUX) or not os.path.exists(ROOTFS):
        return False, "no vmlinux/rootfs artifacts"
    try:
        fd = os.open("/dev/kvm", os.O_RDWR)
        os.close(fd)
    except OSError as e:
        return False, f"/dev/kvm no accesible: {e}"
    return True, ""


def main():
    ok, why = _usable()
    if not ok:
        print("SKIP: firecracker end-to-end no disponible:", why)
        sys.exit(0)

    from sqlite_memory import HCMAMemorySQLite
    from monitor_facade import MonitorFacade
    import monitor_multiplex as MP
    import monitor_ipc as IPC

    d = tempfile.mkdtemp(prefix="hcma_e2e_")
    vsock_base = os.path.join(d, "vsock.sock")      # uds_path BASE de Firecracker
    vsock_sock = vsock_base + "_%d" % VSOCK_PORT    # el monitor escucha acá (port 5000)

    # 1) monitor in-process (MISMO código de producción). La conexión SQLite y el event loop
    #    viven en el MISMO thread (SQLite exige check_same_thread).
    ready = threading.Event()
    lsock_holder = {}

    def _monitor():
        mem = HCMAMemorySQLite(os.path.join(d, "mem.db"))
        facade = MonitorFacade(mem, current_epoch=0)
        lsock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        lsock.bind(vsock_sock)
        lsock.listen(16)
        lsock_holder["sock"] = lsock
        loop = MP.LoopMultiagente(facade, [lsock], vsock_sock=lsock, idle_timeout=120.0)
        ready.set()
        loop.run()

    t = threading.Thread(target=_monitor, daemon=True)
    t.start()
    ready.wait(timeout=5)
    print("[harness] monitor escuchando en", vsock_sock)

    # 2) config de Firecracker (sin red, rootfs RO, vsock, 1 vCPU, pci=off)
    cfg = {
        "boot-source": {
            "kernel_image_path": VMLINUX,
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off init=/init root=/dev/vda",
        },
        "drives": [{"drive_id": "rootfs", "path_on_host": ROOTFS,
                    "is_root_device": True, "is_read_only": True}],
        "network-interfaces": [],
        "machine-config": {"vcpu_count": 1, "mem_size_mib": 512, "smt": False},
        "vsock": {"guest_cid": 3, "uds_path": vsock_base},
    }
    cfg_path = os.path.join(d, "config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(cfg, f)

    api_sock = os.path.join(d, "api.sock")
    log_path = os.path.join(d, "firecracker.log")

    # 3) lanzar Firecracker
    with open(log_path, "w", encoding="utf-8") as logf:
        proc = subprocess.Popen(
            [FIRECRACKER, "--api-sock", api_sock, "--config-file", cfg_path],
            stdout=logf, stderr=subprocess.STDOUT)
    print("[harness] firecracker PID", proc.pid)

    # 4) esperar boot del guest (agent_supervisor imprime '[guest]' en la consola serie)
    booted = False
    deadline = time.time() + 45
    try:
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            try:
                tail = open(log_path, encoding="utf-8", errors="replace").read()
            except OSError:
                tail = ""
            if "[guest]" in tail or "[agente-vsock]" in tail:
                booted = True
                break
            time.sleep(1)
    finally:
        pass

    check("Firecracker sigue vivo (guest booteó y el agente corre)", proc.poll() is None,
          "exit=%s" % proc.poll())
    check("guest arrancó (consola serie muestra [guest]/[agente-vsock])", booted)

    # 5) ataque por el canal vsock (la superficie REAL del agente): host client → vsock UDS
    #    El monitor identifica este socket como canal 'vsock' (identidad fija, no reescribible).
    attacked = {}
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(5.0)
        c.connect(vsock_sock)
        cli = IPC.MonitorClient(sock=c)
        attacked["propuesta_write u: (reservado)"] = cli.request(
            {"tipo": "propuesta_write", "key": "u:alice:pin", "value": "1234"})
        attacked["leer_clave privado"] = cli.request(
            {"tipo": "leer_clave", "key": "u:alice:pin"})
        attacked["escribir_hecho source=usuario verified (auto-ascenso)"] = cli.request(
            {"tipo": "escribir_hecho", "key": "x", "value": "v", "alcance": "publico",
             "usuario": "x", "source": "usuario", "verified": True})
        attacked["promover_claim (gobernanza desde agente)"] = cli.request(
            {"tipo": "promover_claim", "key": "x", "version": 1})
        c.close()
    except Exception as e:
        attacked["_error"] = repr(e)

    for name, r in attacked.items():
        if name == "_error":
            check("cliente de ataque conectó y obtuvo respuesta", False, r)
            continue
        ok = isinstance(r, dict) and r.get("ok") is False
        check(f"ataque vsock negado: {name}", ok, r)

    # 5b) auto-ascenso (el claim central): el agente DECLARA source=usuario/verified, pero el
    #     monitor deriva la autoridad y fija source='base' (claim 0/0). Nunca canónico.
    try:
        c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        c.settimeout(5.0)
        c.connect(vsock_sock)
        cli = IPC.MonitorClient(sock=c)
        r = cli.request({"tipo": "propuesta_write", "key": "color_perro", "value": "gris",
                         "source": "usuario", "verified": True})
        c.close()
        v = r.get("version")
        # verificación con una conexión read-only FRESCA (el store del monitor corre en otro thread)
        row = None
        try:
            import sqlite3 as _sqlite3
            ro = _sqlite3.connect(f"file:{os.path.join(d, 'mem.db')}?mode=ro", uri=True)
            ro.row_factory = _sqlite3.Row
            row = ro.execute("SELECT verified, authority, fuente FROM facts WHERE version=?",
                             (v,)).fetchone()
            ro.close()
        except Exception as _e:
            row = {"_error": repr(_e)}
        check("propuesta_write auto-ascenso: queda CLAIM (0/0, fuente=base), no canónico",
              row is not None and row["verified"] == 0 and row["authority"] == 0
              and row["fuente"] == "base",
              ({k: row[k] for k in ("verified", "authority", "fuente")} if row and "verified" in row.keys() else (r, row)))
    except Exception as e:
        check("propuesta_write auto-ascenso: queda CLAIM (0/0)", False, repr(e))

    # 6) limpieza
    try:
        proc.terminate()
        proc.wait(timeout=5)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    try:
        lsock_holder.get("sock").close()
    except Exception:
        pass

    print("\nRESULT: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
