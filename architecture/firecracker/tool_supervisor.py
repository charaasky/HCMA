#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""tool_supervisor.py — host-side orchestrator for per-tool Firecracker microVMs.

One ephemeral VM per task. For each task the supervisor:
  1. allocates a unique guest_cid and per-task vsock UDS + API socket;
  2. generates a Firecracker config (pinned kernel + pinned image + vsock);
  3. binds the per-port vsock UDS, boots the VM, waits for the guest to connect (boot timeout);
  4. sends ONE tool_task and waits for ONE tool_result (exec timeout);
  5. ALWAYS destroys the VM (success / error / timeout / crash) — fail-closed;
  6. logs the full cycle append-only (JSONL).

The contract and the one-shot state machine live in tool_vsock.py (shared with the guest). This
module only orchestrates the VM lifecycle; it never runs the tool on the host.

Measured timings (2026-12-11, KVM): boot->/init 0.80s, /init->vsock 0.06s, lean (trivial) 2.45s.
The defaults below are generous margins over those numbers; override via HCMA_TOOL_* env vars.
"""
import glob
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_ipc as IPC  # noqa: E402
import tool_vsock as TV     # noqa: E402
import vcs                  # noqa: E402

FIRECRACKER = os.environ.get("HCMA_FIRECRACKER", "/usr/bin/firecracker")
KERNEL = os.environ.get("HCMA_TOOL_KERNEL", "/var/lib/hcma-firecracker/vmlinux")
# Imagen del toolchain: por defecto junto al supervisor (repo), NO una copia duplicada en /var.
# La copia en /var/lib/hcma-firecracker/rootfs-lean.ext4 (3,5G) era redundante del repo y llenaba
# el LV de /var. `HCMA_TOOL_IMAGE` sigue disponible para sobreescribir en un despliegue distinto.
IMAGE = os.environ.get("HCMA_TOOL_IMAGE",
                       os.path.join(os.path.dirname(os.path.abspath(__file__)), "rootfs-lean.ext4"))
VSOCK_BASE = os.environ.get("HCMA_TOOL_VSOCK_BASE", "/run/hcma/tool")
API_BASE = os.environ.get("HCMA_TOOL_API_BASE", "/run/hcma-firecracker/tool")
LOG_PATH = os.environ.get("HCMA_TOOL_LOG", "/var/lib/hcma-firecracker/tool_ledger.jsonl")

# Boot timeout: arranque + guest connect (medido 0.86s; 30s es margen para cold cache / disco lento).
BOOT_TIMEOUT_S = float(os.environ.get("HCMA_TOOL_BOOT_TIMEOUT", "30"))

TOOL_PORT = 5001          # debe coincidir con HCMA_TOOL_VSOCK_PORT en tool_guest.py
GUEST_CID_MIN = 4         # 0=hypervisor, 1=reservado, 2=host, 3=agente (producción)
GUEST_CID_MAX = (1 << 32) - 1  # vsock CID es u32

# machine-config pineado para el rootfs de Lean: 2 GB es lo mínimo para que el prelude Init no
# falle por __vm_enough_memory (ver config-lean.json / corrida KVM).
VCPU = 1
MEM_MIB = 2048


def _append_log(path, entry):
    """Append-only + fsync: el ledger sobrevive a un crash del supervisor (no a un crash del host)."""
    if not path:
        return
    with open(path, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
        f.flush()
        os.fsync(f.fileno())


def _sha256_file(path):
    """sha256 hex de un archivo (streaming, sin cargarlo entero en memoria)."""
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class ToolSupervisor:
    """Orquestador de una microVM efímera por tarea. Fail-closed: la VM SIEMPRE se destruye."""

    def __init__(self, firecracker=FIRECRACKER, kernel=KERNEL, image=IMAGE,
                 vsock_base=VSOCK_BASE, api_base=API_BASE, log_path=LOG_PATH,
                 boot_timeout=BOOT_TIMEOUT_S, spawn=None, hash_file=None):
        self.firecracker = firecracker
        self.kernel = kernel
        self.image = image
        self.vsock_base = vsock_base
        self.api_base = api_base
        self.log_path = log_path
        self.boot_timeout = boot_timeout
        self._spawn = spawn or self._spawn_impl   # inyectable para tests (sin KVM)
        self._hash_file = hash_file or _sha256_file  # inyectable para tests (sin imagen real)
        self._ledger = TV.TaskLedger()
        self._next_cid = GUEST_CID_MIN
        self._active = {}  # cid -> firecracker proc
        self._image_hash_cache = {}  # (path, mtime_ns, size) -> sha256 hex

    # ── cid / paths ───────────────────────────────────────────────────────
    def _alloc_cid(self):
        cid = self._next_cid
        while cid in self._active and cid <= GUEST_CID_MAX:
            cid += 1
        if cid > GUEST_CID_MAX:
            raise RuntimeError("guest_cid space exhausted")
        self._next_cid = cid + 1
        return cid

    def _uds(self, cid):
        return "%s-%d.sock" % (self.vsock_base, cid)

    def _api(self, cid):
        return "%s-%d.sock" % (self.api_base, cid)

    def _pidfile(self, cid):
        return "%s-%d.pid" % (self.api_base, cid)

    def _config(self, cid, uds):
        return {
            "boot-source": {
                "kernel_image_path": self.kernel,
                "boot_args": "console=ttyS0 reboot=k panic=1 pci=off init=/init root=/dev/vda",
            },
            "drives": [{
                "drive_id": "rootfs",
                "path_on_host": self.image,
                "is_root_device": True,
                "is_read_only": True,
            }],
            "network-interfaces": [],
            "machine-config": {"vcpu_count": VCPU, "mem_size_mib": MEM_MIB, "smt": False},
            "vsock": {"guest_cid": cid, "uds_path": uds},
        }

    def _spawn_impl(self, config_path, api_sock):
        return subprocess.Popen(
            [self.firecracker, "--api-sock", api_sock, "--config-file", config_path],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    # ── vsock transport ───────────────────────────────────────────────────
    def _bind_port_uds(self, uds):
        """Bind+listen en <uds>_<port> (Firecracker reenvía CID=2:<port> a ese socket)."""
        port_uds = "%s_%d" % (uds, TOOL_PORT)
        if os.path.exists(port_uds):
            os.unlink(port_uds)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(port_uds)
        srv.listen(1)
        return srv, port_uds

    def _accept(self, srv, timeout):
        srv.settimeout(timeout)
        try:
            conn, _ = srv.accept()
            conn.settimeout(timeout)
            return conn
        except socket.timeout:
            return None

    # ── lifecycle / always-destroy ────────────────────────────────────────
    def _destroy(self, cid, proc, api_sock, uds):
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                try:
                    proc.wait(timeout=2.0)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait()
            except OSError:
                try:
                    proc.kill()
                except OSError:
                    pass
        for s in (api_sock, uds, "%s_%d" % (uds, TOOL_PORT), self._pidfile(cid)):
            try:
                if os.path.exists(s):
                    os.unlink(s)
            except OSError:
                pass

    def _log(self, entry):
        try:
            _append_log(self.log_path, entry)
        except OSError:
            pass  # un fallo de log no debe convertir un resultado ok en fallo

    def _image_matches(self, expected):
        """True si el sha256 del `.ext4` físico coincide con `expected` (`sha256:<hex>`).

        Cache keyed por (path, mtime_ns, size): si el archivo cambia (p.ej. un re-deploy con otra
        imagen) se re-hashea. Cualquier fallo de lectura => False (fail-closed: nunca arrancar una
        VM desde una imagen no verificada)."""
        if not isinstance(expected, str) or not expected.startswith("sha256:"):
            return False
        want = expected[len("sha256:"):]
        try:
            st = os.stat(self.image)
            key = (self.image, st.st_mtime_ns, st.st_size)
            got = self._image_hash_cache.get(key)
            if got is None:
                got = self._hash_file(self.image)
                self._image_hash_cache[key] = got
            return got == want
        except OSError:
            return False

    # ── core ──────────────────────────────────────────────────────────────
    def run_task(self, tarea_id, herramienta, entrada, imagen, timeout_ms):
        """Ejecuta UNA tarea en una VM efímera. Devuelve el cierre normalizado + estado.

        Garantías: la VM se destruye SIEMPRE (success/error/timeout/crash); un timeout no es un
        retry silencioso (queda en el ledger con `motivo`)."""
        task = TV.validate_task_request({
            "tipo": TV.TYPE_TASK, "tarea_id": tarea_id, "herramienta": herramienta,
            "imagen": imagen, "timeout_ms": timeout_ms, "entrada": entrada,
        })
        tarea_id = task["tarea_id"]
        herramienta = task["herramienta"]
        exec_timeout = task["timeout_ms"] / 1000.0

        # Gate VCS centralizado (fail-closed): punto único de decisión ANTES de arrancar la VM.
        # Default COMPATIBLE (continúa y declara honesto); STRICT bloquea si falta la garantía.
        try:
            vcs_decision = vcs.execution_gate()
        except (vcs.ExecutionBlocked, ValueError) as e:
            motivo = f"vcs: {e}"
            self._log({
                "tarea_id": tarea_id, "herramienta": herramienta, "imagen": task.get("imagen"),
                "guest_cid": None, "inicio": None, "fin": None, "duracion_ms": 0,
                "estado": "error", "motivo": motivo, "resultado": {},
            })
            return {"estado": "error", "resultado": {}, "motivo": motivo, "guest_cid": None}

        # fail-closed: la imagen física DEBE coincidir con el hash pineado del task ANTES de
        # arrancar ninguna VM. (Sin esto, un re-deploy con la imagen vieja pasa en silencio.)
        if not self._image_matches(task["imagen"]):
            motivo = "imagen: sha256 del .ext4 no coincide con el hash pineado del task"
            self._log({
                "tarea_id": tarea_id, "herramienta": herramienta, "imagen": task["imagen"],
                "guest_cid": None, "inicio": None, "fin": None, "duracion_ms": 0,
                "estado": "error", "motivo": motivo, "resultado": {},
            })
            return {"estado": "error", "resultado": {}, "motivo": motivo, "guest_cid": None}

        cid = self._alloc_cid()
        uds = self._uds(cid)
        api = self._api(cid)
        proc = None
        srv = None
        config_path = None
        self._active[cid] = None
        self._ledger.open_task(tarea_id, herramienta)

        estado = "error"
        resultado = {}
        motivo = None
        inicio = time.time()
        try:
            # 1) config + bind del vsock ANTES de lanzar (el guest conecta al arrancar).
            os.makedirs(os.path.dirname(uds), exist_ok=True)
            os.makedirs(self.api_base, exist_ok=True)
            fd, config_path = tempfile.mkstemp(prefix="tool-%d-" % cid, suffix=".json",
                                               dir=self.api_base)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(self._config(cid, uds), f)
            srv, _port_uds = self._bind_port_uds(uds)

            # 2) lanzar Firecracker (PID file para el barrido de huérfanos).
            proc = self._spawn(config_path, api)
            self._active[cid] = proc
            with open(self._pidfile(cid), "w", encoding="utf-8") as f:
                f.write(str(proc.pid))

            # 3) esperar el connect del guest (boot -> /init -> tool_guest.py connect).
            conn = self._accept(srv, self.boot_timeout)
            if conn is None:
                estado, motivo = "timeout", "boot: guest no conectó por vsock a tiempo"
            else:
                try:
                    IPC.send_frame(conn, task)
                    conn.settimeout(exec_timeout)
                    try:
                        result = IPC.receive_frame(conn)
                    except IPC.FrameError as e:
                        # monitor_ipc convierte el timeout de recv en FrameError("timeout").
                        if str(e) == "timeout":
                            estado, motivo = "timeout", "exec: tool_result no llegó a tiempo"
                        else:
                            estado, motivo = "error", "guest cerró sin tool_result válido (%s)" % e
                    else:
                        if result.get("tipo") != TV.TYPE_RESULT:
                            estado, motivo = "error", "tipo inesperado del guest (no tool_result)"
                        else:
                            validated = TV.validate_task_result(result)
                            cierre = self._ledger.close_task(
                                tarea_id, herramienta,
                                validated.get("resultado", {}), validated.get("estado"))
                            estado = "ok" if cierre["estado"] == "ok" else "error"
                            resultado = cierre["resultado"]
                            motivo = None
                finally:
                    conn.close()
        except Exception as e:
            estado, motivo = "crash", "%s: %s" % (type(e).__name__, e)
        finally:
            fin = time.time()
            self._log({
                "tarea_id": tarea_id, "herramienta": herramienta, "imagen": task.get("imagen"),
                "guest_cid": cid, "inicio": round(inicio, 3), "fin": round(fin, 3),
                "duracion_ms": int((fin - inicio) * 1000), "estado": estado, "motivo": motivo,
                "resultado": resultado, "vcs": vcs_decision["declaration"],
            })
            if srv is not None:
                try:
                    srv.close()
                except OSError:
                    pass
            if config_path is not None:
                try:
                    os.unlink(config_path)
                except OSError:
                    pass
            self._destroy(cid, proc, api, uds)
            self._active.pop(cid, None)
        return {"estado": estado, "resultado": resultado, "motivo": motivo, "guest_cid": cid}

    # ── orphan sweep (al arranque) ────────────────────────────────────────
    def sweep_orphans(self):
        """Mata Firecrackers huérfanos de una corrida anterior y limpia sockets/PID files.

        El supervisor posee un espacio de cid fresco al arrancar, así que cualquier VM con un PID
        file nuestro que siga viva es un huérfano de un crash (nunca llegó al always-destroy)."""
        cleaned = []
        for pidfile in glob.glob(self.api_base + "-*.pid"):
            cid = None
            try:
                with open(pidfile, encoding="utf-8") as f:
                    pid = int(f.read().strip())
                cid = pidfile.rsplit("-", 1)[-1][:-4]  # tool-<cid>.pid -> cid
                if self._pid_is_firecracker(pid):
                    try:
                        os.kill(pid, 9)
                        cleaned.append(pid)
                    except OSError:
                        pass
            except (OSError, ValueError):
                pass
            try:
                os.unlink(pidfile)
            except OSError:
                pass
        for s in glob.glob(self.vsock_base + "-*.sock*") + glob.glob(self.api_base + "-*.sock"):
            try:
                os.unlink(s)
                cleaned.append(s)
            except OSError:
                pass
        return cleaned

    @staticmethod
    def _pid_is_firecracker(pid):
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                return b"firecracker" in f.read()
        except OSError:
            return False


if __name__ == "__main__":
    print("tool_supervisor.py loaded (per-tool microVM orchestrator)")
