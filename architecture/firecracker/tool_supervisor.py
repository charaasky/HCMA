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
import threading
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


_LOG_LOCK = threading.Lock()


def _append_log(path, entry):
    """Append-only + fsync: el ledger sobrevive a un crash del supervisor (no a un crash del host).

    (issue #223) las escrituras se serializan con `_LOG_LOCK`: con `run_task` potencialmente
    concurrente, dos appends al mismo JSONL no pueden intercalar bytes (línea rota)."""
    if not path:
        return
    with _LOG_LOCK:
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
        # (issue #223) lock para _next_cid/_active/_image_hash_cache/_ledger; NUNCA se mantiene
        # durante I/O bloqueante (_spawn, _accept, receive_frame, _hash_file).
        self._lock = threading.Lock()

    # ── cid / paths ───────────────────────────────────────────────────────
    def _alloc_cid(self):
        with self._lock:
            cid = self._next_cid
            while cid in self._active and cid <= GUEST_CID_MAX:
                cid += 1
            if cid > GUEST_CID_MAX:
                raise RuntimeError("guest_cid space exhausted")
            self._next_cid = cid + 1
            self._active[cid] = None  # reservar el cid de forma atómica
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
        """Bind+listen en <uds>_<port> (Firecracker reenvía CID=2:<port> a ese socket).

        (issue #223) el socket queda 0600: solo el supervisor (y Firecracker, que corre bajo su
        MISMO UID) puede conectar."""
        port_uds = "%s_%d" % (uds, TOOL_PORT)
        if os.path.exists(port_uds):
            os.unlink(port_uds)
        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        srv.bind(port_uds)
        os.chmod(port_uds, 0o600)
        srv.listen(1)
        return srv, port_uds

    @staticmethod
    def _peer_uid(conn):
        """UID del proceso que conectó (SO_PEERCRED), o None si no se puede determinar."""
        try:
            import struct
            SO_PEERCRED = 17  # linux/socket.h
            cred = conn.getsockopt(socket.SOL_SOCKET, SO_PEERCRED, struct.calcsize("3i"))
            _pid, uid, _gid = struct.unpack("3i", cred)
            return uid
        except Exception:
            return None

    def _accept(self, srv, timeout):
        srv.settimeout(timeout)
        try:
            conn, _ = srv.accept()
            conn.settimeout(timeout)
            # (issue #223) el peer del vsock UDS debe ser este MISMO proceso (Firecracker corre bajo
            # el mismo UID del supervisor). Fail-closed: un peer de otro UID se descarta.
            if self._peer_uid(conn) != os.getuid():
                conn.close()
                return None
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
            with self._lock:
                got = self._image_hash_cache.get(key)
            if got is None:
                # _hash_file es I/O: fuera del lock (no serializar tareas concurrentes).
                got = self._hash_file(self.image)
                with self._lock:
                    if key not in self._image_hash_cache:
                        self._image_hash_cache[key] = got
                    got = self._image_hash_cache[key]
            return got == want
        except OSError:
            return False

    # ── core ──────────────────────────────────────────────────────────────
    @TV._accept_legacy_task_keywords
    def run_task(self, task_id, tool, input_data, image, timeout_ms):
        """Ejecuta UNA tarea en una VM efímera. Devuelve el cierre normalizado + estado.

        Garantías: la VM se destruye SIEMPRE (success/error/timeout/crash); un timeout no es un
        retry silencioso (queda en el ledger con `motivo`)."""
        task = TV.validate_task_request({
            "tipo": TV.TYPE_TASK, "tarea_id": task_id, "herramienta": tool,
            "imagen": image, "timeout_ms": timeout_ms, "entrada": input_data,
        })
        task_id = task["tarea_id"]
        tool = task["herramienta"]
        exec_timeout = task["timeout_ms"] / 1000.0

        # Gate VCS centralizado (fail-closed): punto único de decisión ANTES de arrancar la VM.
        # Default COMPATIBLE (continúa y declara honesto); STRICT bloquea si falta la garantía.
        try:
            vcs_decision = vcs.execution_gate()
        except (vcs.ExecutionBlocked, ValueError) as e:
            reason = f"vcs: {e}"
            self._log({
                "tarea_id": task_id, "herramienta": tool, "imagen": task.get("imagen"),
                "guest_cid": None, "inicio": None, "fin": None, "duracion_ms": 0,
                "estado": "error", "motivo": reason, "resultado": {},
            })
            return {"estado": "error", "resultado": {}, "motivo": reason, "guest_cid": None}

        # fail-closed: la imagen física DEBE coincidir con el hash pineado del task ANTES de
        # arrancar ninguna VM. (Sin esto, un re-deploy con la imagen vieja pasa en silencio.)
        if not self._image_matches(task["imagen"]):
            reason = "imagen: sha256 del .ext4 no coincide con el hash pineado del task"
            self._log({
                "tarea_id": task_id, "herramienta": tool, "imagen": task.get("imagen"),
                "guest_cid": None, "inicio": None, "fin": None, "duracion_ms": 0,
                "estado": "error", "motivo": reason, "resultado": {},
            })
            return {"estado": "error", "resultado": {}, "motivo": reason, "guest_cid": None}

        cid = self._alloc_cid()
        uds = self._uds(cid)
        api = self._api(cid)
        proc = None
        srv = None
        config_path = None
        # (el cid ya quedó reservado de forma atómica en _alloc_cid)
        with self._lock:
            self._ledger.open_task(task_id, tool)

        state = "error"
        outcome_payload = {}
        reason = None
        start = time.time()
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
            with self._lock:
                self._active[cid] = proc
            with open(self._pidfile(cid), "w", encoding="utf-8") as f:
                f.write(str(proc.pid))

            # 3) esperar el connect del guest (boot -> /init -> tool_guest.py connect).
            conn = self._accept(srv, self.boot_timeout)
            if conn is None:
                state, reason = "timeout", "boot: guest no conectó por vsock a tiempo"
            else:
                try:
                    IPC.send_frame(conn, task)
                    conn.settimeout(exec_timeout)
                    try:
                        result = IPC.receive_frame(conn)
                    except IPC.FrameError as e:
                        # monitor_ipc convierte el timeout de recv en FrameError("timeout").
                        if str(e) == "timeout":
                            state, reason = "timeout", "exec: tool_result no llegó a tiempo"
                        else:
                            state, reason = "error", "guest cerró sin tool_result válido (%s)" % e
                    else:
                        if result.get("tipo") != TV.TYPE_RESULT:
                            state, reason = "error", "tipo inesperado del guest (no tool_result)"
                        else:
                            validated = TV.validate_task_result(result)
                            with self._lock:
                                closure = self._ledger.close_task(
                                    task_id, tool,
                                    validated.get("resultado", {}), validated.get("estado"))
                            state = "ok" if closure["estado"] == "ok" else "error"
                            outcome_payload = closure["resultado"]
                            reason = None
                finally:
                    conn.close()
        except Exception as e:
            state, reason = "crash", "%s: %s" % (type(e).__name__, e)
        finally:
            fin = time.time()
            self._log({
                "tarea_id": task_id, "herramienta": tool, "imagen": task.get("imagen"),
                "guest_cid": cid, "inicio": round(start, 3), "fin": round(fin, 3),
                "duracion_ms": int((fin - start) * 1000), "estado": state, "motivo": reason,
                "resultado": outcome_payload, "vcs": vcs_decision["declaration"],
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
            with self._lock:
                self._active.pop(cid, None)
        return {"estado": state, "resultado": outcome_payload, "motivo": reason, "guest_cid": cid}

    # ── orphan sweep (al arranque) ────────────────────────────────────────
    def sweep_orphans(self):
        """Mata Firecrackers huérfanos de una corrida anterior y limpia sockets/PID files.

        El supervisor posee un espacio de cid fresco al arrancar, así que cualquier VM con un PID
        file nuestro que siga viva es un huérfano de un crash (nunca llegó al always-destroy)."""
        cleaned = []
        for pidfile in glob.glob(self.api_base + "-*.pid"):
            try:
                with open(pidfile, encoding="utf-8") as f:
                    pid = int(f.read().strip())
                cid = int(pidfile.rsplit("-", 1)[-1][:-4])  # tool-<cid>.pid -> cid
                # (issue #223) match EXACTO: solo matar si el cmdline es firecracker con NUESTRO
                # --api-sock. Un PID reciclado o la microVM principal del agente no recibe SIGKILL.
                if self._pid_is_firecracker(pid, self._api(cid)):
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
    def _cmdline_is_firecracker(raw, api_sock):
        """True si `raw` (bytes de /proc/<pid>/cmdline, NUL-separados) es firecracker con este --api-sock.

        (issue #223) no se puede matar por substring: un PID reciclado o la microVM principal del
        agente (hcma-firecracker.service) pueden contener 'firecracker' en cmdline sin ser NUESTRA
        VM. Se exige argv[0] basename == 'firecracker' Y el par --api-sock == api_sock exacto."""
        argv = raw.split(b"\x00")
        if not argv:
            return False
        try:
            argv0 = os.path.basename(argv[0].decode("utf-8", "replace"))
        except Exception:
            return False
        if argv0 != "firecracker":
            return False
        for i, a in enumerate(argv):
            if a == b"--api-sock" and i + 1 < len(argv):
                return argv[i + 1].decode("utf-8", "replace") == api_sock
        return False

    @staticmethod
    def _pid_is_firecracker(pid, api_sock):
        """Lee /proc/<pid>/cmdline y delega en `_cmdline_is_firecracker` (match exacto)."""
        try:
            with open("/proc/%d/cmdline" % pid, "rb") as f:
                raw = f.read()
        except OSError:
            return False
        return ToolSupervisor._cmdline_is_firecracker(raw, api_sock)


if __name__ == "__main__":
    print("tool_supervisor.py loaded (per-tool microVM orchestrator)")
