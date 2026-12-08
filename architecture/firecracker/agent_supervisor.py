#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_supervisor.py — PID 1 supervisor inside the Firecracker microVM.

guest_init mounts the pseudo-filesystems (and the read-only LLM weights disk) as root, then
execs this supervisor as PID 1. The supervisor drops privileges to the non-root agent UID
(101) and runs, under that UID, every child in `_jobs()`:

  - the agent (agent_vsock.py), always;
  - the LLM vsock shim (llm_vsock_shim.py), if the rootfs includes it;
  - llama-server (the local inference runtime), if the binary and the model are present.

If any child exits, it is respawned after a short backoff so PID 1 never exits (which would
shut the guest down — see Restart=no). The privilege drop uses os.setuid/setgid (always
available on POSIX) rather than busybox `su`/`setpriv`, whose applets are not guaranteed in
Debian's busybox-static build.
"""
import os
import subprocess
import sys
import time

AGENT = "/usr/local/lib/hcma_agente/agent_vsock.py"
SHIM = "/usr/local/lib/hcma_agente/llm_vsock_shim.py"
AGENT_UID = 101
AGENT_GID = 101
BACKOFF_S = 5

# (Fase 3.5) Runtime de inferencia local. Solo se supervisa si el binario Y el modelo existen.
LLAMA_SERVER = os.environ.get("HCMA_LLAMA_SERVER", "/usr/local/bin/llama-server")
LLM_MODEL = os.environ.get("HCMA_LLM_MODEL", "/mnt/weights/model.gguf")
LLM_PORT = os.environ.get("HCMA_LLM_PORT", "8080")


def _drop_privileges():
    # Order matters: clear supplementary groups, then setgid, then setuid.
    try:
        os.setgroups([])
    except (AttributeError, OSError):
        pass
    os.setgid(AGENT_GID)
    os.setuid(AGENT_UID)
    # Refuse to run as root: if the drop failed, fail closed (exit -> guest stops).
    return os.geteuid() != 0 and os.getuid() != 0


def _jobs():
    """Lista de argv a supervisar (todos bajo uid 101).

    El shim y llama-server son opcionales: solo se supervisan si el rootfs los incluye (el shim lo
    copia build_rootfs_firecracker.sh; llama-server lo instala el mismo build si HCMA_LLAMA_SERVER
    está fijado). En un rootfs sin LLM, el agente sigue funcionando solo."""
    jobs = [[sys.executable, AGENT]]
    if os.path.exists(SHIM):
        jobs.append([sys.executable, SHIM])
    if os.path.exists(LLAMA_SERVER) and os.path.exists(LLM_MODEL):
        jobs.append([LLAMA_SERVER, "--model", LLM_MODEL,
                     "--host", "127.0.0.1", "--port", LLM_PORT])
    return jobs


def main():
    if not _drop_privileges():
        print("[guest] FAILED to drop to uid %d; refusing to run as root" % AGENT_UID,
              file=sys.stderr)
        sys.exit(1)
    jobs = _jobs()
    print("[guest] supervising as uid %d: %s" % (os.getuid(),
          ", ".join(job[0] for job in jobs)), flush=True)
    procs = {tuple(job): subprocess.Popen(job) for job in jobs}
    while True:
        time.sleep(1)
        for key in list(procs):
            p = procs[key]
            if p.poll() is not None:
                print("[guest] respawning %s (exit %s)" % (key[0], p.returncode), flush=True)
                time.sleep(BACKOFF_S)
                procs[key] = subprocess.Popen(list(key))


if __name__ == "__main__":
    main()
