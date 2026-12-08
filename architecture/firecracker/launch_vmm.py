#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""launch_vmm.py — launcher unificado de la microVM (Firecracker o Cloud Hypervisor).

Firecracker no pasa file descriptors; el agente habla con el monitor por virtio-vsock. Cloud
Hypervisor es el VMM del modo GPU (Fase 1): mismo guest, misma frontera, **sin red**.

`build_argv()` es puro y testeable: devuelve la lista de argv SIN ejecutar. `main()` la ejecuta.

`--net` está PROHIBIDO: la VM del agente no tiene red (en Firecracker es `network-interfaces: []`);
Cloud Hypervisor no recibe `--net` y eso se testea.

Verificado (Fase 1.3): Cloud Hypervisor usa la MISMA convención que Firecracker para conexiones
iniciadas por el guest: `<socket>_<port>` (docs/vsock.md de CH). El monitor escucha en STREAM
(AF_UNIX/SOCK_STREAM, hcma_monitor_daemon.py), que es el default de CH (`socket_type=stream`).
No hace falta shim ni cambio en el monitor; `--vsock cid=<cid>,socket=<uds>` alcanza.
"""
import json
import os
import subprocess
import sys

FIRECRACKER = os.environ.get("HCMA_FIRECRACKER", "/usr/bin/firecracker")
CH = os.environ.get("HCMA_CLOUD_HYPERVISOR", "/usr/bin/cloud-hypervisor")
CONFIG = os.environ.get("HCMA_VMM_CONFIG", "/var/lib/hcma-firecracker/config.json")
API_SOCK = os.environ.get("HCMA_FIRECRACKER_API_SOCK", "/run/hcma-firecracker/api.sock")


def _load_config(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def build_firecracker_argv(config_path, firecracker=None, api_sock=None):
    """Firecracker: binario + `--api-sock` + `--config-file` (el config ya tiene network-interfaces: [])."""
    fc = firecracker or FIRECRACKER
    sock = api_sock or API_SOCK
    return [fc, "--api-sock", sock, "--config-file", config_path]


def build_cloud_hypervisor_argv(config_path, ch=None):
    """Cloud Hypervisor: mismo config.json, re-mapeado a argv. SIN `--net` (VM sin red).

    Pasa `--cmdline` con los boot_args del config MENOS `pci=off` (el perfil `ch` necesita PCI)."""
    ch = ch or CH
    cfg = _load_config(config_path)
    boot = cfg.get("boot-source") or {}
    kernel = boot.get("kernel_image_path")
    drives = cfg.get("drives") or []
    rootfs = drives[0].get("path_on_host") if drives else None
    mc = cfg.get("machine-config") or {}
    vcpu = mc.get("vcpu_count", 1)
    mem = mc.get("mem_size_mib", 512)
    vsock = cfg.get("vsock") or {}
    cid = vsock.get("guest_cid", 3)
    uds = vsock.get("uds_path", "/run/hcma/vsock.sock")
    cmdline = " ".join(t for t in boot.get("boot_args", "").split() if t != "pci=off")

    argv = [ch, "--kernel", kernel]
    if rootfs:
        argv += ["--disk", f"path={rootfs},readonly=on,image_type=raw"]
    argv += ["--cpus", f"boot={vcpu}"]
    argv += ["--memory", f"size={mem}M"]
    argv += ["--vsock", f"cid={cid},socket={uds}"]
    if cmdline:
        argv += ["--cmdline", cmdline]
    argv += ["--serial", "tty", "--console", "off"]
    return argv


def build_argv(vmm, config_path, **kw):
    """Despacha al builder del VMM. Rechaza VMM desconocido."""
    if vmm == "firecracker":
        return build_firecracker_argv(config_path, **kw)
    if vmm == "cloud-hypervisor":
        return build_cloud_hypervisor_argv(config_path, **kw)
    raise ValueError(f"VMM desconocido: {vmm!r}")


def main():
    vmm = os.environ.get("HCMA_VMM", "firecracker")
    if vmm not in ("firecracker", "cloud-hypervisor"):
        print(f"VMM desconocido: {vmm!r}", file=sys.stderr)
        sys.exit(1)
    if not os.path.exists(CONFIG):
        print(f"config.json not found at {CONFIG}", file=sys.stderr)
        sys.exit(1)
    binary = FIRECRACKER if vmm == "firecracker" else CH
    if not os.path.exists(binary):
        print(f"VMM binary not found at {binary}", file=sys.stderr)
        sys.exit(1)
    argv = build_argv(vmm, CONFIG)
    print(f"starting {vmm} (binary={binary})")
    r = subprocess.run(argv)
    sys.exit(r.returncode)


if __name__ == "__main__":
    main()
