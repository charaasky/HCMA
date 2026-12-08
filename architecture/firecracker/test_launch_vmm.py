#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_launch_vmm.py — unit tests del launcher unificado (argv de Firecracker y Cloud Hypervisor).

No ejecuta ningún VMM: solo verifica la construcción de argv (build_argv es puro). Cubre la
prohibición de `--net` para Cloud Hypervisor (la VM del agente no tiene red).

Uso:  python3 architecture/firecracker/test_launch_vmm.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCH = os.path.join(HERE, "launch_vmm.py")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


spec = importlib.util.spec_from_file_location("launch_vmm_t", LAUNCH)
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)

# config mínimo idéntico al de Firecracker
tmp = tempfile.mkdtemp(prefix="launch_vmm_")
config = os.path.join(tmp, "config.json")
with open(config, "w") as f:
    json.dump({
        "boot-source": {"kernel_image_path": "/var/lib/hcma-firecracker/vmlinux",
                        "boot_args": "console=ttyS0 reboot=k panic=1 pci=off init=/init root=/dev/vda"},
        "drives": [{"drive_id": "rootfs", "path_on_host": "/var/lib/hcma-firecracker/rootfs.ext4",
                    "is_root_device": True, "is_read_only": True}],
        "network-interfaces": [],
        "machine-config": {"vcpu_count": 4, "mem_size_mib": 8192, "smt": False},
        "vsock": {"guest_cid": 3, "uds_path": "/run/hcma/vsock.sock"},
    }, f)

print("== test_launch_vmm (construcción de argv) ==")

# Firecracker
argv = m.build_firecracker_argv(config, firecracker="/usr/bin/firecracker",
                                api_sock="/run/hcma-firecracker/api.sock")
check(argv == ["/usr/bin/firecracker", "--api-sock", "/run/hcma-firecracker/api.sock",
               "--config-file", config], "firecracker: argv correcto")
check("--net" not in argv, "firecracker: sin --net (network-interfaces vacío en config)")

# Cloud Hypervisor
argv = m.build_cloud_hypervisor_argv(config, ch="/usr/bin/cloud-hypervisor")
check(argv[0] == "/usr/bin/cloud-hypervisor", "cloud-hypervisor: binario")
check("--kernel" in argv and "/var/lib/hcma-firecracker/vmlinux" in argv, "cloud-hypervisor: kernel")
check(any(a == "path=/var/lib/hcma-firecracker/rootfs.ext4,readonly=on,image_type=raw" for a in argv),
      "cloud-hypervisor: rootfs read-only + image_type=raw")
check("--cpus" in argv and "boot=4" in argv, "cloud-hypervisor: cpus boot=4")
check("--memory" in argv and "size=8192M" in argv, "cloud-hypervisor: memory size=8192M")
check("--vsock" in argv and "cid=3,socket=/run/hcma/vsock.sock" in argv,
      "cloud-hypervisor: vsock cid=3 + socket base")
check("--serial" in argv and "tty" in argv and "--console" in argv and "off" in argv,
      "cloud-hypervisor: serial tty + console off")
check("--cmdline" in argv, "cloud-hypervisor: --cmdline presente")
_cmdline = argv[argv.index("--cmdline") + 1]
check("init=/init" in _cmdline, "cloud-hypervisor: cmdline con init=/init")
check("root=/dev/vda" in _cmdline, "cloud-hypervisor: cmdline con root=/dev/vda")
check("pci=off" not in _cmdline, "cloud-hypervisor: cmdline SIN pci=off (perfil ch necesita PCI)")
check(not any(a.startswith("--net") for a in argv), "cloud-hypervisor: SIN --net (VM sin red)")

# dispatch
check(m.build_argv("firecracker", config, firecracker="/usr/bin/firecracker")[0] == "/usr/bin/firecracker",
      "build_argv: firecracker")
check(m.build_argv("cloud-hypervisor", config, ch="/usr/bin/cloud-hypervisor")[0] == "/usr/bin/cloud-hypervisor",
      "build_argv: cloud-hypervisor")

# VMM desconocido
try:
    m.build_argv("qemu", config)
    check(False, "build_argv: VMM desconocido rechazado")
except ValueError:
    check(True, "build_argv: VMM desconocido rechazado")

print("\n== test_launch_vmm (gate modo GPU: verificar --fresh) ==")
ok_signer = os.path.join(tmp, "fake_ok_signer.py")
stale_signer = os.path.join(tmp, "fake_stale_signer.py")
with open(ok_signer, "w") as f:
    f.write("import json, sys\nprint(json.dumps({'ok': True}))\nsys.exit(0)\n")
with open(stale_signer, "w") as f:
    f.write(
        "import json, sys\n"
        "print(json.dumps({'ok': False, 'reason': "
        "'evidencia obsoleta (boot_id/grupo/dispositivos/bindings difieren del firmado)'}))\n"
        "sys.exit(1)\n")

_ok, _detail = m.verify_gpu_mode(signer=ok_signer)
check(_ok is True, "verify_gpu_mode: firmante ok -> True")

_ok, _detail = m.verify_gpu_mode(signer=stale_signer)
check(_ok is False and "obsoleta" in _detail,
      "verify_gpu_mode: evidencia obsoleta (boot_id) -> rechazo fail-closed")

_ok, _detail = m.verify_gpu_mode(signer=os.path.join(tmp, "no_existe.py"))
check(_ok is False and "no encontrado" in _detail, "verify_gpu_mode: firmante ausente -> rechazo")

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
