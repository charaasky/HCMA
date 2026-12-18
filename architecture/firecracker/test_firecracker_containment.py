#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_firecracker_containment.py — invariantes de contención del microVM (Firecracker).

El red-team de "6 ataques" (`red_team_escape.py` + `gvisor_monitoring.py`) clasificaba LOGS de
runsc (gVisor). Con Firecracker esa señal NO existe: el guest corre en kernel nativo (ring -1) y el
host NO ve sus syscalls. La defensa pasa a ser de BOUNDARY (hacer el ataque inalcanzable), no de
detección por log. Este test fija los invariantes del boundary en `config.json` para que un cambio
accidental (agregar red, hacer el rootfs escribible, sumar devices, subir vCPU/RAM) rompa la
regresión.

Invariantes:
  - sin network-interfaces (no exfiltración por red).
  - rootfs read-only (el guest no persiste ni ensucia).
  - pci=off en boot_args (sin superficie PCI).
  - vsock como ÚNICO canal de DATOS guest<->host (hacia el monitor). La consola serie (ttyS0) es
    un canal DIAGNÓSTICO adicional (guest->host, logs de arranque/panic al journal del host) que NO
    llega al monitor ni al store; ver docs/threat_model.md §6 (steganografía residual).
  - StandardInput=null en las unidades systemd (el host NO inyecta en la consola del guest).
  - 1 vCPU + <=512 MiB + smt=false (recursos acotados).

Uso:  python3 architecture/firecracker/test_firecracker_containment.py
"""
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(HERE, "config.json")

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def main():
    with open(CONFIG, encoding="utf-8") as f:
        cfg = json.load(f)

    # 1) sin red
    nets = cfg.get("network-interfaces", [])
    check(nets == [], f"sin network-interfaces (no exfiltración por red): {nets!r}")

    # 2) rootfs read-only y todos los drives read-only
    drives = cfg.get("drives", [])
    rootfs = [d for d in drives if d.get("is_root_device")]
    check(len(rootfs) == 1 and rootfs[0].get("is_read_only") is True,
          "rootfs read-only (el guest no persiste cambios)")
    check(all(d.get("is_read_only") for d in drives), "todos los drives read-only")

    # 3) pci=off (sin dispositivos PCI) + boot fijado
    boot = cfg.get("boot-source", {}).get("boot_args", "")
    check("pci=off" in boot, "pci=off en boot_args (sin superficie PCI)")
    check("init=/init" in boot and "root=/dev/vda" in boot, "boot: init=/init + root=/dev/vda")

    # 4) vsock como canal de DATOS único (la consola serie es un canal diagnóstico separado)
    check("vsock" in cfg, "vsock presente (único canal de datos guest<->host al monitor)")
    check("console=ttyS0" in boot,
          "consola serie ttyS0 presente (canal diagnóstico guest->host, no llega al monitor)")

    # 4b) hardening: el host NO inyecta en la consola del guest (StandardInput=null en las unidades)
    # 4c) (#189) aislar/acotar la SALIDA de la consola (guest->host): journal namespace separado
    #     + rate-limit, para que un guest comprometido no inunde el journal principal.
    for svc in ("hcma-firecracker.service", "hcma-cloud-hypervisor.service"):
        p = os.path.join(HERE, svc)
        txt = open(p, encoding="utf-8").read() if os.path.exists(p) else ""
        check("StandardInput=null" in txt,
              f"StandardInput=null en {svc} (host no inyecta en la consola del guest)")
        check("LogNamespace=hcma-firecracker" in txt,
              f"LogNamespace aislado en {svc} (#189: consola fuera del journal principal)")
        check("LogRateLimitIntervalSec=" in txt and "LogRateLimitBurst=" in txt,
              f"rate-limit de consola en {svc} (#189)")

    # 5) recursos acotados
    mc = cfg.get("machine-config", {})
    check(mc.get("vcpu_count") == 1, f"1 vCPU (acotado): {mc.get('vcpu_count')}")
    check(int(mc.get("mem_size_mib", 0)) <= 512, f"RAM <= 512 MiB: {mc.get('mem_size_mib')}")
    check(mc.get("smt") is False, "smt=False (sin hyperthreading compartido)")

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
