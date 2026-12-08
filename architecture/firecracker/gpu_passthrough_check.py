#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""gpu_passthrough_check.py — valida los prerrequisitos de aislamiento para GPU passthrough (VFIO).

El modo GPU (Cloud Hypervisor) debilita el boundary de hardware: el guest accede a la GPU por
VFIO. Por eso, ANTES de habilitarlo hay que verificar y dejar evidencia de que el aislamiento se
mantiene. Este script chequea, para una GPU (auto-detectada o `HCMA_GPU_PCI`):

  1. IOMMU presente (/sys/class/iommu no vacío).
  2. La GPU está en un grupo IOMMU SIN puentes/root-ports compartidos con otros dispositivos
     (solo la GPU + su función de audio; nada de USB/SATA/red/root-port en el mismo grupo).
  3. Todos los dispositivos del grupo quedan atados a vfio-pci (o sin driver), NO a un driver del host.
  4. Remapeo de interrupciones activo (dmesg: "interrupt remapping"/"IRQ remapping").

Emite un JSON machine-readable. Ese JSON es lo que se registra, FIRMADO, en la cadena HCMA al
habilitar el modo GPU (se integra con sign_checkpoint.py / hcma_attest.py). NO modifica nada.
"""
import json
import os
import subprocess
import sys

GPU_PCI = os.environ.get("HCMA_GPU_PCI", "").strip()  # p.ej. 0000:07:00.0


def _sh(cmd):
    try:
        return subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=15).stdout.strip()
    except Exception:
        return ""


def _read(p):
    try:
        with open(p) as f:
            return f.read().strip()
    except Exception:
        return None


def _readlink(p):
    try:
        return os.readlink(p)
    except Exception:
        return None


def _pci_class(bdf):
    """Clase PCI (base+sub) en hex, p.ej. 0x0300 = VGA, 0x0604 = PCI bridge, 0x0403 = audio.

    /sys/.../class devuelve 24 bits (base/sub/prog-if), p.ej. 0x030000; nos quedamos con los 16 altos."""
    raw = _read(f"/sys/bus/pci/devices/{bdf}/class")
    return (int(raw, 16) >> 8) if raw else None


def _devices_in_group(bdf):
    link = _readlink(f"/sys/bus/pci/devices/{bdf}/iommu_group")
    if not link:
        return None, []
    gid = os.path.basename(link)
    d = f"/sys/kernel/iommu_groups/{gid}/devices"
    devs = sorted(os.listdir(d)) if os.path.isdir(d) else []
    return gid, devs


def _driver_of(bdf):
    link = _readlink(f"/sys/bus/pci/devices/{bdf}/driver")
    return os.path.basename(link) if link else None


def detect_gpu():
    """Auto-detecta la GPU (VGA 0x0300 / 3D 0x0302 / Display 0x0380). Devuelve lista de BDF."""
    if GPU_PCI:
        return [GPU_PCI]
    out = _sh("lspci -D -nn")
    gpus = []
    for line in out.splitlines():
        if "VGA compatible controller" in line or "3D controller" in line or "Display controller" in line:
            bdf = line.split()[0]
            gpus.append(bdf)
    return gpus


def check_iommu():
    d = os.listdir("/sys/class/iommu") if os.path.isdir("/sys/class/iommu") else []
    return {"pass": bool(d), "units": d}


def check_group_isolation(bdf):
    """El grupo de la GPU no debe contener puentes/root-ports ni dispositivos ajenos a la GPU."""
    gid, devs = _devices_in_group(bdf)
    if gid is None:
        return {"pass": False, "group": None, "devices": [], "reason": "sin iommu_group"}
    # clases toleradas: VGA(0x0300), 3D(0x0302), Display(0x0380), audio de la GPU(0x0403)
    ok_classes = {0x0300, 0x0302, 0x0380, 0x0403}
    # clases prohibidas: bridge(0x0604), host bridge(0x0600), PCI bridge(0x0604), etc.
    bridge_classes = {0x0600, 0x0601, 0x0604, 0x0605, 0x0607, 0x0608, 0x0609, 0x060b}
    problems = []
    details = []
    for d in devs:
        cls = _pci_class(d)
        desc = _sh(f"lspci -s {d}")
        details.append({"bdf": d, "class": f"0x{cls:04x}" if cls else None, "desc": desc})
        if cls in bridge_classes:
            problems.append(f"{d} es un bridge/root-port (0x{cls:04x})")
        elif cls not in ok_classes:
            problems.append(f"{d} es un dispositivo no-GPU (0x{cls:04x})")
    return {"pass": not problems, "group": gid, "devices": details, "problems": problems}


def check_vfio_binding(bdf):
    """Todos los dispositivos del grupo deben estar atados a vfio-pci (o sin driver)."""
    gid, devs = _devices_in_group(bdf)
    if not devs:
        return {"pass": False, "devices": [], "reason": "sin dispositivos en el grupo"}
    problems = []
    details = []
    for d in devs:
        drv = _driver_of(d)
        details.append({"bdf": d, "driver": drv})
        if drv is not None and drv != "vfio-pci":
            problems.append(f"{d} usa driver del host '{drv}' (debe ser vfio-pci o ninguno)")
    return {"pass": not problems, "devices": details, "problems": problems}


def check_interrupt_remapping():
    """Remapeo de interrupciones activo (dmesg). Parte de la garantía de aislamiento."""
    dmesg = _sh("dmesg 2>/dev/null | grep -iE 'interrupt remapping|irq remapping|remapping enabled'")
    if not dmesg:
        # dmesg puede requerir root; intentar journalctl como fallback
        dmesg = _sh("journalctl -k -b 2>/dev/null | grep -iE 'interrupt remapping|irq remapping|remapping enabled'")
    return {"pass": bool(dmesg), "evidence": dmesg[:500]}


def main():
    gpus = detect_gpu()
    if not gpus:
        print(json.dumps({"status": "no_gpu", "gpus": [], "ok": False}, indent=2))
        return 1
    bdf = gpus[0]
    iommu = check_iommu()
    group = check_group_isolation(bdf)
    vfio = check_vfio_binding(bdf)
    remap = check_interrupt_remapping()
    ok = iommu["pass"] and group["pass"] and vfio["pass"] and remap["pass"]
    result = {
        "status": "ok" if ok else "fail",
        "gpu": bdf,
        "gpus_detected": gpus,
        "checks": {
            "iommu_present": iommu,
            "group_isolation": group,
            "vfio_binding": vfio,
            "interrupt_remapping": remap,
        },
        "ok": ok,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
