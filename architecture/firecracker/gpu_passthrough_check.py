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
     Además se fija el `vendor`/`device` de cada función del grupo en la evidencia.
  3. Todos los dispositivos del grupo quedan atados a vfio-pci (o sin driver), NO a un driver del host.
  4. Remapeo de interrupciones activo (dmesg: "interrupt remapping"/"IRQ remapping").
  5. `pcie_acs_override` AUSENTE en /proc/cmdline (rompe el aislamiento de grupos).
  6. `vfio_iommu_type1.allow_unsafe_interrupts` NO habilitado.
  7. La GPU soporta reset FLR (`reset_method` contiene `flr`) — sin FLR no hay reset limpio entre sesiones.

Emite un JSON machine-readable con `boot_id` (para detectar evidencia obsoleta tras un reboot).
Ese JSON es lo que se registra, FIRMADO, en la cadena HCMA al habilitar el modo GPU. NO modifica nada.

Las rutas de sysfs/proc son inyectables vía `HCMA_SYSFS`/`HCMA_PROC` para tests unitarios con un
árbol sintético (por defecto `/sys` y `/proc`).
"""
import json
import os
import re
import subprocess
import sys

GPU_PCI = os.environ.get("HCMA_GPU_PCI", "").strip()  # p.ej. 0000:07:00.0
SYSFS = os.environ.get("HCMA_SYSFS", "/sys")
PROC = os.environ.get("HCMA_PROC", "/proc")


def _sys(p):
    """Ruta dentro del sysfs (real o sintético)."""
    return os.path.join(SYSFS, p)


def _proc(p):
    """Ruta dentro de /proc (real o sintético)."""
    return os.path.join(PROC, p)


def _sh(argv):
    """Run a command as an ARGUMENT LIST (never `shell=True`). Returns stdout stripped, '' on error.

    This was the only `shell=True` in the repo (audit finding): it interpolated a BDF read from
    lspci output into a shell string. A list avoids shell parsing/injection entirely."""
    try:
        return subprocess.run(argv, capture_output=True, text=True, timeout=15).stdout.strip()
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
    raw = _read(_sys(f"bus/pci/devices/{bdf}/class"))
    return (int(raw, 16) >> 8) if raw else None


def _device_ids(bdf):
    """vendor/device (hex) de un dispositivo. Se fijan en la evidencia para que el launcher pueda
    verificar que el dispositivo pasado por VFIO es exactamente el firmado."""
    return {"vendor": _read(_sys(f"bus/pci/devices/{bdf}/vendor")),
            "device": _read(_sys(f"bus/pci/devices/{bdf}/device"))}


def _devices_in_group(bdf):
    link = _readlink(_sys(f"bus/pci/devices/{bdf}/iommu_group"))
    if not link:
        return None, []
    gid = os.path.basename(link)
    d = _sys(f"kernel/iommu_groups/{gid}/devices")
    devs = sorted(os.listdir(d)) if os.path.isdir(d) else []
    return gid, devs


def _driver_of(bdf):
    link = _readlink(_sys(f"bus/pci/devices/{bdf}/driver"))
    return os.path.basename(link) if link else None


def detect_gpu():
    """Auto-detecta la GPU (VGA 0x0300 / 3D 0x0302 / Display 0x0380). Devuelve lista de BDF."""
    if GPU_PCI:
        return [GPU_PCI]
    out = _sh(["lspci", "-D", "-nn"])
    gpus = []
    for line in out.splitlines():
        if "VGA compatible controller" in line or "3D controller" in line or "Display controller" in line:
            bdf = line.split()[0]
            gpus.append(bdf)
    return gpus


def check_iommu():
    d = os.listdir(_sys("class/iommu")) if os.path.isdir(_sys("class/iommu")) else []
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
        desc = _sh(["lspci", "-s", d])
        ids = _device_ids(d)
        details.append({"bdf": d, "class": f"0x{cls:04x}" if cls else None,
                        "vendor": ids["vendor"], "device": ids["device"], "desc": desc})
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


_INTERRUPT_RE = re.compile(r"interrupt remapping|irq remapping|remapping enabled", re.IGNORECASE)


def _remapping_lines():
    """Líneas de dmesg (o journalctl como fallback) que evidencian remapeo de interrupciones.

    Antes era `dmesg 2>/dev/null | grep -iE '...'` con shell; ahora el filtro es Python (sin shell)."""
    for argv in (["dmesg"], ["journalctl", "-k", "-b"]):
        out = _sh(argv)
        lines = [ln for ln in out.splitlines() if _INTERRUPT_RE.search(ln)]
        if lines:
            return "\n".join(lines)
    return ""


def check_interrupt_remapping():
    """Remapeo de interrupciones activo (dmesg, fallback journalctl). Parte de la garantía de aislamiento."""
    dmesg = _remapping_lines()
    return {"pass": bool(dmesg), "evidence": dmesg[:500]}


def check_acs_override():
    """`pcie_acs_override` NO debe estar en /proc/cmdline: rompe el aislamiento de grupos IOMMU."""
    cmdline = _read(_proc("cmdline")) or ""
    return {"pass": "pcie_acs_override" not in cmdline, "cmdline": cmdline}


def check_unsafe_interrupts():
    """`vfio_iommu_type1.allow_unsafe_interrupts` debe estar deshabilitado (N o ausente)."""
    v = _read(_sys("module/vfio_iommu_type1/parameters/allow_unsafe_interrupts"))
    # Si el módulo aún no está cargado (archivo ausente), no hay config peligrosa: pasa.
    return {"pass": v is None or v.strip().upper() not in ("Y", "1"), "value": v}


def check_flr(bdf):
    """La GPU debe soportar Function-Level Reset (`reset_method` contiene `flr`) para un reset
    limpio entre sesiones de la VM (sin estado residual en VRAM)."""
    methods = _read(_sys(f"bus/pci/devices/{bdf}/reset_method")) or ""
    return {"pass": "flr" in methods.split(","), "methods": methods}


def boot_id():
    """Identidad del boot actual. Se firma en la evidencia para detectar evidencia obsoleta."""
    return _read(_proc("sys/kernel/random/boot_id"))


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
    acs = check_acs_override()
    unsafe = check_unsafe_interrupts()
    flr = check_flr(bdf)
    ok = all((iommu["pass"], group["pass"], vfio["pass"], remap["pass"],
              acs["pass"], unsafe["pass"], flr["pass"]))
    result = {
        "status": "ok" if ok else "fail",
        "gpu": bdf,
        "gpus_detected": gpus,
        "boot_id": boot_id(),
        "checks": {
            "iommu_present": iommu,
            "group_isolation": group,
            "vfio_binding": vfio,
            "interrupt_remapping": remap,
            "acs_override": acs,
            "unsafe_interrupts": unsafe,
            "flr": flr,
        },
        "ok": ok,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
