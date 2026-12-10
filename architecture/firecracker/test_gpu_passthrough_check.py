#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_gpu_passthrough_check.py — unit tests del checker VFIO con árbol sysfs/proc sintético.

Cubre los chequeos nuevos (acs_override, unsafe_interrupts, flr, boot_id, vendor/device) y los
existentes (iommu, group_isolation, vfio_binding) sin tocar el /sys real. El remapeo de
interrupciones usa dmesg/journalctl (subprocess) y se cubre por inyección de `_sh`.

Uso:  python3 architecture/firecracker/test_gpu_passthrough_check.py
Exit 0 = OK, 1 = FAIL.
"""
import importlib.util
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHECKER = os.path.join(HERE, "gpu_passthrough_check.py")

BDF = "0000:07:00.0"
BDF_AUDIO = "0000:07:00.1"

FAIL = []


def check(cond, label):
    print(("  ✅ " if cond else "  ❌ ") + label)
    if not cond:
        FAIL.append(label)


def _w(p, content=None):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    if content is not None:
        with open(p, "w") as f:
            f.write(content)
    return p


def _sym(p, target):
    os.makedirs(os.path.dirname(p), exist_ok=True)
    try:
        os.symlink(target, p)
    except FileExistsError:
        os.remove(p)
        os.symlink(target, p)
    return p


def build_tree(root, *, acs="", unsafe="N", flr="flr,bus", extra_devices=None,
               driver=None):
    """Construye un sysfs/proc sintético. `driver` = None (sin driver) o str (p.ej. 'vfio-pci')."""
    sysfs = os.path.join(root, "sys")
    proc = os.path.join(root, "proc")

    # IOMMU presente
    os.makedirs(os.path.join(sysfs, "class", "iommu", "ivhd0"), exist_ok=True)

    devs = [BDF] + (extra_devices or [])
    for bdf in devs:
        base = os.path.join(sysfs, "bus", "pci", "devices", bdf)
        cls = "0x030000" if bdf == BDF else "0x040300"  # VGA o audio
        _w(os.path.join(base, "class"), cls)
        _w(os.path.join(base, "vendor"), "0x1002")
        _w(os.path.join(base, "device"), "0x15e7")
        _sym(os.path.join(base, "iommu_group"), "../../../../kernel/iommu_groups/14")
        _w(os.path.join(base, "reset_method"), flr)
        if driver is not None:
            _sym(os.path.join(base, "driver"), "../../../../bus/pci/drivers/" + driver)

    # grupo IOMMU 14 con los dispositivos
    grp = os.path.join(sysfs, "kernel", "iommu_groups", "14", "devices")
    os.makedirs(grp, exist_ok=True)
    for bdf in devs:
        with open(os.path.join(grp, bdf), "w"):
            pass

    # allow_unsafe_interrupts
    if unsafe is not None:
        _w(os.path.join(sysfs, "module", "vfio_iommu_type1", "parameters",
                        "allow_unsafe_interrupts"), unsafe)

    # proc
    _w(os.path.join(proc, "cmdline"), "BOOT_IMAGE=/vmlinuz amd_iommu=on iommu=pt ro quiet " + acs)
    _w(os.path.join(proc, "sys", "kernel", "random", "boot_id"), "test-boot-id-0001")

    return sysfs, proc


def load(sysfs, proc):
    os.environ["HCMA_SYSFS"] = sysfs
    os.environ["HCMA_PROC"] = proc
    spec = importlib.util.spec_from_file_location("gpu_check_t", CHECKER)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def scenario(root, **kw):
    return build_tree(root, **kw)


print("== test_gpu_passthrough_check (sysfs sintético) ==")

# ---- caso PASS ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci")
m = load(sysfs, proc)

check(m.check_iommu()["pass"] is True, "iommu_present: IOMMU presente pasa")
g = m.check_group_isolation(BDF)
check(g["pass"] is True, "group_isolation: grupo GPU+audio limpio pasa")
check(g["group"] == "14", "group_isolation: id de grupo 14")
check(any(d["bdf"] == BDF and d["vendor"] == "0x1002" and d["device"] == "0x15e7"
          for d in g["devices"]), "group_isolation: vendor/device fijados en evidencia")
v = m.check_vfio_binding(BDF)
check(v["pass"] is True, "vfio_binding: vfio-pci pasa")
check(m.check_acs_override()["pass"] is True, "acs_override: ausente pasa")
check(m.check_unsafe_interrupts()["pass"] is True, "unsafe_interrupts: N pasa")
check(m.check_flr(BDF)["pass"] is True, "flr: reset_method con flr pasa")
check(m.boot_id() == "test-boot-id-0001", "boot_id: capturado")
# interrupt_remapping via inyección de _sh (subprocess real no toca /sys)
m._sh = lambda argv: "DMAR-IR: Enabled IRQ remapping" if argv and argv[0] == "dmesg" else ""
check(m.check_interrupt_remapping()["pass"] is True, "interrupt_remapping: dmesg con remapping pasa")
shutil.rmtree(root, ignore_errors=True)

# ---- FAIL: IOMMU ausente ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci")
shutil.rmtree(os.path.join(sysfs, "class", "iommu"), ignore_errors=True)
m = load(sysfs, proc)
check(m.check_iommu()["pass"] is False, "iommu_present: sin IOMMU falla")
shutil.rmtree(root, ignore_errors=True)

# ---- FAIL: bridge en el grupo ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci")
# agrego un bridge PCI (0x060400) al grupo
_bd = "0000:00:01.0"
base = os.path.join(sysfs, "bus", "pci", "devices", _bd)
_w(os.path.join(base, "class"), "0x060400")
_w(os.path.join(base, "vendor"), "0x1022")
_w(os.path.join(base, "device"), "0x1450")
_sym(os.path.join(base, "iommu_group"), "14")
with open(os.path.join(sysfs, "kernel", "iommu_groups", "14", "devices", _bd), "w"):
    pass
m = load(sysfs, proc)
check(m.check_group_isolation(BDF)["pass"] is False, "group_isolation: bridge en grupo falla")
shutil.rmtree(root, ignore_errors=True)

# ---- FAIL: driver del host (amdgpu) ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="amdgpu")
m = load(sysfs, proc)
check(m.check_vfio_binding(BDF)["pass"] is False, "vfio_binding: driver amdgpu del host falla")
shutil.rmtree(root, ignore_errors=True)

# ---- FAIL: acs_override ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci", acs="pcie_acs_override=downstream")
m = load(sysfs, proc)
check(m.check_acs_override()["pass"] is False, "acs_override: presente falla")
shutil.rmtree(root, ignore_errors=True)

# ---- FAIL: unsafe_interrupts = Y ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci", unsafe="Y")
m = load(sysfs, proc)
check(m.check_unsafe_interrupts()["pass"] is False, "unsafe_interrupts: Y falla")
shutil.rmtree(root, ignore_errors=True)

# ---- FAIL: sin FLR ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci", flr="bus")
m = load(sysfs, proc)
check(m.check_flr(BDF)["pass"] is False, "flr: reset_method sin flr falla")
shutil.rmtree(root, ignore_errors=True)

# ---- interrupt_remapping ausente ----
root = tempfile.mkdtemp(prefix="gpu_chk_")
sysfs, proc = build_tree(root, driver="vfio-pci")
m = load(sysfs, proc)
m._sh = lambda argv: ""
check(m.check_interrupt_remapping()["pass"] is False, "interrupt_remapping: sin remapping falla")
shutil.rmtree(root, ignore_errors=True)

print(f"\nRESULT: {len(FAIL)} FAIL")
sys.exit(1 if FAIL else 0)
