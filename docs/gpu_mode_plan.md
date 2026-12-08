# Plan: modo GPU elegible + VM Cloud Hypervisor

> Estado al 2026-12-07. Plan de implementación, **no** estado implementado. Lo que ya existe está
> marcado como tal; todo lo demás es trabajo pendiente.

## 0. Punto de partida (verificado en el repo y en el host)

### Lo que existe

| Pieza | Archivo | Estado |
|---|---|---|
| Checker de aislamiento VFIO (4 chequeos: IOMMU, grupo limpio, `vfio-pci`, interrupt remapping) | `architecture/firecracker/gpu_passthrough_check.py` | ✅ mergeado en `main` |
| Firma de la evidencia (dominio `gpu_mode`, clave propia, `/etc/hcma/gpu_mode.{json,sig,pub}`) | `architecture/firecracker/gpu_mode_sign.py` | ✅ mergeado |
| Paso opt-in en el deploy (`HCMA_GPU_MODE=1` → firmar + verificar, fail-closed) | `architecture/firecracker/deploy.sh` paso 7 | ✅ mergeado |
| Dominio de firma `gpu_mode` | `architecture/scripts/asymmetric_signature.py` | ✅ mergeado |
| Gateway distingue proveedor local (`local_llm.enabled`, loopback, sin API key) | `architecture/dashboard/llm_gateway.py` + `llm_config.py` | ✅ |

### Lo que NO existe

- **Cloud Hypervisor**: ni binario, ni launcher, ni unidad systemd, ni config. El único VMM es
  Firecracker (`launch.py` → `firecracker --config-file`).
- **Kernel guest con PCI**: `build_vmlinux.sh` compila sin módulos y `config.json` bootea con
  `pci=off`. VFIO exige PCI + `virtio-pci` en el guest y un driver de GPU.
- **Rootfs con stack de GPU**: `build_rootfs_firecracker.sh` es Debian minbase + python3 + busybox.
  Sin driver, sin firmware, sin runtime de inferencia.
- **Forwarder vsock → loopback para el LLM local**: `LLM_LOCAL.md` lo describe como "opción B,
  más trabajo"; no está construido. Sin esto el gateway no llega al modelo dentro de la VM ni en CPU.
- **Re-verificación al arrancar**: la evidencia se firma en el deploy, pero `launch.py` no la
  comprueba al lanzar la VM. Un reboot puede cambiar grupos/drivers y la evidencia queda obsoleta.
- **px-motor para otro VMM**: la política pinea `exe=firecracker`, cgroup
  `system.slice/hcma-firecracker.service`, UID `hcma-firecracker`.

### El host de desarrollo

- IOMMU AMD presente (`ivhd0`, 21 grupos). GPU: **AMD Barcelo `1002:15e7`, integrada (APU)**, grupo
  14 limpio, driver del host `amdgpu`, `reset_method=bus` (sin FLR). `cmdline` sin `amd_iommu=on`
  ni `iommu=pt`.
- **Consecuencia**: el passthrough de una iGPU es impráctico (memoria compartida con la CPU, sin FLR,
  el host pierde la pantalla). **En este host se puede validar Cloud Hypervisor + vsock + px-motor
  sin GPU, pero la validación end-to-end de GPU necesita una GPU discreta con FLR** (o bare-metal
  con IOMMU; las VMs de proveedores cloud no exponen VFIO).

## 1. Definición de "elegible"

Un modo GPU es elegible cuando **todo** esto se cumple, con test:

1. Cloud Hypervisor arranca el guest HCMA con la misma frontera que Firecracker: rootfs read-only,
   **sin red**, vsock al monitor, UID no-root, px-motor pinea el sujeto, `BindsTo` al monitor y al
   detector.
2. La VM GPU **no arranca** sin evidencia de aislamiento **firmada y fresca** (mismo `boot_id`,
   mismo grupo, mismos bindings). La fuente de verdad de qué dispositivo se pasa es la evidencia
   firmada, no una variable de entorno.
3. Dentro del guest, el runtime de inferencia ve la GPU y el gateway llega a él por loopback sin que
   la VM tenga interfaz de red.
4. El host no tiene driver sobre la GPU (`vfio-pci`), y la base de confianza nueva (IOMMU, firmware
   de GPU, reset) está declarada en `threat_model.md` y en la tabla de modos del README.

## 2. Fases

Las fases 1 y 2 son independientes (conjuntos de archivos disjuntos) y pueden hacerse en paralelo.
La fase 3 depende de ambas **y de hardware**. La fase 4 se intercala.

### Fase 1 — Cloud Hypervisor sin GPU (paridad con Firecracker)

Objetivo: `HCMA_VMM=cloud-hypervisor` pasa el mismo health check que Firecracker. **Validable en el
host de desarrollo** (no requiere GPU).

| # | Tarea | Archivos | Criterio |
|---|---|---|---|
| 1.1 | Perfil de kernel `ch`: `CONFIG_PCI`, `VIRTIO_PCI` (mantener MMIO), quitar `pci=off` del boot arg. Mismo SHA-256 pineado. | `build_vmlinux.sh` (`--profile firecracker\|ch`), `config.json` | vmlinux `ch` bootea en CH con consola serial |
| 1.2 | Launcher con abstracción de VMM: `HCMA_VMM=firecracker\|cloud-hypervisor`. CH: `--kernel --disk path=…,readonly=on --cpus boot=N --memory size=M --vsock cid=3,socket=/run/hcma/vsock.sock --serial tty --console off`, **sin `--net`**. | `launch.py` → `launch_vmm.py` (o `launch.py` con backend) | `test_launch_vmm.py`: arma argv correcto, rechaza `--net`, no ejecuta |
| 1.3 ✅ | Verificar convención vsock de CH: **confirmado** — usa `<socket>_<port>` + `socket_type=stream` por default, idéntico a Firecracker (docs/vsock.md de CH; el monitor escucha AF_UNIX/SOCK_STREAM). Sin cambio. | — | verificado (sin shim) |
| 1.4 | Unidad systemd `hcma-cloud-hypervisor.service` con el **mismo hardening** que la de Firecracker (`PrivateNetwork`, `RestrictAddressFamilies=AF_UNIX`, `CapabilityBoundingSet=` vacío, `ProtectSystem=strict`, `Restart=no`, `BindsTo` monitor + px-motor). Verificar que `MemoryDenyWriteExecute=yes` no rompe CH. | `hcma-cloud-hypervisor.service`, `deploy.sh` | `systemctl start` OK; health check verde |
| 1.5 | px-motor parametrizado por VMM: `PXMOTOR_EXE=cloud-hypervisor`, `PXMOTOR_CGROUP=system.slice/hcma-cloud-hypervisor.service`; `BindsTo` de `hcma-px-motor.service` apuntando a la unidad activa (drop-in o template). | `px-motor/deploy.sh`, `generate_policy.py`, `hcma-px-motor.service` | ESCAPE_EXEC sintético en el sujeto CH se detecta y mata |
| 1.6 | `hcma-ctl vm-set` y health check conscientes de CH (resize por regeneración de config; `ch-remote resize` opcional). | `setup/hcma-health-check.sh`, `hcma-ctl` | `vm-set` no rompe CH |
| 1.7 ✅ | Harness de boot de CH (`hcma-vm-boot-ch.sh`): bootea CH con kernel 'ch' + rootfs y verifica por serial que el guest llega a guest_init. **Verificado**: boot de CH v55 exitoso (guest_init → agent supervisor). | `architecture/vm/hcma-vm-boot-ch.sh` | `sudo sh hcma-vm-boot-ch.sh` = exit 0 |
| 1.8 ✅ | Attest + CHANGELOG. | `MANIFEST.sha256`, `CHANGELOG.md` | `hcma_attest.py --check` ✅ |

**Esfuerzo**: 2–4 días. **Riesgo principal**: convención vsock de CH (1.3).

### Fase 2 — Gate de evidencia endurecido

Objetivo: cerrar los huecos del checker actual y mover la verificación al **arranque**, no solo
al deploy. **Validable en el host de desarrollo** (sysfs falso en tests).

| # | Tarea | Archivos | Criterio |
|---|---|---|---|
| 2.1 ✅ | Chequeos nuevos: (a) `pcie_acs_override` **ausente** en `/proc/cmdline`; (b) IOMMU activo (firmware); (c) `vfio_iommu_type1.allow_unsafe_interrupts=0`; (d) `reset_method` de la GPU incluye `flr` (sin FLR no hay reset limpio entre sesiones); (e) `vendor:device` de cada función del grupo fijados en la evidencia; (f) `boot_id` (`/proc/sys/kernel/random/boot_id`) en la evidencia. | `gpu_passthrough_check.py` | 7 chequeos booleanos + `boot_id` + `vendor/device` fijados |
| 2.2 ✅ | Re-verificación en el launcher: en modo GPU (`HCMA_GPU_MODE=1`), `launch_vmm.py` corre `gpu_mode_sign.py verificar --fresh` y compara boot_id/grupo/dispositivos/bindings contra el JSON firmado. Cualquier diferencia → no arranca (fail-closed). | `launch_vmm.py`, `gpu_mode_sign.py` (`verificar --fresh`) | test: evidencia obsoleta (boot_id) → rechazo |
| 2.3 ✅ | Tests unitarios del checker con árbol sysfs sintético (tmpdir + rutas inyectables): caso pass y un caso fail por chequeo. Tests del firmante: forjada, ausente, `ok=false`, `boot_id` distinto. | `test_gpu_passthrough_check.py`, `test_gpu_mode_sign.py` | 25 casos verdes (17 checker + 8 firmante) |
| 2.4 ✅ | `hcma-ctl gpu-status`: muestra evidencia, verifica, indica si está fresca. | `hcma-ctl` | salida legible + exit code |

**Esfuerzo**: 1–2 días.

### Fase 3 — Passthrough real (Cloud Hypervisor + VFIO)

Objetivo: inferencia GPU dentro del guest. **Requiere GPU discreta con FLR**; no validable en el
host de desarrollo.

| # | Tarea | Archivos | Criterio |
|---|---|---|---|
| 3.0 | **Decisión de stack guest** (antes de tocar código): AMD dGPU (`amdgpu` + firmware libre + Mesa/RADV o ROCm) vs NVIDIA (módulos open-kernel + userspace propietario). Recomendación v1: **llama.cpp con backend Vulkan** — funciona en ambos y evita el userspace completo de CUDA/ROCm (rootfs más chico). | — | decisión escrita en este doc |
| 3.1 | `gpu_host_prepare.sh` (root, idempotente, **solo con `HCMA_GPU_MODE=1`**): bind de `vfio-pci` por `ids=`, blacklist del driver host, cmdline (`amd_iommu=on iommu=pt` o Intel), initramfs. Imprime cambios y pide reboot; no reinicia solo. | `architecture/firecracker/gpu_host_prepare.sh` | tras reboot, checker `ok=true` |
| 3.2 | systemd para VFIO: `DeviceAllow=/dev/vfio/vfio rw` + `/dev/vfio/<grupo>` (grupo tomado de la evidencia), `SupplementaryGroups=vfio` (udev rule), `LimitMEMLOCK=infinity` (VFIO pinea **toda** la RAM del guest), `MemoryMax` ≥ RAM guest + overhead. Mantener `CapabilityBoundingSet=` vacío y `PrivateNetwork=yes`. | `hcma-cloud-hypervisor.service` (drop-in `gpu.conf`) | CH arranca con `--device` sin root |
| 3.3 | Launcher GPU: `--device path=/sys/bus/pci/devices/<bdf>/` por cada función del grupo, **leídos de la evidencia firmada**. `--memory` con `hugepages=on` opcional. | `launch_vmm.py` | BDF no puede inyectarse por env |
| 3.4 | Perfil de kernel `gpu`: habilitar `MODULES` (amdgpu built-in es inviable), `CONFIG_DRM`, `CONFIG_DRM_AMDGPU` o módulos NVIDIA, `CONFIG_FW_LOADER`. Firmware en `/lib/firmware`. | `build_vmlinux.sh --profile gpu` | `dmesg` del guest inicializa la GPU |
| 3.5 🚧 | Rootfs de inferencia: **llama-server + pesos como segundo disco read-only + arranque en guest_init** (CPU, sin driver de GPU) implementados y testeados; **pendiente** el driver userspace de GPU (Mesa Vulkan / ROCm / NVIDIA) y la verificación end-to-end con hardware/modelo. | `build_rootfs_firecracker.sh`, `build_llama_server.sh`, `build_weights_disk.sh`, `generate_config.py`, `guest_init`, `agent_supervisor.py` | `llama-server` responde en `127.0.0.1:8080` dentro del guest |
| 3.6 🚧 | **Forwarder vsock → loopback** en el host: escucha en `127.0.0.1:<port>` y reenvía por vsock al shim del guest. **Transport construido y testeado** (forwarder + shim + 17 tests verdes, sin sudo); **pendiente** la verificación end-to-end con VM corriendo + llama-server (requiere sudo + modelo). Es prerrequisito **también para el LLM local en CPU**. | `architecture/scripts/llm_vsock_forward.py`, `architecture/scripts/llm_vsock_shim.py`, `hcma-llm-vsock-forward.service`, `agent_supervisor.py`, `build_rootfs_firecracker.sh` | gateway `local` responde con la VM sin `--net` |
| 3.7 | Validación en hardware: tokens/s GPU > CPU; host sin driver sobre la GPU; px-motor sigue pineando; evidencia fresca; reset limpio entre reinicios de la VM (sin estado residual en VRAM: documentar o scrub). | — | checklist firmada en `evidence/` |

**Esfuerzo**: 5–10 días, dominado por el stack de GPU del guest y el debugging en hardware.

### Fase 4 — Integridad, amenazas y documentación

| # | Tarea | Archivos |
|---|---|---|
| 4.1 | `threat_model.md`: nueva base de confianza (IOMMU, firmware de GPU no medible, DMA residual/VRAM entre sesiones, pérdida de display si hay una sola GPU, ATS/P2P). "Escape exige bug del hipervisor" → "bug del hipervisor **o** de IOMMU/VFIO/firmware de GPU". | `docs/threat_model.md` |
| 4.2 | `refinement.md`: invariante nuevo "la VM GPU nunca arranca sin evidencia firmada fresca" → código (`launch_vmm.py`) → test (2.2). | `docs/refinement.md` |
| 4.3 | Opcional: el invariante 4.2 en la capa de política Lean (`policy_gpu_start ⇒ evidence_valid ∧ evidence.boot_id = current`). | `spec/lean/` |
| 4.4 | README: la fila `gpu` de "Deployment modes" pasa de "Cloud Hypervisor + VFIO" a **"gate only"** hasta que 3.7 esté firmado en hardware real; recién entonces "integrado". | `README.md` |
| 4.5 | CHANGELOG + attest. | `CHANGELOG.md`, `MANIFEST.sha256` |

**Esfuerzo**: 1–2 días.

## 3. Orden recomendado

1. **Ahora (sin hardware)**: Fase 2 completa + Fase 1 completa, en paralelo. Incluir 3.6 (forwarder
   vsock) en Fase 1 porque desbloquea el LLM local en CPU hoy, y la GPU después.
2. **Cuando haya GPU discreta**: Fase 3.
3. **Fase 4** en cada merge (threat model y README no deben prometer más de lo validado).

## 4. Riesgos y decisiones abiertas

| Riesgo / decisión | Impacto | Mitigación |
|---|---|---|
| Host de desarrollo con iGPU (Barcelo, sin FLR) | Fase 3 no validable localmente | Conseguir dGPU o bare-metal con IOMMU; Fases 1–2 avanzan igual |
| ~~Convención vsock de Cloud Hypervisor ≠ Firecracker~~ (descartado: 1.3 verificó que es idéntica) | — | resuelto |
| VFIO pinea toda la RAM del guest | `MemoryHigh` deja de ser backpressure; `MemoryMax` debe cubrir todo | Drop-in `gpu.conf` con límites recalculados; documentar |
| Rootfs crece de ~512 MB a varios GB | build lento, disco | pesos en disco aparte (ya previsto); driver mínimo (Vulkan) |
| Driver de GPU en el guest = superficie nueva dentro de la frontera | un bug del driver no escapa (sigue en ring −1), pero el guest es más complejo | declararlo; el agente sigue como UID 101 |
| Estado residual en VRAM entre sesiones | fuga entre sesiones de agente | exigir FLR (2.1d); evaluar scrub al arrancar |
| `MemoryDenyWriteExecute=yes` con CH | CH podría no arrancar | verificar en 1.4; si rompe, documentar la relajación |
| Stack AMD vs NVIDIA (3.0) | define rootfs, kernel y licencias | decidir antes de 3.4; Vulkan como común denominador |

## 5. Qué NO está en este plan

- Soporte de iGPU / APU.
- Multi-GPU o GPU compartida entre varias VMs (una GPU = una VM).
- SR-IOV / vGPU (requiere hardware y licencias específicas).
- Medición de firmware de GPU (no hay mecanismo portable; se declara como base de confianza).
