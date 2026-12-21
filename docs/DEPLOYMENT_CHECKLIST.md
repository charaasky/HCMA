# HCMA — Deployment checklist (host)

Pasos de una sola vez para dejar un host en producción con las defensas **realmente activas**.
El instalador ya automatiza la mayor parte (`hcma-install.sh`, `hcma-setup.sh`, `firecracker/deploy.sh`,
`px-motor/deploy.sh`); este checklist consolida lo que **todavía es manual**: pasos de `root`,
claves fuera del store y configuración out-of-band. Corré los pasos en orden y verificá cada uno.

> Convención: `<DASH_USER>` es el usuario interactivo (no `root`) que elegís para el dashboard. Los
> usuarios `hcma-signer` / `hcma-agent` / `hcma-monitor` / `hcma-proxy` son de SISTEMA y no se eligen.

---

## 0. Prerrequisitos de hardware/kernel (los tests hacen SKIP si faltan)

| Dependencia | Para qué | Verificación |
|---|---|---|
| KVM (`/dev/kvm`) | Firecracker / Cloud Hypervisor | `ls -l /dev/kvm` |
| eBPF (`bpftool`, `libbpf`, `clang`) | px-motor (detector de escape) | `bpftool version` |
| `ngspice` | conector de simulación | `.deps/ngspice/usr/bin/ngspice -v` |
| `openfoam` | conector CFD (smoke test) | `.deps/openfoam/usr/bin/blockMesh -help` |
| `pymupdf` (`fitz`) | ingestión de PDF/OCR | `python3 -c "import fitz"` |

Sin estos, los tests end-to-end hacen **SKIP** (advertencia, no fallo), pero la función no se
ejercita. Instalá los que vayas a usar.

---

## 1. Frontera de UID (signer / agent / monitor) + pin de la pública

```sh
sudo sh architecture/scripts/setup_users.sh --apply
```

Hace: crea `hcma-signer`/`hcma-agent`/`hcma-monitor`, genera el par del esquema activo (default
`mldsa44`) en `/var/lib/hcma-signer/`, y fija el trust anchor `/etc/hcma/publica.pin`.

Verificación (fail-closed, si no da `Permission denied` la frontera está ROTA):

```sh
sudo -u hcma-agent cat /var/lib/hcma-signer/humano_ed25519.key   # -> Permission denied
sudo grep -R 'hcma-agent' /etc/sudoers /etc/sudoers.d || echo "OK (sin sudo agent->signer)"
```

---

## 2. Usuario del dashboard + instalación principal

```sh
export HCMA_DASH_USER=<tu-usuario>   # NUNCA root
sudo sh architecture/hcma-install.sh
sudo sh architecture/setup/hcma-setup.sh
```

Hace: instala los `.service`, genera `/etc/sudoers.d/hcma-dashboard` (validado con `visudo -c`,
fail-closed), instala `hcma-ctl` y aplica nftables de egreso.

Verificación:

```sh
sudo visudo -c                                   # debe pasar
systemctl status hcma-monitor hcma-dashboard      # activos, sin fallar
```

---

## 3. sudoers del MONITOR (quórum para detener detección) — **automatizado**

El grant que deja al monitor (y solo a él) detener los servicios de detección vía
`hcma-ctl stop` tras alcanzar quórum. Ya lo instala `hcma-setup.sh` (validado con `visudo -c`,
fail-closed: si el config queda inválido, se retira el archivo y el install aborta).

Verificación:

```sh
sudo visudo -c                                   # debe pasar
sudo cat /etc/sudoers.d/hcma-monitor             # grant solo a hcma-monitor
```

---

## 4. Clave del denylist (HMAC de los tombstones) — **automatizado**

Sin clave, el bloqueo de re-aprendizaje usa una HMAC **auto-persistida** en
`~/.config/hcma/denylist.key` (0600, research mode); en full mode, `hcma-setup.sh` la genera
idempotentemente (`/etc/hcma/denylist.key`, 0600 `hcma-monitor`) y la expone al monitor vía drop-in
`hcma-monitor.service.d/denylist.conf` (`HCMA_DENYLIST_KEY_FILE`). Si el store ya tiene tombstones
y no hay clave disponible, el monitor **falla cerrado** al abrir (no arranca).

Verificación:

```sh
sudo cat /etc/hcma/denylist.key                  # 64 chars hex
sudo cat /etc/systemd/system/hcma-monitor.service.d/denylist.conf
sudo systemctl daemon-reload && sudo systemctl restart hcma-monitor
systemctl is-active hcma-monitor                 # active
```

---

## 5. Home del operador para el watcher gVisor — **manual (si el watcher corre como root)**

`gvisor_monitoring.HOST_HOME` protege el home del operador en la blacklist de paths sensibles. Sin
`HCMA_HOST_HOME`, el watcher (que corre como `root`) usaría `/root` y NO protegería el home real.

En la unidad del watcher (`kernel_observer` / gvisor), agregá:

```ini
Environment=HCMA_HOST_HOME=/home/<DASH_USER>
```

Verificación (debe aparecer el home real, no `/root`):

```sh
python3 -c "import os; print(os.environ.get('HCMA_HOST_HOME') or os.path.expanduser('~'))"
```

---

## 6. Fingerprint de atestación (out-of-band) — **manual**

El `MANIFEST.sha256.sig` se verifica contra un fingerprint que debe venir de **fuera** del repo
(tag firmado / release note / keyserver), no del README (que un atacante puede reescribir).

```sh
python3 hcma_attest.py --check --require-signature --pin <fingerprint-64-hex>
# exit 0 = firma válida + pin coincide · exit 3 = firma ausente/inválida o pin mismatch
```

En CI/GitHub Actions: setear la variable/secret `HCMA_ATTEST_PUB_FP` (el paso de gate falla si está vacía).

---

## 7. Verificación end-to-end

```sh
python3 -m pytest -q          # suite core (los e2e de hardware SKIPean sin /dev/kvm)
python3 architecture/firecracker/test_firecracker_end_to_end.py   # solo con /dev/kvm + rootfs
python3 architecture/scripts/test_governed_service_stop.py        # quórum -> hcma-ctl stop
```

---

## Qué queda documentado como límite (no es un paso de instalación)

- **CORTE de cadenas viejas**: los shingles/hashes históricos permanecen en `facts_log` hasta un
  checkpoint firmado (CORTE); migrarlos exige ese corte.
- **CSP `style-src 'unsafe-inline'`**: `script-src 'unsafe-inline'` ya se eliminó (#178, 49 handlers inline); solo queda `style-src` por los atributos `style=""` residuales del frontend (refactor de CSS pendiente).
- **Borrado de blobs**: best-effort (SSD/CoW/journaling no garantizan irrecuperabilidad).
- **Firma del ancla**: por checkpoint periódico, no por cada entrada.
- **Cambio de esquema de firma (`mldsa44` ↔ `ed25519`)**: invalida claves/firmas persistidas (migración aparte).
