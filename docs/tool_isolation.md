# Tool isolation — per-tool microVM (aislar herramientas del host)

**Objetivo:** reducir la superficie de ataque dejando al LLM con lo mínimo. Hoy las herramientas
(`lean`, `kicad-cli`, `ngspice`, `blockMesh`, `calculator`) se ejecutan como **subprocesos en el
host** (`connectors.py`, `lean_verifier.py`, `lean_spec_audit.py`, `simulator.py`, `agent_task.py`,
`calculator.py`). Un bug en KiCad/ngspice/Lean corre con el privilegio del monitor, no confinado.

**Status (actualizado 2026-12-15):** para **Lean** el aislamiento ya está cableado y es el camino
**preferido** (fail-closed): `lean_connector` auto-selecciona microVM → gVisor(runsc) → bwrap, y
rechaza (`SANDBOX_UNAVAILABLE`) si no hay ningún sandbox. **openfoam, kicad y ngspice** corren en
bwrap (`run_sandboxed`, fail-closed). **fitz/pymupdf (2026-12-18):** todas las rutas de fitz sobre
PDFs externos corren en bwrap vía `fitz_worker.py` (fail-closed, RLIMIT): text-layer (`parse_pdf`,
`_text_from_pdf`, `_fallback_pdf`, `extract_lines`) + render (`detect_pages`/`render_pages`/`render_math`
en `_vision`/`extract_pdf_formulas`) + `render_svg` (`glyph_atlas`). `schematic_svg.svg_to_pdf` sigue
in-process con input acotado (SVG mínimo). **Pendiente:** rotación de imágenes por CVE.

---

## 1. Estado actual y gap

| Pieza | Ya existe | Referencia |
|---|---|---|
| microVM Firecracker | ✅ (para el *agente*) | `architecture/firecracker/` (`config.json`, `launch.py`, `guest_init`, `vmlinux`, `rootfs.ext4`) |
| transporte vsock | ✅ | `agent_vsock.py`, `llm_vsock_forward.py`, `hcma-firecracker` (CID=2:5000 → `/run/hcma/vsock.sock_5000`) |
| framing estricto | ✅ | `monitor_ipc.py` (uint32 BE + JSON, 1 MiB, close on invalid) |
| ciclo de vida de tool | ✅ (instalación/cableado) | `tool_lifecycle.py` (solicitada→aprobada→instalada→cableada, aprobación humana) |
| catálogo de tools | ✅ | `capabilities.py::TOOLS` (lean, kicad, ngspice, graphviz, moldex3d, openfoam) |
| vigilante de escape | ✅ (para el agente) | `px-motor` (eBPF) + `auditd.rules` + `audit_observer.py` + `kernel_observer.py` |

**Gap (cerrado para Lean, openfoam, kicad y ngspice):** la microVM del *agente* es una
VM persistente (`guest_cid=3`). Para herramientas existe `tool_supervisor.py` (VM efímera por tarea,
cableado a `lean_connector`, fail-closed) y `sandbox.py` (bwrap genérico, usado por openfoam, kicad
y ngspice, fail-closed). No queda ninguna herramienta sin aislamiento de proceso.

**Lo que ya cubre `tool_vsock.py` (contrato, no transporte):**
- esquema `tool_task` / `tool_result` con validación fail-closed (tarea_id uuid4 hex, herramienta ∈
  `capabilities.TOOLS`, imagen `sha256:<64hex>` pineada, timeout acotado, payloads JSON-safe con
  tope, `log_resumen` acotado).
- `TaskLedger`: máquina de estados una-sola-respuesta por tarea (segunda respuesta / huérfana =
  ALERTA, no retry).
- validador específico por-tool (ej. `lean`: `teoremas` + `sorry`).

**Lo que aún NO cubre:** rotación de imágenes por CVE y señales de escape específicas de tool.
(Lean cubre microVM; openfoam/kicad/ngspice cubren bwrap.)

---

## 2. Máquina de estados del ciclo de vida de una VM de herramienta

```
                ┌────────────────────────────────────────────────────────────────┐
creada ──► vm_arrancando ──► vm_lista ──► ejecutando ──► resultado_ok ─┐
   │            │                │            │            │          │
   │            │                │            │  ┌─ error ─┘          │
   │            │                │            └──┼─ timeout            │  todo converge en
   │            │                │               └─ vm_crash          │  vm_destruida ──► registrada
   │            └─ (boot timeout) ┘                                    │
   └────────────────────────────────────────────────────────────────────┘
```

Transiciones (el supervisor es el **único** que muta el estado; el guest solo manda UN
`tool_result`):

| Estado | Evento | Acción del supervisor | Registro |
|---|---|---|---|
| `creada` | se recibió `tool_task` válido | elegir imagen (hash), generar config con `guest_cid` único, arrancar Firecracker | `tarea_id, imagen, guest_cid, ts` |
| `vm_arrancando` | VM no responde vsock en `boot_timeout` | **matar VM**, cerrar como `vm_crash` | `motivo=arranque_fallido` |
| `vm_lista` | guest conectó al vsock (prueba de canal) | enviar la entrada; armar timeout de ejecución | — |
| `ejecutando` | llegó UN `tool_result` válido y matchea `tarea_id` | validar contra el esquema de la tool, cerrar `resultado_ok`/`error`, **matar VM** | `estado, artefacto_hash, ts` |
| `ejecutando` | expiró `timeout_ms` sin `tool_result` | **matar VM**, cerrar `timeout` | `motivo=timeout` |
| `ejecutando` | el guest manda un **segundo** mensaje | **matar VM**, cerrar `vm_crash`, **ALERTA** (no retry) | `motivo=segunda_respuesta` |
| `ejecutando` | el guest manda `tool_result` con `tarea_id` desconocido | rechazar, **matar VM**, **ALERTA** | `motivo=resultado_huerfano` |
| `ejecutando` | el guest muere a mitad de un `tool_result` (frame incompleto/fragmentado) | `monitor_ipc` levanta `FrameError` (longitud-prefijo, EOF/short-read) → **matar VM**, cerrar `vm_crash`/`timeout` | `motivo=frame_incompleto` |
| `cualquiera` | px-motor/auditd detecta escape | **SIGKILL a esa VM específica**, cerrar `vm_crash`, **ALERTA** | `motivo=escape` |
| `cualquiera` | el supervisor cae / no responde | fail-closed: no arrancar VMs nuevas (ver §4) | — |

Invariante: **la VM se destruye SIEMPRE** (éxito, error, timeout, crash). `TaskLedger` ya modela
`creada→en_curso→cerrada` y el rechazo de doble respuesta / huérfana; el supervisor agrega los
estados de arranque (`vm_arrancando`/`vm_lista`) que hoy `TaskLedger` colapsa en `en_curso`.

**Frame incompleto vs. resultado huérfano (decisión):** con el framing longitud-prefijo de
`monitor_ipc`, un `tool_result` que se corta a la mitad **nunca pasa el parseo** (`receive_frame`
levanta `FrameError` en EOF/short-read). Eso es un **fallo de transporte** → `vm_crash`/`timeout`,
**no** un "resultado huérfano" (que exige un frame **completo y válido** con `tarea_id` desconocida).
El fragmento se descarta al cerrar la sesión, sin alerta de doble-mensaje.

**Dueño que sobrevive a la VM (barrido de huérfanos):** el supervisor escribe `tarea_id` + `guest_cid`
en un **ledger durable** (disco, no solo memoria) ANTES de arrancar la VM, y lo marca `registrada`
al destruirla. Al arrancar (o al recuperar de un crash/OOM/reinicio del host), lista las VMs
Firecracker vivas (API socket `/run/hcma-firecracker/api.sock`), las compara contra el ledger y
**mata toda VM sin tarea `activa` correspondiente**. Así el invariante no depende de que el proceso
del supervisor sobreviva a la VM — el ledger es el dueño.

**Cierre por timeout vs crash:** para el ledger es lo mismo (`cerrada` con `estado=error`); para la
telemetría se distinguen (`motivo`). El punto que hay que fijar en código: `timeout` es "el guest
estaba vivo pero no terminó"; `vm_crash` es "la VM murió o el guest se comportó fuera de contrato".
Ambos terminan en `vm_destruida` + log.

---

## 3. Pinneo y rotación de imágenes por herramienta

- **Dónde vive el hash:** hoy `capabilities.TOOLS` no tiene hash de imagen. Se agrega un manifiesto
  `tool_images.json` (o una extensión de `capabilities.TOOLS`) que por tool guarda
  `{imagen: sha256:<64hex>, version, build_script}`. Se firma con el mismo mecanismo de atestación
  (`hcma_attest.py` o un dominio propio) — **nunca `latest`**.
- **Quién actualiza:** el humano, reutilizando la máquina de estados de `tool_lifecycle.py` (una
  rotación de imagen es análoga a `aprobada_instalacion → instalada`, con hash del build registrado).
  El agente **nunca** elige ni actualiza una imagen.
- **Tareas en vuelo al rotar:** cada `tool_task` lleva el `imagen` (hash) **en el mensaje**, así la
  tarea queda **atada a una imagen específica**. Regla: una tarea en vuelo termina con la imagen con
  la que arrancó; las tareas nuevas usan la nueva. Si la rotación es por **CVE**, el supervisor
  serializa: se **matan las tareas en vuelo** de esa tool y se bloquean las nuevas hasta que el hash
  nuevo esté firmado (fail-closed).
- **Paralelismo:** dos tareas de la **misma** tool con el **mismo** snapshot base pueden correr en
  paralelo **solo si** el rootfs es read-only (lo es) y la salida va a un disco separado por tarea
  (§5 de la propuesta de Claude). Si la tool necesita estado mutable compartido (casi ninguna acá),
  se serializa.
- **Registro de imágenes (futuro, no ahora):** para UNA herramienta no hace falta. Cuando haya una
  segunda (KiCad/ngspice) y más de una máquina/CI construyendo o consumiendo, aparece la necesidad
  real: un lugar donde cada `.ext4` pineado se guarda **por hash** (`sha256:...`) y el supervisor lo
  descarga una vez en vez de rebuildear. Coherente con lo que ya usa el proyecto: un bucket de
  objetos S3-compatible (o assets de un release de GitHub) direccionado por hash, **sin** registry
  OCI (no se versionan capas, solo imágenes completas inmutables). El manifiesto firmado (§3) apunta
  a ese objeto descargable; **el cliente recalcula el `sha256` al bajar y lo compara con el del
  manifiesto firmado antes de usarlo** (nunca confiar en el nombre/URL, solo en el hash). Caché de
  build local hoy (`build_rootfs_lean.sh`, **opt-in** `HCMA_BUILD_CACHE=1` y verificada contra
  `HCMA_LEAN_TOOLCHAIN_SHA256`) resuelve la iteración rápida sin este registro.

---

## 4. Escape / px-motor durante una tarea de herramienta

La VM de herramienta es **también** una microVM Firecracker **sin red**, así que **el mismo camino
de señal** que el agente aplica: `auditd` + `px-motor` + `audit_observer.py` → `kernel_observer.py`
→ `incident_lifecycle.register` + bloqueo. **Pero el perfil de comportamiento es distinto por
tool**, y eso hay que modelarlo como política, no como hardcode:

| Señal | Agente (hoy) | Lean | KiCad / ngspice / openfoam |
|---|---|---|---|
| red (connect/socket/sendto) | escape | **escape (nunca toca red)** | **escape (nunca toca red)** |
| escritura de archivos grandes | sospechoso | sospechoso (solo `tool_result` chico) | **normal** (Gerber/netlist/resultados) |
| salida a disco fuera del dir de salida | escape | escape | escape |

Regla: **red siempre es escape para toda tool** (no hay excepción). La escritura de artefactos va
a un **disco de salida separado** por tarea, y lo que se considere "normal" se acota por el esquema
de esa tool (ej. KiCad puede escribir `<MAX_ARTEFACTO_BYTES>` en su dir de salida; Lean no escribe
nada). El vigilante mata la VM específica (SIGKILL al proceso Firecracker de ese `guest_cid`) y
**no** espera el timeout. Fail-closed: si px-motor/audit-watcher deja de responder, el supervisor
**no arranca VMs nuevas**.

---

## 5. Re-cableado de `connectors.py` (Lean microVM · openfoam/kicad bwrap · ngspice pendiente)

**Divergencia corregida (2026-12-14):** el borrador de esta sección proponía un switch **opt-in**
(`HCMA_TOOL_ISOLATION=vm`). El código real **no usa flag**: `lean_connector` (`lean_verifier.py`)
**auto-selecciona** el aislamiento más fuerte disponible. No hay que setear nada para activarlo.

Dispatch real (`lean_verifier.py::lean_connector`):

```python
# 1. microVM Firecracker (PREFERIDO) — core-Lean, sin Mathlib.
if not mathlib and _microvm_available():
    return _lean_connector_microvm(...)

# 2. fallback a sandbox: gVisor(runsc) si hay; si no, bwrap.
runsc_ok = lean_runsc_available()
bwrap_ok = lean_sandbox_available()
if not runsc_ok and not bwrap_ok:
    return _res(SANDBOX_UNAVAILABLE, "no hay sandbox ... fail-closed")
```

Cadena: **microVM → gVisor(runsc) → bwrap → rechazo**. Nunca `subprocess` desnudo.

**Salvedad (root):** `_microvm_available()` exige `os.geteuid() == 0` + binario `firecracker` +
`/var/lib/hcma-firecracker/{vmlinux,rootfs-lean.ext4}`. En producción lo invoca el monitor (root);
en dev (no-root) siempre cae a bwrap. El boundary de hardware solo está activo como root: diseño
razonable, pero conviene que sea visible en el log (ver "auditabilidad").

**Auditabilidad:** `tool_result.observables.sandbox` ya registra el nivel usado en cada corrida
(`"firecracker"`, `"runsc"` o `"bwrap"`). En fallos, el `estado`/`detalle` identifica el camino
(p. ej. `SANDBOX_UNAVAILABLE` o "microVM no completó"), aunque sin el campo `sandbox` explícito.

**Salvedad (pin de versión, resuelto 2026-12-14):** el camino bwrap/host antes NO verificaba en
runtime que la versión de `lean` resuelta coincidiera con la pineada (`v4.36.0`): asumía que
`~/.elan` del host estaba en el estado correcto. Un `elan update`/`elan default` que moviera el
default (p. ej. a v4.37.0) rompía la garantía sin tocar el repo, con síntoma "incompatible header"
confuso. **Ya resuelto**: `lean_connector` ejecuta `check_version(LEAN_VERSION, [binary, "--version"])`
fail-closed ("versión esperada X, resuelta Y") en el camino host; la microVM sigue cubierta por
`LEAN_IMAGE_SHA256`. openfoam usa `check_tree_hash` y kicad `check_version` (pins en
`capabilities.TOOLS`).

**Estado de cableado (2026-12-15):** ngspice, openfoam y kicad ya corren en bwrap (`run_sandboxed`,
fail-closed). **Nota ngspice:** todas las rutas de producción pasan por `_correr_raw` (AC:
`rc_cutoff_frequency`/`resonancia_lc`; TRAN: `thd_tanque_resonante`; y `cross_check.py` que usa
`_correr_raw` directo) o por `parsear_netlist` (conector), ambas en bwrap con env mínimo + `ro_bind`
del árbol `.deps/ngspice`. `version_ngspice` es solo `--version` host-side (benigno, análogo a
`check_version`). **Nota kicad:** verificado solo `sch export pdf` (la única operación del conector;
`pcbnew`/3D/GL NO es parte de él — si se agrega, requiere su propio probe). **microVM/gVisor queda
como reserva futura**, condicionada a una operación real que necesite GL/hardware, no como trabajo
pendiente genérico.

---

## Decisión de alcance (primera tool: `lean`)

`lean` es la candidata porque su salida ya está modelada (teoremas + `sorry`/`admit` en
`lean_verifier.py` / `lean_spec_audit.py`) y no necesita escritura de artefactos grandes. El primer
hito es: **una tarea de Lean corre dentro de una VM efímera, manda UN `tool_result` por vsock, el
supervisor valida y destruye la VM**. Eso valida de punta a punta los puntos 2–4 antes de generalizar
a ngspice/KiCad.

**Matiz de validación de salida (Lean):** `lean` sale **exit 0** aunque la prueba use `sorry`/`admit`
(placeholder válido, solo warning). Por eso el guest reporta `sorries` como METADATO aparte; el
**host** (verificador) es quien rechaza una prueba con `sorries=True`. "Lean compiló" ≠ "la prueba
es real". Ver `tool_guest.py::_run_lean`.

**Build + prueba manual (orden antes del supervisor):**
1. `sudo sh architecture/firecracker/build_rootfs_lean.sh` — rootfs mínima con `lean`/`elan`
   **pineados** (`HCMA_LEAN_VERSION`, default `v4.36.0` = `spec/lean/lean-toolchain`), `tool_guest.py`
   + `monitor_ipc.py`, e `/init` (`tool_guest_init`) que monta pseudo-fs, corre el guest one-shot y
   apaga. Sin shell interactiva, sin red.

   **Prueba de reproducibilidad (la que más info da, antes de firmar):** construir DOS veces con
   caché y UNA por red, y comparar el `sha256` de los `.ext4`. Si no coinciden, hay que entender por
   qué (timestamps, `SOURCE_DATE_EPOCH`, orden de archivos) antes de pinear el hash. El script ya
   exporta `SOURCE_DATE_EPOCH` (default epoch) y la caché verifica el **árbol completo** del
   toolchain (`HCMA_LEAN_TOOLCHAIN_SHA256`), no solo el binario `elan`.

   **Camino autoritativo (pin):** el `LEAN_IMAGE_SHA256` firmado y desplegado se genera SIEMPRE por
   el camino de **red** (sin `HCMA_BUILD_CACHE`). El cache (`HCMA_BUILD_CACHE=1`) es solo conveniencia
   de desarrollo local para iterar más rápido: produce un `.ext4` **content-equivalente pero no
   bit-idéntico** (mtimes del toolchain del host + `env`/`tmp`), así que NO debe usarse para generar
   el artefacto que se firma y despliega. No es un hueco de seguridad: la garantía real es que el
   `.ext4` desplegado coincide con el pin, y esa se genera y verifica por red.
2. Arrancar a mano: copiar `rootfs-lean.ext4` a `/var/lib/hcma-firecracker/`, crear el dir del
   api-sock (`sudo mkdir -p /run/hcma-firecracker`, que en producción lo crea el unit), arrancar
   Firecracker con `config-lean.json` (`guest_cid=4`, **256 MiB**, vsock base
   `/run/hcma/vsock-tool.sock`), y correr `sudo python3 tool_listener.py [archivo.lean]` (one-shot:
   manda UN `tool_task`, recibe e imprime el `tool_result` crudo). Capturar los 3 tiempos del serial
   console (`init start` / `connected` / `done`). **Requiere `/dev/kvm`** (host, no CI).
3. Recién ahí, el supervisor (con los tiempos reales de arranque ya medidos, no estimados).

## Residual (honestidad)

- La microVM eleva la barrera a "requiere un bug de KVM/Firecracker", **no** a "imposible" (mismo
  statement que `firecracker/README.md` §Honesty).
- `tool_vsock.py` es el **contrato**, no el aislamiento; el aislamiento real lo da
  `tool_supervisor.py` (arranca la VM efímera). Para Lean ya está cableado (fail-closed); openfoam/
  kicad siguen corriendo en el host vía `subprocess.run`.
- La rotación por CVE y el kill de tareas en vuelo están **diseñados pero no implementados**.
- El perfil por-tool del vigilante (§4) es diseño; hay que implementarlo como política verificable.

## Aprendizajes de este ciclo (build + atestación)

- **Inflado del manifest por build-artifact**: un build fallido que deja `rootfs-lean/` (rootfs de
  Debian con cientos de `.py`/`.sh`) infló la atestación de 558 → 1181 archivos al correr `--sign` a
  ciegas. Se corrigió agregando `rootfs-lean` a `EXCLUDED_DIRS` (`hcma_attest.py`) + `norecursedirs`
  (`pyproject.toml`), y un **warning no bloqueante** en `generate()` cuando el conteo cambia
  >50 archivos o >10% (alerta temprana ante un árbol colado, no corrección a mano).
  **Matiz del umbral:** `max(50, prev // 10)` es **relativo**; si el conteo base crece de orden de
  magnitud (miles de archivos), el 10% crece en absolutos y un build-artifact que cuela cientos de
  archivos podría no disparar el warning. Mejor que solo anotarlo: un **tope absoluto** (ej. Δ > 200
  archivos, pase lo que pase) o una **lista de rutas permitidas** para `_scan()`. Queda como mejora
  pendiente.
- **chroot sin `/proc`**: `elan` (Rust) falla `no /proc/self/exe available` sin `/proc` montado. El
  build monta `proc`/`sys`/`dev` + `resolv.conf` con `trap` de limpieza, y `umount -l` (lazy) como
  fallback si queda un proceso colgado con fd abierto (no dejar montajes fantasma).
- **API socket**: la convención es `/run/hcma-firecracker/` (default de `launch.py`/`launch_vmm.py`,
  creado por `RuntimeDirectory` del unit). El test manual debe `mkdir -p` ese dir (mismo path,
  distinto filename `api-lean.sock`); no hay conflicto agent-vs-Lean hardcodeado.
