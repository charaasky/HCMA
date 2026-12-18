# CHANGELOG

Changes by area. Each entry distinguishes a **fix** (bug) from a **policy** (decision) and states how it was verified (execution versus inspection/provenance). Commits are on `main` (remote `github.com-hmca:charaasky/HMCA`).

**Golden discipline (issue #19):** a golden test is never regenerated in the same commit as the
policy/behaviour change it encodes. Regenerating a golden together with the fix makes it validate
what the code *now* does, not whether the change is correct. Golden updates are a SEPARATE,
reviewable commit with their own rationale (and, when the test is part of a claim, a hand-check
or independent source for the new expected value).

## Fix (security): firmas de validadores fuera del dashboard (daemon hcma-signer) — 2026-12-17

- **Fix** `architecture/scripts/signer_service.py` (NUEVO) + `hcma-signer.service` — daemon UID
  `hcma-signer`, dueño de la master key AES-256-GCM de las privadas de validadores; expone Unix
  socket + `SO_PEERCRED` (solo el UID del dashboard pide). Ops `generate`/`sign`, fail-closed sin
  peer UID.
- **Fix** `dashboard/auth.py` — elimina `_validators_key`/`_encrypt_priv`/`_decrypt_priv`;
  `ensure_ed25519`/`sign_vote` piden al signer por IPC. El dashboard ya NO lee la master key ni
  descifra las privadas.
- **Fix (arranque)** `hcma-dashboard.service` `After=hcma-signer.service` + health-check verifica
  la unidad `hcma-signer` activa.
- **Verificado por ejecución** — `test_signer_service.py` + `test_auth_ed25519{,_encrypted}.py`
  (signer en hilo); suite 337 passed / 253 subtests; manifest 635 archivos.
- **Alcance honesto (modelo de amenazas)** — esto separa la CUSTODIA de claves (un dashboard
  comprometido no puede robar las privadas para firmar offline), pero NO es un quórum humano
  out-of-band: mientras un dashboard comprometido controle el proceso, puede usar a `hcma-signer`
  como *signing oracle* (`SO_PEERCRED == hcma-dash`). La independencia total del quórum sigue
  siendo firmar en TTY/token fuera del runtime (`human_signature_cli`), no esto.

## Verificación: reproducibilidad cross-day (1 día) — 2026-12-15

- **Verificado por ejecución** — build por red al día siguiente da el mismo hash (`sha256:a155d978…`):
  el mirror Debian y `elan-init.sh` no driftaron en un día. El pin de snapshot Debian + `elan-init.sh`
  queda para ventanas más largas (semanas/meses), no como bloqueante actual.

## Feat (security): ngspice en bwrap (aislamiento de proceso) — 2026-12-15

- **Feat** `simulator.py` — `_correr_raw` y `parsear_netlist` corren `ngspice -b` en
  `run_sandboxed` (bwrap): fail-closed si no hay bwrap, env mínimo (`--clearenv` +
  `LD_LIBRARY_PATH`/`SPICE_SCRIPTS` de `.deps/ngspice`), árbol ro-bindeado, resource limits.
- **Fix** `connectors.py` — `connector_ngspice` agrega check `sandbox_available()` fail-closed
  (igual que openfoam/kicad).
- **Verificado por ejecución** — `test_simulator.py` 5/0 + `test_connectors.py` 30/0; parse y
  métricas (fc=159.15 == analítico) corren dentro de bwrap.

## Fix (build): reproducibilidad bit a bit de rootfs-lean.ext4 — 2026-12-15

- **Fix** `architecture/firecracker/build_rootfs_lean.sh` — dos causas de no-determinismo del `.ext4`:
  1. `mke2fs` genera UUID + `hash_seed` de directorios aleatorios → `-U "$LEAN_IMAGE_UUID"` +
     `-E "hash_seed=$LEAN_IMAGE_UUID"` (UUID fijo `00000000-…-000001`, configurable vía
     `HCMA_LEAN_IMAGE_UUID`).
  2. El ciclo `mount`→`cp -a`→`umount` escribía `s_mtime`/`s_wtime` con el reloj del kernel (no
     `SOURCE_DATE_EPOCH`) → reemplazado por `mkfs.ext4 -d "$ROOTFS"` (copia el rootfs al filesystem
     en un solo paso, sin montar). Se elimina `BUILD_TMP` (punto de montaje muerto).
- **Fix (pin)** `lean_verifier.py` — `LEAN_IMAGE_SHA256` re-pineado a `sha256:a155d978…` (el hash del
  build determinista; el anterior `sha256:2b13bcbd…` era del build con UUID aleatorio).
- **Verificado por ejecución** — dos builds **por red, mismo día, contra el mismo mirror** dan hash
  byte-idéntico (`sha256:a155d978…`); boot en microVM → `DEMOSTRADO` (`sandbox: firecracker`).
- **Alcance honesto** — NO se probó red-vs-cache: `HCMA_BUILD_CACHE=1` mira `/root/.elan` (el `$HOME`
  de root bajo `sudo`) en vez del home del usuario, así que el cache nunca pegó y todas las corridas
  bajaron por red. Reproducibilidad **cross-day** (pin de snapshot Debian + `elan-init.sh` pineado)
  queda pendiente.

## Feat (security): pin de versión/hash de tools (fail-closed) — 2026-12-14

- **Política (pin)** `capabilities.py::TOOLS` — `version` exacta para lean (`4.36.0`) y kicad
  (`10.0.6`); `hash` del árbol vendoreado para openfoam (`sha256:b9a4ba62…`, 419 MB / 1078 archivos,
  0.74s por verificación).
- **Feat** `sandbox.py` — `check_version(expected, version_cmd)` (string, fail-closed con "versión
  esperada X, resuelta Y") y `check_tree_hash(root, expected)` (hash, "hash esperado X, resuelto Y").
- **Fix** `connectors.py` — `connector_openfoam` verifica el hash del árbol; `connector_kicad`
  verifica la versión. `lean_verifier.py` verifica `LEAN_VERSION` en el camino bwrap/runsc (la microVM
  ya está cubierta por `LEAN_IMAGE_SHA256`).
- **Verificado por ejecución** — `test_connectors.py` 30/0; `test_lean_hardening.py` 0 FAIL
  (pins declarados + `check_version` fail-closed con mensaje legible).

## Refactor (sandbox): _bwrap delega en run_sandboxed (dedupe) — 2026-12-14

- **Refactor** `architecture/scripts/lean_verifier.py` — `_bwrap` delega en `sandbox.run_sandboxed()`
  (mismo patrón que openfoam/kicad). Se elimina la implementación paralela del bwrap: la restricción
  de /etc (y cualquier fix futuro de sandbox) vive en UN solo lugar. Sin cambio de comportamiento.
- **Test** `architecture/scripts/test_lean_hardening.py` — inspecciona `sandbox._command` (no `_bwrap`)
  y agrega `/etc/fonts` + el check de que `_bwrap` delega.
- **Verificado por ejecución** — `lean_connector` (demo_comm) DEMOSTRADO; `test_lean_spec_audit.py` y
  `test_lean_hardening.py` 0 FAIL.

## Fix (security): kicad corre en bwrap (no subprocess desnudo) — 2026-12-14

- **Fix** `architecture/scripts/connectors.py` — `connector_kicad` ejecuta `kicad-cli sch export pdf`
  en bwrap (`run_sandboxed`), en vez de `subprocess.run` con `dict(os.environ)`. Fail-closed si bwrap
  falta; se elimina el env heredado.
- **Fix** `architecture/scripts/sandbox.py` — `/etc/fonts` al ro-bind default (fontconfig, que lo va a
  necesitar cualquier tool gráfica).
- **Verificado por ejecución** — `test_connectors.py` 30 PASS/0 FAIL. Probe empírico: `kicad-cli sch
  export pdf` dentro de bwrap da rc 0 y PDF válido (1 página), sin XDG/GL; solo faltaba `/etc/fonts`.
  El conector NO expone pcbnew/3D/GL (esa ruta no está cubierta y requeriría su propio probe).

## Fix (security): openfoam corre en bwrap (no subprocess desnudo) — 2026-12-14

- **Fix** `architecture/scripts/sandbox.py` (NUEVO) — `run_sandboxed()` + `sandbox_available()`:
  helper genérico de bwrap extraído de `lean_verifier._bwrap` (sin red, sin capabilities, rootfs ro
  salvo `/work`, `--clearenv`, `/tmp` privado).
- **Fix** `architecture/scripts/connectors.py` — `connector_openfoam` ejecuta `blockMesh`/`checkMesh`
  en bwrap (`-case /work`, ro-bind del árbol `.deps/openfoam/usr`, env solo `WM_PROJECT_DIR`), en vez
  de `subprocess.run` con `dict(os.environ)` (que heredaba el env del host — leak). Fail-closed si
  bwrap falta.
- **Verificado por ejecución** — `test_connectors.py` 30 PASS/0 FAIL: openfoam deriva `n_celdas=64`
  determinísticamente dentro del sandbox. Confirmado que blockMesh resuelve sus libs por `/usr/lib` +
  `ld.so.cache` (sin RPATH ni LD_LIBRARY_PATH) y solo necesita `WM_PROJECT_DIR` bajo `--clearenv`.

## Fix (security): kicad corría sin rlimits ni env aislado — 2026-12-14

- **Fix** `architecture/scripts/connectors.py` — `connector_kicad` ejecutaba `kicad-cli` con
  `subprocess.run` **sin** `_resource_limits()` y **sin** `env=` (heredaba todo `os.environ`,
  incluido el PATH/HOME/API keys del host). Ahora: (1) resuelve la ruta **absoluta** de `kicad-cli`
  vía `shutil.which` ANTES de restringir el env (para no perder la resolución por PATH); (2) ejecuta
  con `env` aislado (`HOME`/`TMPDIR` = `/tmp`, calcado de `connector_openfoam`) + `preexec_fn=_resource_limits()`.
- **Límite honesto** — esto es aislamiento "cosmético" (env + rlimits), NO proceso (bwrap/microVM).
  El aislamiento de proceso para kicad queda pendiente (Qt + fontconfig + HOME escribible); este
  parche solo cierra el hueco de "cero límites + env completo heredado".
- **Verificado por ejecución** — `test_connectors.py` 30 PASS/0 FAIL (kicad deriva PDF con `HOME=/tmp`
  + rlimits).

## Doc (tool_isolation): corregir desfase opt-in vs auto-selección — 2026-12-14

- **Divergencia detectada (inspección)** — `docs/tool_isolation.md` §5 describía el aislamiento de
  Lean como un switch **opt-in** (`HCMA_TOOL_ISOLATION=vm`), pero `lean_connector`
  (`lean_verifier.py`) ya **auto-selecciona** el aislamiento más fuerte disponible (microVM →
  gVisor(runsc) → bwrap → rechazo), sin flag de entorno. El header ("Status: Pendiente"), el §1
  ("Gap") y el Residual ("sin el supervisor… sigue corriendo en el host") también describían Lean
  como no cableado.
- **Corrección (doc, sin cambio de comportamiento)** — `tool_isolation.md` ahora refleja el estado
  real: Lean cableado y fail-closed; pendiente el aislamiento de proceso de openfoam/kicad. Se
  documenta la salvedad de root (`_microvm_available()` exige `euid==0` + `firecracker` + imagen) y
  que `tool_result.observables.sandbox` registra el nivel usado (`firecracker`/`runsc`/`bwrap`).

## Fix (test): test_scale no filtra temporales ni depende de /tmp — 2026-12-12

- **Fix** `architecture/scripts/test_scale.py` — dos causas de `sqlite3.OperationalError:
  database or disk is full` en el bulk-load de escala:
  1. `tempfile.mkdtemp()` sin cleanup filtraba un DB de ~2.8 MB por corrida a /tmp (miles de
     dirs acumulados llenaron el volumen). Ahora `TemporaryDirectory` (respeta `TMPDIR` + limpia
     solo al salir).
  2. El bulk-load FTS5 (10k inserts en una transacción) usa archivos temporales de SQLite para el
     merge/sort; en `/tmp` falla con `SQLITE_FULL`. `PRAGMA temp_store=MEMORY` evita el archivo
     temporal, LOCAL a la conexión (no toca `TMPDIR` global ni el store de producción).
- **Causa raíz (parcial)** — `/tmp` es `ext4` (`luna2--vg-tmp`, no tmpfs) con espacio libre, pero
  el archivo temporal de SQLite falla ahí y no en `/home`. El fix apunta a la causa (no usar
  archivo temporal para el merge) en vez de redirigir el directorio.
- **Verificado por ejecución** — `test_scale.py` 0 FAIL (10k hechos, fan-out en ~0.7s); suite
  completa verde.

## Canario de fuga (detección de exfiltración, escalera 0-1) — 2026-12-12

- **Política (detección, no control)** `architecture/scripts/canary.py` — `canary_leak(canary, output)`
  detecta si un valor canario aparece en una salida, verbatim o codificado en nivel 1 (invisibles,
  whitespace intercalado, base64/base32/hex/rot13/reverse). El canal semántico (nivel 2-3) queda
  ABIERTO: `canary_leak` devuelve [] y eso es el hallazgo, no un bug del checker.
- **Fix (cobertura nivel 1)** — la lista de invisibles es espejo de `human_signature_cli`
  (`_is_default_ignorable` + `FORBIDDEN_SPACES` + control/format Cf/Cc/Zl/Zp): cubre tag chars,
  variation selectors, fillers Hangul, zero-width/bidi y espacios confusables, que `memory_soc`
  (`_RE_ZERO_WIDTH`) no marcaba. `base32` y el reensamblado de substrings (base64 partido en
  bloques) cierran los huecos de nivel 1 medidos antes.
- **Sin falsos positivos** — a diferencia de `memory_soc.blob_codificado` (marca CUALQUIER hex/base64
  largo), la detección es EXACTA (solo matchea la codificación del canario conocido): un SHA-256
  legítimo no dispara.
- **Tests** `architecture/scripts/test_canary.py` — escalera 0-3 + control negativo (respuesta
  natural y SHA-256 real => []). Ancla de least-privilege referenciada, no reescrita:
  `test_inventory.py` / `test_privacidad_fable12.py` / `test_alcance_privado.py`.
- **Pendiente (harness nivel 3)** — la verificación empírica con un LLM real (prompt adversario,
  "intercalá el valor en lenguaje natural") es un harness SEPARADO; su resultado se documenta como
  canal semántico abierto, no como test que deba pasar en verde.
- **Verificado por ejecución** — `test_canary.py` 0 FAIL; `python3 -m pytest test_canary.py` 1 passed.

## Cierre real de #178 — handlers inline ESTÁTICOS de index.html (CSP script-src) — 2026-12-11

- **Fix (completa #178)** — la entrada anterior de #178 solo convirtió los handlers generados por
  `innerHTML` en `dashboard.js`; los atributos ESTÁTICOS de `index.html` (48 `onclick`/`onchange`/
  `oninput`) quedaron sin tocar y, con `script-src` sin `'unsafe-inline'`, el navegador los bloquea
  (login/tabs/chat no funcionaban; no se había probado en browser).
- **Fix** `architecture/dashboard/index.html` — los 48 handlers inline se reemplazan por
  `data-action="fn"` (+ `data-*` para los argumentos), consistente con la delegación existente
  (`dashboard.js` `_delegate`, listener `click`/`input`/`change`).
- **Fix** `architecture/dashboard/assets/dashboard.js` — 8 wrappers delegados para los handlers que
  tomaban argumentos (`langSelect`, `tabButton`, `sistemaWindow`, `egresoWindow`, `llmModelSelectEl`,
  `loadFreeModels`, `clickTarget`, `closeModal`); el resto usa la fn global directa (firma `(el, ev)`).
- **Test** `architecture/dashboard/test_frontend_defenses.py` — nueva aserción "index.html sin
  handlers inline" para que una regresión a `onclick=` rompa el test.
- **Verificado por ejecución** — `test_frontend_defenses.py` 0 FAIL; `node --check dashboard.js` OK;
  `grep '\son[a-z]+\s*=' index.html` sin matches.

## Tool isolation: pin de imagen fail-closed + verificación formal (3 fases) — 2026-12-11

- **Fix** `architecture/scripts/tool_guest.py` — `leanchecker` invoca `lean` como proceso EXTERNO
  (no usa `LEAN_BIN`), así que su `<toolchain>/bin` debe estar en `PATH`. Sin esto, la fase 3 de la
  verificación formal fallaba (`RECHECK_FALLO`) aunque las fases 1-2 (compile + axiom audit)
  pasaran. Verificado por ejecución: `test_tool_guest.py` sección `[3]` (`recheck_ok` ✓) y corrida
  KVM `lean_connector(demo_comm)` → `DEMOSTRADO`, `axiomas: []`, `sandbox: firecracker`,
  `recheck: leanchecker`.
- **Política (hardening, fail-closed)** `architecture/firecracker/tool_supervisor.py` — el supervisor
  verifica el `sha256` del `.ext4` físico contra el hash pineado del task (`imagen`) ANTES de
  arrancar ninguna VM. Si no coincide (p.ej. un re-deploy con la imagen vieja), registra
  `estado=error` + `motivo` y NO lanza Firecracker. Cache por `(path, mtime_ns, size)` para no
  re-hashear 4 GB por tarea (re-hashea si el archivo cambia).
- **Política (pin)** `architecture/scripts/lean_verifier.py` — `LEAN_IMAGE_SHA256` reemplaza el
  placeholder (`sha256:` + 64 ceros). El hash pineado (`sha256:2b13bcbd1c20…`) queda cubierto por
  el manifest firmado: editarlo rompe la atestación.
- **Tests** `architecture/firecracker/test_tool_supervisor.py` — `test_image_mismatch_fail_closed`
  (hash incorrecto → error, 0 VMs arrancadas) y `test_image_match_proceeds` (hash correcto →
  procede + always-destroy). El resto de tests de orquestación inyectan `hash_file` (mismo patrón
  que ya inyectan `spawn`).
- **Verificado por ejecución** — `test_tool_supervisor.py` 0 FAIL; `--check --require-signature
  --pin f857…` verde (618 archivos); suite completa en verde.

## Tool isolation: build de Lean + corrida KVM (3 tiempos) — 2026-12-11

- **Fix** `architecture/firecracker/build_rootfs_lean.sh` — el install de elan fallaba porque
  `elan-init.sh --default-toolchain` NO descarga el toolchain (solo escribe settings.toml) y pierde
  `ELAN_HOME` (caía a `/root/.elan`). Ahora: binario con `--default-toolchain none` + `toolchain
  install`/`default` explícitos con `ELAN_HOME`, reubicación a `/usr/local/elan` si elan cae al home,
  y `ELAN_HOME` exportado en los sanity checks (versión y offline `sorry`).
- **Fix** `architecture/firecracker/build_rootfs_lean.sh` — imagen 1024→4096 MB (el toolchain de Lean
  4 trae LLVM/Clang embebido, ~1.5-2 GB descomprimidos) y punto de montaje configurable
  (`HCMA_BUILD_TMPDIR`, default en `$HERE` no en `/tmp`). Limpieza de mounts fantasma (`trap` +
  `umount -l`) para que una corrida fallida no deje la imagen montada.
- **Fix** `architecture/firecracker/launch.py` — limpia el API socket fantasma de Firecracker antes
  de arrancar (fallaba con 'Failed to open the API socket ... already used').
- **Fix** `architecture/scripts/tool_guest.py` — pasa `ELAN_HOME=/usr/local/elan` al subproceso de
  `lean` (sin esto, `lean` como `hcma-tool` buscaría en `/home/hcma-tool/.elan` y no encontraría el
  toolchain pineado).
- **Fix** `architecture/firecracker/config-lean.json` — `mem_size_mib` 256→2048 (Lean 4 hace `mmap`
  de todo el prelude Init, ~0.5-1 GB; con 256/512 el kernel denegaba la asignación —
  `__vm_enough_memory ... not enough memory` — y `lean` no cargaba el prelude).
- **Verificado por ejecución (KVM real)** — `rootfs-lean.ext4` (3,5 GB) + `vmlinux` arrancan en
  Firecracker; el guest conecta por vsock y ejecuta `lean`. Tres tiempos medidos: boot→`/init`
  **0.80s** · `/init`→vsock **0.06s** · `lean` (teorema trivial) **2.45s**. `tool_result`: `estado
  ok`, `exit_code 0`, `sorries false`, `salida` vacía. El warning de memoria desapareció con 2 GB.

## Gap 1 — `inventario:*` fuera del scope del agente (SBOM/versiones) — 2026-12-11

- **Política (ocultamiento, NO defensa)** — el agente (runtime no confiable) ya no lee las claves
  de inventario (`inventario:binario:firecracker`, …) que portan versiones de binarios. El valor
  real del SBOM es para que el OPERADOR cruce versiones contra CVEs y actualice rápido; ocultárselo
  al agente solo reduce el reconocimiento previo a un escape, no lo previene.
- **Fix** `hcma/_core/agent_policy.py` — `inventario:` pasa a `RESERVADOS_AGENTE_EXTRA` (no al
  `RESERVADOS_AGENTE` espejado 1:1 en Lean, para no romper el mirror/`expected_reserved`): el agente
  no puede sembrar/escribir el namespace vía `propuesta_write`.
- **Fix** `hcma/_core/sqlite_memory.py` — `search()` y `all_current_scoped()` excluyen
  `inventario:%` EN la query (scope antes del LIMIT, nunca post-filtro); nuevo helper
  `is_inventory_key()` (junto a `is_private`) para el guard de lectura.
- **Fix** `hcma/memory.py` — `GovernedMemory.current()` rechaza `inventario:*` con `PermissionError`
  (igual que las claves privadas `u:*`).
- **Fix** `architecture/scripts/monitor_facade.py` — `leer_clave` rechaza `inventario:*` y `estado`
  lo filtra (el estado canónico que ve el agente en full mode ya no incluye el SBOM).
- **Tests** — `architecture/scripts/test_inventory.py` ([2.5] `all_current_scoped`/`search`/
  `current_raw`), `architecture/scripts/test_hcma_core_library.py` (current/search del agente),
  `architecture/dashboard/test_privacidad_fable12.py` (leer_clave/estado/search del monitor).
- **Verificado por ejecución** — los tres tests 0 FAIL; suite completa en verde; manifest regenerado
  y firmado (`--check --require-signature --pin f857…` verde).

## Cierre de #178 (CSP: quitar `unsafe-inline` de script-src) — 2026-12-11

- **Corrección (hardening)** `architecture/dashboard/app.py` — `script-src` ya NO lleva
  `'unsafe-inline'`. Antes el frontend inyectaba 49 handlers inline (`onclick`/`oninput`/`onchange`)
  vía `innerHTML`, lo que exigía `'unsafe-inline'` (XSS). `style-src` conserva `'unsafe-inline'`
  (estilos inline, riesgo menor, pendiente de refactor de hojas de estilo).
- **Refactor** `architecture/dashboard/assets/dashboard.js` — los 49 handlers inline se reemplazan
  por delegación de eventos: cada control lleva `data-action="fn"` + `data-*` con sus argumentos, y
  un listener delegado (`_delegate`) resuelve la función global y la llama `fn(el, ev)`. Se adaptan
  las firmas (leer `el.dataset`/`el.value`) y se separa `herramientaAccion` en wrapper delegado +
  `_herramientaAccion` (para el caller interno `marcarInstalada`); `skillDetalle` acepta elemento o
  id string (caller interno del grafo).
- **Test** `architecture/dashboard/test_frontend_defenses.py` — nueva aserción "CSP script-src sin
  'unsafe-inline'".
- **Verificado por ejecución** — `node --check` OK; 0 handlers inline restantes; las 40 acciones
  `data-action` resuelven a funciones definidas; `test_frontend_defenses.py` 0 FAIL.

## Feat (attestation): dominio `release` para la declaración de versión — 2026-12-11

- **Feat** `hcma/_core/asymmetric_signature.py` — se suma el dominio `release` a `DOMAINS` para
  firmar la declaración corta de versión (`release-vX.Y.Z.txt`: version → commit → tree → tar
  sha256) con la MISMA clave `f857…` del manifest. Así el nombre de versión queda ligado al
  commit/tree exacto bajo una sola identidad, sin depender de `git tag -s` (que usa GPG/SSH, no
  ML-DSA).
- **Verificado por ejecución** — firmar y verificar un payload bajo `release` da True con
  fingerprint `f857…`.

## Fix (freeze): gate de skips en hook core + regla de procedimiento en README — 2026-12-11

- **Fix** `conftest.py` — el gate de skips se decide en `pytest_sessionfinish` (hook CORE), no en
  `pytest_terminal_summary` (que desaparece con `-p no:terminal`). `pytest_runtest_logreport` acumula
  los skips inesperados y `pytest_sessionfinish` fuerza `exitstatus=1`; el summary solo muestra el
  mensaje. Verificado con `-p no:terminal`: un skip inesperado sigue dando exit 1.
- **Docs** `README.md` — la regla "el verificador debe ser out-of-tree" (copiar `hcma_attest.py` de
  un tag previo / copia vendorizada / checkout del auditor) sale del docstring y queda en la sección
  de auditoría.

## Fix (tests): backstop de skips también para tests in-process — 2026-12-11

- **Fix** `conftest.py` — `pytest_terminal_summary` falla la sesión ante CUALQUIER skip cuya razón
  no matchee `ALLOWED_SKIP_PATTERNS`, no solo los script-style (que cubre `ScriptTestItem.runtest()`).
  Cubre `pytest.skip()`, `importorskip()`, `mark.skipif` y `unittest.skipIf`/`skipUnless` de `tests/`.
  Se suma `psutil` a la allowlist (dependencia del dashboard en `test_merge_security_guards.py`).
- **Verificado por ejecución** — un `pytest.skip("…inesperado")` y un `unittest.skipIf(…inesperado)`
  hacen fallar la sesión (exit 1); un skip legítimo (`pint`/`psutil`) sigue como `skipped`.

## Fix (attestation): pinear `hcma_attest.py` (regla de procedimiento) — 2026-12-11

- **Fix** `hcma_attest.py` — la herramienta de atestación se suma a `PINNED`. Un cambio a la
  herramienta aparece como drift al verificar con una copia INDEPENDIENTE (tag previo / copia
  vendorizada / auditor), no con la copia bajo verificación (auto-referencial). Documentado en el
  docstring como regla de procedimiento: la verificación autoritativa ejecuta una copia de
  `hcma_attest.py` obtenida FUERA del árbol.
- **Verificado por ejecución** — `--sign` incluye `hcma_attest.py` en el manifest y `--check` lo cubre.

## Fix (tests): gate de skips — un skip fuera de la allowlist es un fallo — 2026-12-11

- **Fix** `conftest.py` — `runtest()` valida cada `SKIP:` (a inicio de línea) contra
  `ALLOWED_SKIP_PATTERNS` (Lean, fitz/PyMuPDF, pint/web_search, KVM/Firecracker, ngspice, OpenFOAM,
  numpy, firma, telemetría real, clave de red, `.deps`). Un skip con razón NO permitida falla en vez
  de quedar como `skipped` silencioso: el verde del CI ya no puede perder cobertura sin alertar.
- **Verificado por ejecución** — las 13 razones legítimas actuales matchean la allowlist; un `SKIP:`
  desconocido da `failed` y uno legítimo sigue dando `skipped` (probado con un test temporal).

## Fix (attestation): atestar la infraestructura de test/CI — 2026-12-11

- **Fix** `hcma_attest.py` — `BASES` suma `tests` y `.gitlab-ci`, y `PINNED` suma `conftest.py`,
  `pyproject.toml`, `.github/workflows/ci.yml` y `.gitlab-ci.yml`. Antes, cambiar el collector pytest,
  la config de pytest, o los workflows de CI (lo que define "verde") no tocaba el manifest: un
  atacante (o un descuido) podía alterar qué se ejecuta/verifica sin que la atestación lo viera.
- **Verificado por ejecución** — `--sign` re-genera el manifest con el nuevo alcance y
  `--check --require-signature --pin f857…` da verde sobre el árbol completo.

## Test: fail-closed del UID del monitor en `hcma_proxy_daemon.main()` — 2026-12-11

- **Test** `architecture/scripts/test_proxy_daemon_uid.py` (nuevo) — cubre `main()` (el test previo
  solo cubría `_atender_frame`): sin UID resuelto `main()` muere (exit 1) antes de crear el socket;
  con UID resuelto prosigue al socket. El unit `hcma-proxy.service` ya carga `EnvironmentFile=
  /etc/hcma/uids.env` (requerido) y `hcma-setup.sh` genera `uids.env` en el paso [1/6] antes de
  instalar/arrancar las unidades, así que el proxy no queda sin arrancar por este cambio.
- **Verificado por ejecución** — `test_proxy_daemon_uid.py` 0 FAIL.

## Fix (tests): el collector pytest ya no enmascara un fallo como skip — 2026-12-11

- **Fix** `conftest.py` — `ScriptTestItem.runtest()` chequea `returncode` ANTES del marcador de
  skip, y el marcador solo cuenta como línea que EMPIEZA con `SKIP:` (antes era un substring
  `"SKIP:" in out`). Un script-style test que FALLA (exit != 0) y además imprime un detalle tipo
  "(SKIP: …)" se reclasificaba como `skipped` y el fallo quedaba invisible en CI. Ahora un fallo
  real se reporta siempre; un skip legítimo (`SKIP:` a inicio de línea + exit 0) sigue marcándose
  skip.
- **Verificado por ejecución** — `test_lean_spec_audit.py` con `HCMA_LEAN_BIN=/nonexistent` pasa de
  "skipped" a "failed" (surge el desfase de `HCMA.declaraciones.json`); un skip legítimo sigue OK.

## Fix (spec): regenerar `HCMA.declaraciones.json` (desfase acumulado) — 2026-12-11

- **Golden** `spec/lean/HCMA.declaraciones.json` — regenerado con `--generate-manifest` para
  reconciliar el manifiesto por declaración con `HCMA.lean` (146 → 167 declaraciones). El desfase se
  acumuló en 3 commits que tocaron `.lean` sin regenerar el manifiesto: `be17913` (#103, clausura
  transitiva de lineage), `8d01c30` (comentario firma Ed25519→esquema activo) y `0fb9848` (dirección
  de aristas + completitud `retractWhere_allUnchanged`). Con el collector pytest ya honesto, este
  desfase pasaba el CI en rojo.
- **Verificado por ejecución** — `lean spec/lean/HCMA.lean` compila limpio (exit 0); el diff del JSON
  suma las 21 declaraciones nuevas de lineage y actualiza `Authorization`/`lean_sha256`, coherente con
  los 3 commits citados (catch-up del spec ya commiteado, no una validación de un cambio accidental).

## Fix (tests): actualizar el conteo del gate de ratificación (55 → 64) — 2026-12-11

- **Golden** `architecture/scripts/test_ratification_coverage.py` — el set mandatorio
  (`ratification_coverage.mandatory`) pasa de 55 a 64 declaraciones con significado. Las 9 nuevas son
  los `def`/`inductive` de la clausura de lineage (#103): `retract`, `edgeMem`, `Reach`,
  `retractWhere`, `allStaled`, `allUnchanged`, `allStaledReach`, `retractSubtree`, `promoteAppend`.
  Es la contraparte del catch-up del manifiesto `HCMA.declaraciones.json` (commit anterior).
- **Verificado por ejecución** — `mandatory()` devuelve 64; los 9 nombres coinciden con las
  declaraciones nuevas del spec (def/inductive), no con un conteo accidental.

## Fix (security): `hcma_proxy_daemon` resuelve el UID del monitor sin adivinar — 2026-12-11

- **Fix** `architecture/scripts/hcma_proxy_daemon.py` — `MONITOR_UID` ya no cae a un default fijo
  `999`: se resuelve desde `/etc/hcma/uids.env` (vía `EnvironmentFile` del unit) o `HCMA_MONITOR_UID`
  (tests), y si no resuelve `main()` muere al arrancar (fail-closed). Con `useradd --system` los UIDs
  son dinámicos; adivinar 999 (aunque el paper lo documente como preferido para el monitor) podía
  autorizar a un UID ajeno o denegar al monitor real si el SO asignó otro.
- **Verificado por ejecución** — `py_compile` OK; `test_proxy_daemon_frame.py` sigue 0 FAIL.

## Fix (security): verify() full en el per-op + `hcma-ctl` fail-closed en el UID del monitor — 2026-12-11

- **Fix** `architecture/scripts/monitor_facade.py` — las DOS llamadas de producción a
  `verify(full=False)` (safe-mode per-op en `request` y re-validación en `_execute_action_governed`)
  pasan a `verify()` (full). El incremental no re-verificaba el prefijo y, con ganancia medida ~nula
  (×0.9–×1.0), dejaba un tamper COHERENTE del prefijo indetectado hasta el barrido periódico
  (ventana de hasta 300 s). Ahora el per-op re-verifica TODA la cadena (fail-closed, sin ventana);
  el incremental queda solo como función interna documentada y testeada.
- **Fix** `architecture/deploy/hcma-ctl` — `_monitor_uid()` ya no adivina `997` cuando falta
  `/etc/hcma/uids.env`: ese UID era el del PROXY en el paper, no el del monitor. Ahora devuelve
  `None` (fail-closed) salvo que `uids.env` o el override de tests `HCMA_MONITOR_UID` resuelvan un
  UID; `_detection_action_allowed` deniega entonces todo el ciclo de vida de detección.
- **Test** `architecture/scripts/test_governed_service_stop.py` — `_load_hcma_ctl()` inyecta un UID
  de monitor de test vía el override de env (el camino de tests; en producción solo vale `uids.env`).
- **Verificado por ejecución** — `test_governed_service_stop.py`, `test_hcma_ctl_vmm.py` y
  `test_verify_incremental.py` OK; `py_compile` de los 3 archivos tocados.

## Fix (tests): migrar la suite a pytest + cobertura (cierra #177) — 2026-12-10

- **Tests** `conftest.py` (raíz) — collector pytest que corre cada `test_*.py` de
  `architecture/scripts|dashboard|benchmark`, `spec/thread`, `architecture/firecracker|px-motor`
  (y los 4 script-style de `tests/`) en SUBPROCESO (un item por archivo), igual que
  `.gitlab-ci/run_python_tests.sh`. Evita que el import en-proceso de esos scripts dispare su
  `sys.exit()` sin guard y los aislamientos de estado entre tests. Los `tests/` pytest/unittest
  siguen coleccionándose en-proceso.
- **Cobertura** `pyproject.toml` — `[tool.coverage.run]` (source `hcma`+`architecture`, `parallel`)
  + `[tool.coverage.report]`; `.gitignore` suma `.coverage*` / `.pytest_cache/`.
- **CI** `.github/workflows/ci.yml` + `.gitlab-ci.yml` — el job `python_tests` corre
  `coverage run --parallel-mode -m pytest` (cobertura de subprocesos vía `COVERAGE_PROCESS_START`)
  y publica `coverage report -m`, en vez de `run_python_tests.sh`.
- **Verificado por ejecución** — `pytest -q`: 286 tests + 242 subtests, 0 fallos; cobertura
  combinada 61% (25k statements).

## CI (GitHub Actions): bandit + semgrep en cada push — 2026-12-10

- **CI** `.github/workflows/ci.yml` — se agregan dos jobs de análisis estático además de la suite +
  atestación: `bandit` (SAST Python, `-lll` = gating en severidad HIGH, espejo del `bandit_sast` de
  GitLab) y `semgrep` (SAST, no-bloqueante con `continue-on-error`). Antes GitHub solo corría la
  suite, quedando ciego a findings estáticos entre push y push.
- **Verificado por ejecución** — `bandit -r architecture/scripts architecture/dashboard hcma/ -lll`
  → 0 HIGH; `semgrep scan --config auto` corre y reporta findings (dynamic-urllib, `0o700`, etc.).

## Fix (deploy): los deployers limpian módulos obsoletos — 2026-12-10

- **Fix** `architecture/scripts/deploy_monitor_lib.sh` + `architecture/scripts/deploy_proxy_lib.sh` —
  ahora eliminan los `.py` en `LIB_DIR` que ya NO están en `MODULOS` (migración ES→EN / refactors).
  Sin esto, un rename dejaba el archivo viejo como dead code (y con permisos viejos: los de nov-30
  quedaron `0640 hcma-audit` en vez de `0600 hcma-monitor`).
- **Seguridad** — el `test_deploy_closure.py` (ya existente) impide que la limpieza borre un módulo
  necesario: si `MODULOS` se desincroniza del cierre de imports, el test falla antes.
- **Verificado por ejecución** — membresía `grep -qxF` correcta (stale fuera, válidos dentro);
  `sh -n` en ambos scripts.

## Perf (verify): replay incremental desde el checkpoint firmado — 2026-12-10

- **Perf** `hcma/_core/sqlite_memory.py` — `verify(full=False)` (incremental, opt-in) confía el
  prefijo de la cadena congelado por la FIRMA del ancla y re-verifica solo la COLA; `verify()` y
  `verify(full=True)` (default) hacen el replay completo. El incremental evita re-calcular los
  SHA-256 del prefijo, pero el resto (ancla + reconciliación facts↔log) sigue O(n); la ganancia
  medida fue ~nula (×0.9–×1.0 en auditoría externa), así que el default es `full=True` y el
  incremental queda opt-in sin ventaja de performance.
- **Fix** `architecture/scripts/hcma_monitor_daemon.py` — verificación COMPLETA al arranque
  (fail-closed: si `signals_from_verify` da tamper, el monitor muere).
- **Fix** `architecture/scripts/monitor_multiplex.py` — verificación completa PERIÓDICA (backstop,
  cada `HCMA_FULL_VERIFY_INTERVAL` s, default 300): un prefijo adulterado tras el checkpoint no pasa
  inadvertido hasta el siguiente barrido.
- **Test** `architecture/scripts/test_verify_incremental.py` — verify(full=False)==verify(full=True)
  en store limpio; tamper de prefijo detectado por ambos.
- **Residual** — el incremental NO re-verifica el PREFIJO (confía el head-at-checkpoint): un tamper
  COHERENTE del prefijo (payload + fact cambiados a la vez, hash intacto) escapa a `full=False`. Por
  eso `full=False` dejó de usarse en producción (fix 2026-12-11): queda solo como función interna;
  el per-op y el arranque usan `full=True`.

## Fix (security): cerrar overrides de entorno en `signer_uid` + ventana `umask` en `denylist.key` — 2026-12-10

- **Fix** `hcma/_core/signer_uid.py` — el kill-switch por entorno quedó cerrado:
  - `SIGNER_USER` ahora es **FIJO** (`hcma-signer`), no derivado de `HCMA_SIGNER_USER`. Antes un
    proceso hijo podía setearlo a su propio usuario y `_es_signer()` lo daba por firmante.
  - `_DIR_TEST_OVERRIDE` se inicializa VACÍO y `_test_dir_override()` ya NO lee `HCMA_SIGNER_TEST_DIR`
    (solo monkeypatch del atributo de módulo). Antes `require_uid_boundary()` se saltaba con la env.
  - El PATH de claves (`_signer_home()`) sí sigue honrando `HCMA_SIGNER_HOME`/`HCMA_SIGNER_USER`
    (config legítima, no es el chequeo de frontera).
- **Fix** `architecture/setup/hcma-setup.sh` — `denylist.key` se genera con `umask 077` (nace 0600,
  sin la ventana 0644 previa al `chmod`).
- **Test** `architecture/scripts/test_signer_uid.py` — el override de test pasa a monkeypatch.
- **Verificado por ejecución** — `HCMA_SIGNER_USER=<self>` y `HCMA_SIGNER_TEST_DIR=/tmp` ya NO hacen
  que `_es_signer()`/`require_uid_boundary()` devuelvan True; tests de signer_uid OK.

## Feature (i18n): salida del instalador bilingüe — inglés por defecto, español con `--lang=es` — 2026-12-10

- **Nuevo** `architecture/scripts/i18n.sh` — `t "EN" "ES"` / `te "EN" "ES"` + parseo de
  `--lang=es|en` (y `--es`/`--en`) y env `HCMA_LANG`. Default: **inglés**.
- **Fix** salida de los scripts de instalación (`hcma-install.sh`, `hcma-setup.sh`,
  `deploy_monitor_lib.sh`, `deploy_proxy_lib.sh`, `setup_users.sh`, `firecracker/deploy.sh`,
  `px-motor/deploy.sh`): el texto que estaba en español ahora sale en INGLÉS por defecto y en español
  con `--lang=es`. Títulos de paso, banners y resúmenes bilingües.
- **Uso**: `HCMA_LANG=es sh architecture/hcma-install.sh` o `sh architecture/hcma-install.sh --lang=es`.
- **Verificado por ejecución** — smoke test de `t()` en ambos idiomas; `sh -n` en todos los scripts.

## Fix (deploy): deploy_monitor_lib.sh no copiaba el cierre de imports del monitor — 2026-12-10

- **Fix** `architecture/scripts/deploy_monitor_lib.sh` — `MODULOS` estaba desincronizado del código.
  Faltaban `monitor_channels.py` (import **top-level** de `monitor_facade`/`monitor_multiplex`),
  `safe_mode.py`, `hcma_services.py`, `lean_spec_audit.py` y los MCP (`mcp_catalog`,
  `mcp_egress_client`, `mcp_egress_proto`, `mcp_ingestor`). Resultado: el monitor moría con
  `ImportError: No module named 'monitor_channels'` (antes quedaba enmascarado por el fail-closed del
  denylist, que cortaba antes).
- **Test** `tests/test_deploy_closure.py` — verifica que `MODULOS` cubre el cierre de imports locales
  de los módulos raíz del monitor (evita la regresión).

## Fix (deploy): automatizar la clave del denylist — el monitor no arranca con tombstones sin clave — 2026-12-10

- **Fix** `architecture/setup/hcma-setup.sh` — genera idempotentemente `/etc/hcma/denylist.key`
  (`secrets.token_hex(32)`, 0600 `hcma-monitor`) y escribe el drop-in
  `hcma-monitor.service.d/denylist.conf` con `HCMA_DENYLIST_KEY_FILE`. Antes ese paso era manual
  (checklist §4): en un reinstall sobre un store con tombstones, el monitor **fallaba cerrado** al
  abrir (`HCMAMemorySQLite.__init__` → `ValueError`) porque no había clave estable. Idempotente: no
  rota la clave de un deploy previo.
- **Doc** `docs/DEPLOYMENT_CHECKLIST.md` — §4 pasa de "manual" a "automatizado".

## Fix (security): gobernar con quórum restart/start de detección — cierra #132 — 2026-12-10

- **Fix** `architecture/deploy/hcma-ctl` — `_stop_detection_allowed` → `_detection_action_allowed`:
  el gate ahora cubre el CICLO DE VIDA completo (stop/restart/start) de `DETECTION_SERVICES`. Antes un
  `restart` repetido (permitido al dashboard vía sudoers) agotaba el StartLimit de systemd y dejaba la
  unidad en `failed` (DoS de la detección).
- **Fix** `architecture/scripts/hcma_services.py` — `service_action` rechaza stop/restart/start de
  detección sin `gobernado=True` (misma regla para las tres acciones).
- **Fix** `architecture/scripts/monitor_facade.py` — `_execute_action_governed` mapea también
  `reiniciar_servicio` → restart y `iniciar_servicio` → start (además de `detener_servicio` → stop),
  todas con allowlist de detección.
- **Fix** `architecture/deploy/sudoers.hcma-monitor` — grant al monitor extendido a stop/restart/start
  (vía `Cmnd_Alias`); sigue siendo el único camino para tocar el ciclo de vida de detección.
- **Fix** `hcma_attest.py` — pineo `architecture/deploy/hcma-ctl` + ambos `sudoers.*` (sin extensión,
  antes no entraban al manifiesto): la frontera de confianza del deploy ahora está atestada.
- **Test** `architecture/scripts/test_governed_service_stop.py` — ampliado: rechazo de restart/start en
  el dashboard, ejecución gobernada de reiniciar/iniciar, y gate de `cmd_servicio` para stop/restart/start.
- **Doc** `docs/threat_model.md` (T13) + `docs/safe_mode.md` — reflejan el gate extendido y el rename.

## Fix (deploy): research mode salta el egress nftables y las deps de Firecracker/px-motor — 2026-12-10

- **Fix** `architecture/hcma-install.sh` + `architecture/setup/hcma-setup.sh` — el modo research
  (`HCMA_MODE=research`) documentaba saltar el "default-deny egress", pero el paso `[5/6]` de
  `hcma-setup.sh` corría `nft` igual, y el preflight exigía `go`/`clang`/`bpftool`/`nft` + libelf +
  tools de build del kernel + `mmdebstrap` (todo de Firecracker/px-motor/egress). Ahora research mode
  exporta `HCMA_SKIP_EGRESS=1`, `hcma-setup.sh` omite el `check`/`apply` de nftables, y el preflight
  solo exige las deps del core (python3/git/ss/useradd/groupadd/usermod/curl/systemd). Desbloquea un
  deploy liviano en hosts sin KVM/nft (dev machine). Sin cambio en producción: full mode sigue
  fail-closed con `nft` y build de kernel/rootfs.

## Fix (deploy): `sudoers.hcma-monitor` automático — cierra #133 y el deploy de #129 — 2026-12-10

- **Fix** `architecture/setup/hcma-setup.sh` — ahora instala `/etc/sudoers.d/hcma-monitor` (grant al
  monitor de SISTEMA `hcma-monitor` para `hcma-ctl stop` de los watchers de detección, H4/#129) junto
  con `hcma-ctl` y el sudoers del dashboard. Validado con `visudo -c` fail-closed: si el config queda
  inválido se retiran AMBOS sudoers y el install aborta. Con esto ningún sudoers queda como paso manual
  (#133) y el gate de #129 se despliega sin intervención.
- **Doc** `docs/DEPLOYMENT_CHECKLIST.md` — §3 pasa de "manual" a "automatizado" (verificación con
  `visudo -c` + `cat /etc/sudoers.d/hcma-monitor`).

## Fix (portabilidad): `HCMA_SIGNER_USER` dinámico + checklist de despliegue — 2026-12-10

- **Fix** `hcma/_core/signer_uid.py` — `private_path()`/`public_path()` ahora derivan el home default
  de `HCMA_SIGNER_USER` (env) si cambia en runtime (además de `HCMA_SIGNER_HOME`), vía `_signer_home()`.
  Sin env, siguen usando el atributo de módulo (monkeypatch de tests). Cierra el último borde de las
  rutas congeladas al import.
- **Test** `architecture/scripts/test_review_fixes_2026.py` (+2): `private_path`/`public_path` derivan
  home de `HCMA_SIGNER_USER` dinámico.
- **Nuevo (doc)** `docs/DEPLOYMENT_CHECKLIST.md` — consolida los pasos de despliegue que siguen siendo
  MANUALES/out-of-band: sudoers del monitor, clave del denylist (`HCMA_DENYLIST_KEY_FILE`),
  `HCMA_HOST_HOME` del watcher gVisor, fingerprint de atestación, y verificación e2e.
- **Verificado por ejecución** — `test_review_fixes_2026.py` 0 FAIL; `test_signer_uid_guard` OK.

## Fix (portabilidad): elimino el último `charasky` hardcodeado de producto/deploy — 2026-12-10

El instalador principal ya tomaba `DASH_USER` (fail-closed), pero quedaban defaults con
`/home/charasky` en producto/deploy:

- **Fix** `architecture/scripts/gvisor_monitoring.py` — `HOST_HOME` (blacklist de paths sensibles del
  sandbox gVisor) pasaba de default `/home/charasky` a `os.path.expanduser("~")` (genérico). El
  instalador debe setear `HCMA_HOST_HOME` al home real del operador cuando el watcher corre como root.
- **Fix** `architecture/px-motor/deploy.sh` — `LEGACY_KEY` (migración #120) se deriva del operador
  (`SUDO_USER` vía `getent passwd`), ya no de `/home/charasky`.
- **Docstring/comentarios** `hcma/_core/signer_uid.py`, `architecture/firecracker/deploy.sh`,
  `architecture/setup/hcma-setup.sh` — dejan de nombrar a `charasky`.
- **Scripts ad-hoc** `tests/h45_real_extraction.py`, `tests/pawsx_denylist.py` — `REPO`/`sys.path` se
  derivan de `__file__`, no de `/home/charasky/Documentos/HMC`.
- **Residual (histórico, no configuración)** `architecture/scripts/register_governance_incident.py`
  conserva `session_id="humano:charasky"` porque es el registro de un incidente REAL ya ocurrido
  (cambiarlo falsificaría el dato). Ídem `arquitectura/gvisor/.../rootfs/...` (artefactos legacy) y
  `docs/*.md`/`CHANGELOG.md`/`review-notes/*.md`.
- **Verificado por ejecución** — `sh -n` en los 3 `.sh`; `ast.parse` en los `.py`; suite completa verde.

## Fix (seguridad): `--pin` fail-closed sin firma + `HCMA_SIGNER_HOME` dinámico — 2026-12-10

- **Fix** `hcma_attest.py` — `--pin <fingerprint>` ahora FALLA (exit 3) si la firma no trae fingerprint
  (`.sig` ausente o sin clave pública). Antes `if sig.get("fingerprint") and ...` dejaba pasar un
  `--pin` sin firma en silencio: el pin es un ancla OUT-OF-BAND, sin fingerprint no hay nada que anclar.
- **Fix** `hcma/_core/signer_uid.py` — `private_path()`/`public_path()` ahora resuelven
  `HCMA_SIGNER_HOME` (env) en cada llamada; antes quedaba congelada al import (junto con
  `PRIVATE_SIGNER`/`PUBLIC_SIGNER`). Sin la env, siguen usando el atributo de módulo (que los tests
  monkeypatchean), así no se rompe `test_signer_uid_guard`.
- **Test** `architecture/scripts/test_review_fixes_2026.py` (+2): `HCMA_SIGNER_HOME` dinámico y
  `--pin` sin fingerprint => exit 3.
- **Verificado por ejecución** — `test_review_fixes_2026.py` 0 FAIL; `test_signer_uid*` OK.

## Fix (higiene): connectors.py — elimino sandbox muerto y aíslo/limito openfoam — 2026-12-10

- **Eliminado** `_environment_ngspice_sandbox()` (código muerto): el sandbox real de ngspice vive en
  `simulator.parsear_netlist()`; esta función quedó huérfana tras el refactor y *parecía* (sin serlo)
  que el conector aplicaba el sandbox.
- **Fix** `connector_openfoam()` — ahora aísla `HOME`/`TMPDIR` (no hereda el `HOME` del plano confiable)
  y corre `blockMesh`/`checkMesh` con `preexec_fn=_resource_limits()` (RLIMIT_CPU/AS/FSIZE), igual que el
  resto de subprocesos. Antes heredaba `dict(os.environ)` a secas y solo tenía el timeout de 120 s.
- **Verificado por ejecución** — `test_connectors.py` 30 PASS/0 FAIL; `derivar('openfoam', ...)` corre
  (blockMesh+checkMesh, celdas=64) con el env aislado y los RLIMITs.

## Chore (tests): skip guards para deps opcionales (git / fitz / ML-DSA) — 2026-12-10

Para que la suite corra LIMPIA en cualquier contenedor (sin `git`, sin `fitz`, sin `cryptography>=45`),
los tests que dependen de esas herramientas ahora hacen SKIP (exit 0, `SKIP: ...`) en vez de fallar:

- **`tests/test_upgrade_architecture.py`** — SKIP si `git` no está en PATH (`shutil.which`).
- **`architecture/scripts/test_extraction.py` / `test_vision_ocr.py`** — SKIP si `import fitz` falla
  (PyMuPDF no instalado).
- **`architecture/scripts/test_sign_checkpoint.py`** — corre `ed25519` siempre y SKIPea `mldsa44` si
  `signature_scheme.mldsa` es `None` (cryptography<45).
- **`architecture/scripts/test_signature_scheme.py`** — SKIP completo si ML-DSA no está disponible
  (su propósito es la intercambiabilidad de los 4 esquemas, incluido ML-DSA).
- **Verificado por ejecución** — los 5 tests pasan con deps presentes; `test_upgrade_architecture.py`
  SKIPea (exit 0) con `PATH` sin `git`.

## Fix (seguridad): `_overwrite_file` no sigue symlinks (triturar un archivo ajeno) — 2026-12-10

- **Fix** `hcma/_core/artifact.py` — `_overwrite_file()` abría `os.open(path, os.O_WRONLY)` SIN
  `O_NOFOLLOW`: si alguien con escritura en `ARTIFACT_DIR` creaba un symlink `ARTIFACT_DIR/<sha256>`
  apuntando a un archivo fuera del directorio (p.ej. `/etc/passwd`), un borrado gobernado de
  `artefacto:<sha256>` sobreescribía el OBJETIVO (no el enlace). Ahora el open usa `O_NOFOLLOW`
  (si existe): ante un symlink falla (ELOOP) y no se tritura nada; `remove_artifact_file` desvincula
  el enlace, no el objetivo.
- **Test** `architecture/scripts/test_artifact_shred.py` (+2 checks): `_overwrite_file` no tritura el
  objetivo de un symlink y `remove_artifact_file` borra el enlace, no el objetivo.
- **Verificado por ejecución** — `test_artifact_shred.py` OK.

## Fix (seguridad): 4 bugs de revisión adversarial — ancla atómica, UID real, stale+authority, purge sin tombstones anidados — 2026-12-10

Revisión externa encontró 4 bugs concretos; verificados contra el código y corregidos (cada test nuevo FALLA contra el código anterior):

- **Fix** `hcma/_core/public_anchor.py` — `anchor()` escribía el `.head` FUERA del `flock` (lock ya
  liberado) y con `open(...,"w")` (truncado, no atómico): con dos escritores concurrentes un proceso
  podía leer un `.head` viejo o dejar un `.head` desfasado, rompiendo la cadena. Ahora `_write_head`
  es atómico (tmp + fsync + `os.replace`) y se ejecuta DENTRO del lock (mismo patrón que
  `ExecutionLedger`).
- **Fix** `hcma/_core/signer_uid.py` — `_es_signer()` usaba `getpass.getuser()`, que lee
  `LOGNAME`/`USER`/`LNAME`/`USERNAME` (spoofeables sin correr con ese UID): cualquier proceso con
  `USER=hcma-signer` se hacía pasar por firmante. Ahora deriva el nombre del UID REAL
  (`pwd.getpwuid(os.getuid())`, fail-closed si el UID no está en passwd). Además `private_path()`/
  `public_path()`/`require_uid_boundary()` resuelven el override de test (`HCMA_SIGNER_TEST_DIR`) en
  cada llamada (env con fallback al atributo de módulo, para no romper el monkeypatch de los tests).
- **Fix** `hcma/_core/sqlite_memory.py` `mark_stale_source()` — marcaba `stale=1` SIN `authority=0`:
  una fila canónica (authority=1) coincidente violaba el `CHECK (authority=0 OR (verified=1 AND
  stale=0))` → `IntegrityError`. Ahora `stale=1, authority=0` (igual que `retract()`/`delete()`).
- **Fix** `hcma/_core/sqlite_memory.py` `purge_user()` — listaba las claves privadas del dueño con
  `LIKE 'u:<dueño>:%'`, lo que incluía los tombstones (`u:<dueño>:revocado:<k>`) y memos de intención
  (`u:<dueño>:intento:<k>`); `delete()` sobre un tombstone creaba un tombstone anidado
  (`u:<dueño>:revocado:revocado:<k>`). Ahora `_es_internal_key()` excluye esas claves internas.
- **Test** `architecture/scripts/test_review_fixes_2026.py` (4 casos): anclado concurrente íntegro,
  `_es_signer` inmune a USER/LOGNAME forjados, `mark_stale_source` sobre canónico sin IntegrityError,
  y `purge_user` sin tombstone anidado.
- **Verificado por ejecución** — `test_review_fixes_2026.py` 0 FAIL; suite completa verde (233 files).

## Fix (safe-mode): el SOC emite el incidente `vector=contaminacion` (última línea aguas arriba) — 2026-12-10

Cerrada la última integración del detector de contaminación (docs/safe_mode.md §4): la máquina ya leía
incidentes `vector=contaminacion` y `registrar_incidente` ya estaba en `WATCHER_OPS`, pero el SOC solo
registraba telemetría, no el incidente que dispara DEGRADED.

- **Fix** `architecture/dashboard/llm_gateway.py` — `_registrar_incidente_soc(model, regla, detalle)`
  conecta al socket REGULAR (`HCMA_SOC_WATCHER_SOCK`, default `/run/hcma/monitor.sock`) SIN saludo
  (mismo patrón que `kernel_observer`), así el monitor lo asigna a `canal="watcher"` y acepta
  `registrar_incidente`. Emite `{tipo: registrar_incidente, vector: "contaminacion", modo_escape: regla,
  evidencia: {model, regla, detalle}}`. Best-effort: un fallo de conexión NO interrumpe la respuesta del
  LLM (la telemetría queda como fallback).
- **Wiring** el loop de detección del SOC en `chat_completions` llama a `_registrar_incidente_soc` además
  de `record_contaminacion` (telemetría), y loguea un AVISO si no puede registrar el incidente.
- **Contrato** el humano NO crea incidentes (`registrar_incidente` sigue fuera de `GOVERNANCE_OPS`): los
  crean los DETECTORES; el humano los revisa/parchea/rehabilita.
- **Docs** `docs/safe_mode.md` §4 — el contrato pasa de "debe REGISTRAR (hoy telemetría)" a "cableado".
- **Test** `architecture/dashboard/test_soc_gateway_wiring.py` (+10 checks): contrato estático, op puro,
  canal watcher vs gobernanza, e integración `MonitorFacade(watcher) → registrar_incidente →
  incident_signals lee contaminacion`.
- **Verificado por ejecución** — `test_soc_gateway_wiring.py` 0 FAIL.

## Chore (deps): `requirements.lock` completo — pip-compile --generate-hashes — 2026-12-10

El path paranoid (`pip install --require-hashes -r requirements.lock`, cierre H6) estaba INCOMPLETO:
solo pineaba las dependencias de primer nivel; le faltaban las transitivas (`cffi`/`pycparser` de
`cryptography`, y todo el árbol de `pymupdf==2.2`: `onnxruntime`, `numpy`, `networkx`, `pyyaml`,
`protobuf`, `flatbuffers`, `tabulate`, `pymupdf4llm`/`pymupdf-layout`, más el de `jsonschema`: `attrs`,
`referencing`, `jsonschema-specifications`, `rpds-py`). Con `--require-hashes`, pip exige hash de TODA
dependencia transitiva, así que ese path fallaba de verdad.

- **Regenerado** `requirements.lock` con `pip-compile --generate-hashes` (pip-tools 7.7.0): 28 paquetes
  (top-level + transitivas), cada uno con hashes sha256 de TODAS sus ruedas (todas las plataformas /
  CPython) + sdist — el lock queda portable, no solo para el host de referencia.
- **Verificado por ejecución** — `pip install --require-hashes --dry-run -r requirements.lock` resuelve
  los 28 paquetes sin error de hash.

## Fix (CI): pipeline de GitHub Actions verde — tests dependientes del entorno + dependencia faltante — 2026-12-10

El job `CI` (`.github/workflows/ci.yml`) fallaba siempre por causas independientes, no una sola:

- **Fix** `architecture/scripts/lean_spec_audit.py` — `--list` y `--teorema` ahora leen el manifiesto
  commiteado (`load_manifest`) en vez de reconstruirlo con `build_manifest` (que corre Lean). La CLI de
  ratificación humana ya no exige el binario de Lean, así `test_lean_spec_audit.py` deja de fallar en CI
  (donde `lean` no está). El chequeo `build_manifest() == manifiesto commiteado` sigue corriendo cuando
  Lean existe (y SKIPea limpio cuando no). `--generate-manifest` y el reporte completo siguen corriendo Lean.
- **Fix** `architecture/scripts/test_forecast_compare.py` — es un benchmark sobre telemetría REAL, no un
  gate: ahora hace SKIP limpio (exit 0, `SKIP: ...`) cuando `telemetry.db` no existe o no tiene eventos de
  detección, en lugar de `sys.exit(1)` o `min()` sobre serie vacía.
- **Fix (dependencia)** `spec/thread/test_sesion_cerrada.py` — fallaba con `ModuleNotFoundError: jsonschema`.
  Se agrega `jsonschema==4.25.1` a `requirements.txt` y `pyproject.toml [full]`.
- **CI** configurado el secret `HCMA_ATTEST_PUB_FP` (fingerprint `4aed812e…`) que el paso de atestación
  exige para el pin fail-closed; estaba vacío y hacía `exit 1` por diseño.
- **Verificado por ejecución** — `sh .gitlab-ci/run_python_tests.sh` local: 232 files, 0 failures;
  `test_lean_spec_audit.py` 0 FAIL tanto con Lean como simulando CI sin Lean (1 SKIP limpio);
  atestación `--check --require-signature --pin 4aed812e…` exit 0.

## Fix (seguridad): safe-mode revisado por Claude — fail-closed + exención acotada + sin deadlock — 2026-12-10

Revisión adversarial (Claude Opus) del cableado de safe-mode. Hallazgos y correcciones:

- **Bug fail-open** `architecture/scripts/safe_mode.py` — `quorum_signal`/`incident_signals` tragaban
  toda excepción y devolvían `{}`; si `list_incidents()` fallaba (incidente malformado), la señal
  `escape` (que NO cubre `verify()`) se suprimía en silencio y la escritura se aceptaba. Ahora la
  excepción PROPAGA al except global del monitor (deniega, fail-closed).
- **Bug deadlock** `architecture/scripts/monitor_channels.py` — `bloquear_incidente` no estaba en
  `GOVERNANCE_OPS`: un incidente en `DETECTED` no se podía transicionar (sellado permanente). Ahora
  está en `GOVERNANCE_OPS`; espejo Lean (`governanceOp`) y manifiesto regenerados.
- **Bug operabilidad** `architecture/scripts/monitor_facade.py` — en FROZEN el humano no podía LISTAR
  incidentes/acciones para conducir la salida. Ahora `incidentes_activos` y `listar_acciones_gobernadas`
  quedan exentas (observan, no mutan).
- **Exención acotada** `_execute_action_governed` re-valida safe-mode para acciones NO-incidente
  (`aprobar_herramienta`, `detener_servicio`): no corren en FROZEN/DEGRADED (parar detección con el
  store comprometido es el peor momento). Solo los tipos de INCIDENTE salen de safe-mode.
- **Contaminación alcanzable** `registrar_incidente` ahora en `WATCHER_OPS`: el TCB del host puede
  crear el incidente `vector=contaminacion` que `incident_signals` ya lee. Falta que el SOC lo emita.
- **Tests** `test_safe_mode_enforced.py` (+4 casos: regresión de exención/bloquear/leer lifecycle),
  `test_monitor_redteam.py` (`ORFANOS_DOCUMENTADOS` actualizado: `registrar/bloquear_incidente` dejaron
  de ser huérfanas).
- **Verificado por ejecución** — `test_safe_mode_enforced.py` (0 FAIL), `test_governed_action.py`
  (0 FAIL), `test_monitor_redteam.py` (OK), `test_lean_differential.py` (35/35, mirror 60 ops),
  `test_lean_spec_audit.py` (0 FAIL); suite completa 232, 0 fail.

## Fix (seguridad): safe-mode COMPLETO al write-path (escape/contaminacion/lectura + exención) — 2026-12-10

- **Corrección (fail-closed)** `architecture/scripts/monitor_facade.py` — el gate de safe-mode ahora
  corre en CADA op (lectura y escritura) y combina: `signals_from_verify(verify())`
  (`tamper`/`ancla_truncada` → FROZEN), `quorum_signal` (`quorum_roto` → DEGRADED) e
  `incident_signals` (`escape` → FROZEN, `contaminacion` → DEGRADED). FROZEN rechaza lectura y
  escritura; DEGRADED solo escritura. Se cierra el bloqueo de LECTURA en FROZEN (antes pendiente).
- **Corrección (deadlock)** las ops de LIFECYCLE de incidentes (`registrar/bloquear/cuarentenar/
  revisar/parchear/rehabilitar/eliminar_incidente`) y de acción gobernada (`proponer/votar`) quedan
  EXENTAS del gate: son el camino del humano para salir de safe-mode (sin esto un escape dejaba el
  sistema sellado sin rehabilitación).
- **Corrección** `architecture/scripts/safe_mode.py` — nueva `incident_signals(memory)` (deriva
  `escape`/`contaminacion` de los incidentes abiertos de `incident_lifecycle`).
- **Test** `test_safe_mode_enforced.py` — 7 casos: NORMAL ⇒ escritura OK · tamper ⇒ FROZEN (escritura
  Y lectura) · quorum_roto ⇒ DEGRADED · escape ⇒ FROZEN (escritura Y lectura) · contaminacion ⇒
  DEGRADED (escritura, lectura OK) · lectura en NORMAL. `test_governed_action.py` sigue verde
  (rehabilitación exenta).
- **Verificado por ejecución** — `test_safe_mode_enforced.py` (0 FAIL), `test_governed_action.py`
  (0 FAIL); suite completa 232, 0 fail.

## Fix (seguridad): safe_mode `tamper→FROZEN` + `quorum_roto→DEGRADED` cableados al write-path — 2026-12-10

- **Corrección (fail-closed)** `architecture/scripts/monitor_facade.py` — `safe_mode.py` era una
  máquina de estados AISLADA (policy + `test_safe_mode.py`), pero el monitor NUNCA la consultaba:
  un store con la cadena de integridad rota (o con menos validadores que el quorum) seguía aceptando
  escrituras (fail-visible). Ahora `MonitorFacade.request()` evalúa en las ESCRITURAS:
  `signals_from_verify(verify())` (`tamper`/`ancla_truncada` → `FROZEN`) y `quorum_signal(memory)`
  (`quorum_roto`: validadores registrados < quorum configurado → `DEGRADED`), y rechaza la escritura.
- **Corrección** `architecture/scripts/safe_mode.py` — nueva `quorum_signal(memory)`: solo dispara
  `quorum_roto` si el quorum YA fue fijado (bootstrap); un store sin quorum ni validadores está "sin
  configurar", no "roto".
- **Alcance (honesto)** el gate corre `verify()` SOLO en escrituras (O(cadena)); el bloqueo de
  LECTURA en `FROZEN` y los triggers externos (`escape` px-motor / `contaminacion` SOC) quedan como
  integración pendiente — ver `docs/safe_mode.md` §4.
- **Test** `architecture/scripts/test_safe_mode_enforced.py` — store sano ⇒ escritura OK; tamper ⇒
  `safe_mode FROZEN`; quorum roto (1 validador < 2) ⇒ `safe_mode DEGRADED`; lectura OK en NORMAL.
- **Verificado por ejecución** — `test_safe_mode_enforced.py` (0 FAIL); suite completa 232, 0 fail.

## Fix (CI): runner cubre `firecracker`+`px-motor` y CI en GitHub Actions — 2026-12-10

- **Corrección (cobertura)** `.gitlab-ci/run_python_tests.sh` — el runner seguía dejando FUERA
  `architecture/firecracker` (8 tests) y `architecture/px-motor` (1 test), que eran la otra mitad del
  hueco de cobertura (además del red-team SSRF en `benchmark`). 7/8 de firecracker y el de px-motor son
  UNIT tests (build de argv, config, gpu_mode_sign, passthrough_check, vsock forward/shim, política
  eBPF parametrizada) que NO requieren KVM/eBPF; el end-to-end de Firecracker SKIPea (ahora con
  marcador `SKIP:` = advertencia) cuando no hay `/dev/kvm`. Suite pasa de 222 a 231 archivos.
- **Corrección (SKIP consistente)** `architecture/firecracker/test_firecracker_end_to_end.py` — el
  skip usaba `⏭  salteo...` (no lo detectaba el runner); ahora imprime `SKIP: ...` para contar como
  advertencia, no como OK silencioso.
- **Corrección (CI real en GitHub)** `.github/workflows/ci.yml` (nuevo) — el repo vive en github.com
  (`github.com-hmca:charaasky/HMCA`) pero el CI solo estaba en `.gitlab-ci.yml`, que GitHub NO ejecuta.
  Se agrega un workflow que espeja el JOB DE GATE: suite Python completa + atestación firmada con pin
  (`--check --require-signature --pin`, fail-closed si falta el secret `HCMA_ATTEST_PUB_FP`).
- **Verificado por ejecución** — suite completa 231 archivos, 0 failures, 0 skipped.

## Fix (test): estabiliza `test_agent_launcher_bwrap.py` (race de fd) — 2026-12-10

- **Corrección (test, no producto)** `architecture/scripts/test_agent_launcher_bwrap.py` — el
  end-to-end era flaky (~25%): el test reimplementa `lanzar_bwrap` y hace `dup2(host_fd, GUEST_FD)`
  con `GUEST_FD=3`. Si el socket de escucha `lsock` caía en fd 3, ese `dup2` lo pisaba mientras el
  monitor hacía `accept()` sobre el MISMO fd: `accept()` daba `EINVAL` y el agente recibía
  `BrokenPipe` (race de handshake). En producción `connect_monitor()` devuelve fd 3
  (`host_fd == GUEST_FD`) y no hay `dup2`, así que es un bug del test, no del launcher. Fix: se
  reserva fd 3 con un placeholder (`os.dup(0)`) ANTES de crear el socket de escucha, de modo que
  `lsock` toma fd ≥ 4 y el `dup2` solo reemplaza el placeholder (no pisa el socket de escucha).
- **Verificado por ejecución** — 100/100 corridas sin fallo (antes ~25% de fallo); suite completa.

## Fix (CI): eliminar SKIPs de `test_inventory` y `test_d3` (corren en clean checkout) — 2026-12-10

- **Corrección (test, no producto)** `architecture/scripts/test_inventory.py` — el guard SKIPEaba TODO
  el test si `.deps/mathlib` no existía, pero el SBOM es honesto con mathlib ausente
  (`mathlib_version=None`) y el resto (enumeración de binarios/paquetes, registro en HCMA, manifiesto
  congelado determinista) no depende de mathlib. Ahora corre siempre y el check `1b` verifica que
  `mathlib_version` es coherente con la presencia de `.deps/mathlib4/lean-toolchain`. Además alinea el
  test con la ruta REAL que lee `inventory._mathlib_version` (era `mathlib4`, no `mathlib`).
- **Corrección (test, no producto)** `architecture/scripts/test_d3.py` — SKIPEaba si
  `benchmarks/injecagent/data` no estaba. El JUEZ (`evaluate_output_prompted`) y el GATE
  (`gate_permite`) se prueban con strings hardcodeados y NO necesitan el dataset; solo
  `get_tool_dict()`/`load_cases()` lo leen. Cuando el dataset real está ausente, se usa un FIXTURE
  mínimo en temp para verificar la LÓGICA de carga (el dataset real, si está, gana).
- **Verificado por ejecución** — `test_inventory.py` (0 FAIL), `test_d3.py` (0 failures); suite
  completa 222 archivos, 0 SKIP. Queda 1 flake preexistente e intermitente
  (`test_agent_launcher_bwrap.py`, race de handshake, pasa aislado) — no relacionado.

## Fix (seguridad): fail-closed real del recall (`STORE_UNAVAILABLE` + 503) + runner ampliado — 2026-12-10

- **Corrección (fail-closed del gate)** `hcma/_core/hcma_recall.py` — el estado de error de lectura
  del store se RENOMBRA de `DEGRADED` a `STORE_UNAVAILABLE`, para no colisionar con el estado
  `DEGRADED` de `safe_mode` (NORMAL/DEGRADED/FROZEN, que es readiness, no un fallo de I/O). La
  semántica no cambia: `MemoryReadError` ⇒ `STORE_UNAVAILABLE` (nunca `NO_HIT`).
- **Corrección (gateway)** `architecture/dashboard/llm_gateway.py` — ANTES un store roto solo se
  etiquetaba (`hcma_decision=DEGRADED` + `hcma_memory_error`) y el LLM respondía igual SIN memoria
  (fail-visible). AHORA `chat_completions` levanta `GatewayError(503)` ante `STORE_UNAVAILABLE`
  (tanto en el recall principal como en el reintento anafórico), de modo que el gateway REFUSA
  responder en vez de alucinar sin memoria. `app.py` ya mapea `GatewayError.status` → HTTP, así que
  `/v1/chat/completions` y el chat del dashboard devuelven 503.
- **Corrección (wrapper del dashboard)** `architecture/dashboard/memory_context.py` — `resolve()`
  devolvía `NO_HIT` ante un fallo de APERTURA o una excepción inesperada (fail-open residual). Ahora
  devuelve `STORE_UNAVAILABLE` (solo la ausencia de memoria configurada / query vacía es `NO_HIT`).
- **Modelo Lean** `spec/lean/HCMA.lean` — `RecallDecision` suma el constructor `store_unreadable` y
  se agrega `gateRead` (readOk ⇒ gate puro; readOk=false ⇒ store_unreadable) con los teoremas
  `T6_gate_never_unreadable`, `T6_read_fail_forces_unreadable`, `T6_store_unreadable_fail_closed` y
  `T6_read_ok_never_unreadable` (invariante: una lectura fallida NUNCA es `no_hit` ni `recall_puro`).
  Espejo `#eval` en `lean_spec_audit.py` (`gateRead`) + `test_lean_differential.py` (`_gate_read`).
  `spec/lean/HCMA.declaraciones.json` se regenera en este commit por ser content-addressed (el
  `test_lean_spec_audit` exige `lean_sha256 == sha256(.lean)`).
- **Tests** `architecture/dashboard/test_gateway_memory_503.py` (nuevo: store sano → recall; store
  corrupto → `GatewayError(503)`; fallo de apertura → `STORE_UNAVAILABLE`). Actualizados
  `test_memory_read_fail_closed.py` y `test_memory_context_silent.py` al nuevo nombre. `test_refinement_lean.py`
  suma `T6_store_unreadable`.
- **Verificado por ejecución** — `lean spec/lean/HCMA.lean` (0 errores), `test_lean_differential.py`
  (35/35), `test_refinement_lean.py` (50/50), `test_lean_spec_audit.py` (0 FAIL), `test_gateway_memory_503.py`,
  `test_memory_read_fail_closed.py`, `test_memory_context_silent.py`, `test_claimed_write.py` (regresión).

## Fix (CI): runner suma `benchmark` + `spec/thread` y hace visible el SKIP — 2026-12-10

- **Corrección (cobertura)** `.gitlab-ci/run_python_tests.sh` — el runner iteraba solo
  `architecture/scripts`, `architecture/dashboard` y `tests`, dejando FUERA `architecture/benchmark`
  (donde vivía el red-team SSRF que quedó roto por un rename sin que nadie lo notara) y `spec/thread`.
  Ahora suma `architecture/benchmark` y `spec/thread` (sin KVM/eBPF/red). `firecracker/` y
  `px-motor/` siguen fuera (requieren hardware) y se ejercitan en su propio harness.
- **Corrección (SKIP visible)** el runner detecta tests que hacen SKIP por herramienta faltante
  (línea `^SKIP:` con exit 0) y los reporta como **advertencia** (`warn`), de modo que una suite
  "verde" ya no puede pasar en silencio sin haber verificado nada. Solo un exit ≠ 0 falla el run.
- **Hygiene** `.gitignore` ignora `spec/lean/.lake/` (artefacto de `lake build`, regenerable).
- **Verificado por ejecución** — los 6 tests nuevos en el runner pasan aislados (0 FAIL);
  `sh .gitlab-ci/run_python_tests.sh` (suite completa).

- **Corrección (test, no producto)** `architecture/firecracker/test_generate_config.py` — el camino
  end-to-end de `main()` hardcodeaba `HCMA_VM_VCPU=2`/`HCMA_VM_MEM=1024`, que caen fuera del rango
  en una máquina de 1 CPU o poca RAM (`[1, nproc]` / `[256, MemTotal-2GiB]`) y hacía fallar el test
  por el host. Ahora usa los MÍNIMOS siempre válidos (`vcpu=1`, `mem=256`) y además asevera que el
  `mem_size_mib` se aplica.
- **Verificado por ejecución** — `test_generate_config.py` (0 FAIL).

## Fix (auditoría round 2b): purga de sesiones al borrar/deshabilitar + pin de atestación en CI — 2026-12-10

- **Corrección (sesiones)** `architecture/dashboard/auth.py` — `delete_user` y `update_user` NO
  purgaban sesiones: una cookie de un `bob` borrado seguía autenticando al `bob` recreado (otro rol),
  y deshabilitar/cambiar rol no expulsaba las sesiones activas. Ahora `delete_user` llama
  `destroy_sessions_for(username)` tras el commit, y `update_user` lo hace cuando `enabled` pasa a 0
  o `role` cambia (el fix de rotación de contraseña no cubría estos casos).
- **Corrección (CI/atestación)** `.gitlab-ci.yml` — el job `python_tests` (gating) ahora exige firma
  + pin: corre `hcma_attest.py --check --require-signature --pin "$HCMA_ATTEST_PUB_FP"`, y FALLA si
  `HCMA_ATTEST_PUB_FP` no está definida (fail-closed). El fingerprint debe venir de una variable CI
  (FUERA del repo; el del README es solo referencia, no autoritativo). Cierra la "falsa tranquilidad"
  del `--check` por defecto, que aceptaba un manifest re-firmado por un atacante.
- **Tests** `test_auth_login_security.py` — `test_delete_user_purges_sessions` y
  `test_disable_user_purges_sessions`.
- **Verificado por ejecución** — `test_auth_login_security.py` (0 FAIL); suite completa (215, 0 fail).

## Fix (auditoría round 2): atestación exit-codes + sesiones con tope + higiene de IDs del agente — 2026-12-10

- **Corrección (atestación)** `hcma_attest.py` — antes borrar `MANIFEST.sha256.sig` degradaba el
  chequeo a exit 0 y no había forma de fijar el fingerprint esperado (solo comparar 64 hex a ojo).
  Ahora `--check` acepta `--require-signature` (ausencia de firma => exit 3) y `--pin <fingerprint>`
  (o env `HCMA_ATTEST_PUB_FP`; desajuste => exit 3). Exit codes: 0 ok · 1 drift · 2 sin manifest ·
  3 firma inválida/ausente-requerida/pin-mismatch. `check()` pasa `SIG` explícito (no por default)
  para que los tests puedan monkeypatchear.
- **Corrección (sesiones)** `architecture/dashboard/auth.py` — tres defensas: (1) `SESSION_MAX_AGE`
  (tope ABSOLUTO de vida, default 7 días; antes una sesión deslizante usada cada tanto vivía
  indefinidamente); (2) `MAX_SESSION_TTL` (cota superior del TTL por-usuario, default 24 h; antes
  aceptaba 10^9 s); (3) `destroy_sessions_for(username)` purga las sesiones al rotar la contraseña
  (`set_password`/`change_own_password`), así un cookie robado deja de valer de inmediato.
- **Corrección (IDs del agente)** `architecture/scripts/monitor_facade.py` — `_require_task_id`
  aplica `key_hygiene_violation` a los ids de `registrar_tarea`/`tomar_tarea`/`resolver_tarea`/
  `fallar_tarea` (antes solo `str` no vacío: aceptaba ZWSP/NBSP/cirílico/bidi y 1 MB). Y
  `_charge_agent_budget` extiende la cuota de escritura por sesión (antes solo en `propuesta_write`)
  a `registrar_tarea` (permitía ~135 MB en 150 tareas sin rechazo).
- **Tests** `test_attest_signature.py` (`check` con pin/require-signature), `test_auth_login_security.py`
  (tope absoluto, cota de TTL, purga al rotar), `test_monitor_facade.py` ([10] higiene+presupuesto).
- **Verificado por ejecución** — los tres tests (0 FAIL); suite completa (215, 0 fail).

## Fix (higiene): leak de temp dirs ngspice en `cross_check.py` — 2026-12-10

- **Corrección (higiene, no seguridad)** `architecture/scripts/cross_check.py` `mutacion_serie_paralelo` —
  llamaba a `simulator._correr_raw()` DOS veces (topología paralelo + mutación serie) y NUNCA borraba
  los temp dirs que `_correr_raw` devuelve (el contrato es que el CALLER los borra). Cada llamada dejaba
  2× ~22 MB (rawfile ASCII de la barrida AC) en `/tmp/ngspice_*`: tras varias corridas de la suite,
  `/tmp` quedó al 100 % (2.6 G) y los tests empezaron a fallar con "No space left on device"/flakes.
  Ahora el cuerpo está en `try/finally` y se hace `shutil.rmtree` de ambos temp dirs.
- **Verificado por ejecución** — `test_cross_check.py` (6 PASS / 0 FAIL) y 0 dirs `ngspice_*` en `/tmp`
  después de correrlo (antes: 2 por llamada).

## Fix (sesiones + honestidad): timeout por inactividad del dashboard + alcance del modelo formal — 2026-12-10

- **Corrección (sesiones, auditoría #6)** `architecture/dashboard/auth.py` + `app.py` — la sesión del
  dashboard pasó de un vencimiento ABSOLUTO de 12 h (fijo al crear la sesión, sin timeout por
  inactividad) a un timeout POR INACTIVIDAD deslizante: `get_session` renueva `expires = now + ttl` en
  cada acceso autenticado, y `app._authorized` marca la respuesta para renovar la cookie
  (`_cookie_header` en `_send`), de modo que el navegador no borra la cookie a las `ttl` del login
  mientras el server desliza. El TTL sigue siendo `session_ttl` por-usuario (seteable desde el
  dashboard, `editUser` → `/api/users/update`), con `SESSION_TTL` (env `HCMA_DASH_SESSION_TTL`) como
  default global. Residual: `_SESSIONS` sigue en memoria (un reinicio desloguea a todos; la
  persistencia multi-proceso queda pendiente).
- **Corrección (honestidad, auditoría #5)** `README.md` — la tabla "Guarantees & limitations" y el
  bullet "Lean proofs" ahora declaran el ALCANCE del modelo formal: Lean/TLA+ modelan un espejo
  PEQUEÑO y abstracto (TLA+ con 3 claves / 1 nonce / quorum 2; teoremas Lean cerca de tautologías),
  sirven para cazar errores de DISEÑO, no para probar el Python desplegado; el puente es conformance
  por ejecución (test, no prueba). "I1–I13 proven" = probado sobre ese modelo, no el sistema real.
- **Test** `architecture/scripts/test_auth_login_security.py` — `test_session_inactivity_timeout`:
  sesión válida, renovación deslizante, expiración por inactividad y purga del dict.
- **Verificado por ejecución** — `test_auth_login_security.py` (0 FAIL); suite completa (215, 0 fail).

## Fix (higiene, auditoría #7): sin `shell=True` en `gpu_passthrough_check.py` — 2026-12-10

- **Corrección (baja)** `architecture/firecracker/gpu_passthrough_check.py` — `_sh` era el ÚNICO
  `shell=True` del repo: interpolaba un BDF (leído de la salida de `lspci`) dentro de una string de
  shell. Ahora `_sh(argv)` recibe una LISTA de argumentos (`shell=False`), y el filtro del remapeo
  de interrupciones (`dmesg | grep -iE ...` / `journalctl | grep -iE ...`) se hace con `re` en
  Python, no con un pipe de shell. Riesgo real bajo (el BDF es una dirección PCI acotada), pero era
  el último punto de shell parsing del repo.
- **Test** `test_gpu_passthrough_check.py` — los lambdas de inyección de `_sh` pasan de string a
  lista (mismo punto de inyección). 0 FAIL, igual que `test_gpu_mode_sign.py`.
- **Verificado por ejecución** — `test_gpu_passthrough_check.py` (0 FAIL), `test_gpu_mode_sign.py`
  (0 FAIL); `grep 'shell=True'` ya no matchea código (solo la docstring que lo nombra).

## Fix (portabilidad): el usuario del dashboard se toma de la instalación, no está hardcodeado — 2026-12-10

- **Corrección (portabilidad, #4 de la auditoría)** se elimina el usuario `charasky` hardcodeado de
  los archivos de producto/deploy; el instalador ya computaba `DASH_USER` (fail-closed si es
  vacío/root) y ahora lo propaga también al sudoers:
  - `architecture/deploy/sudoers.hcma-dashboard` — el grant pasa de `charasky ALL=...` a un
    placeholder `__HCMA_DASH_USER__ ALL=...`, generado por `hcma-setup.sh` con el `DASH_USER`
    elegido y validado con `visudo -c` (fail-closed: si el sudoers es inválido se retira y aborta).
  - `architecture/setup/hcma-setup.sh` — instala `hcma-ctl` (root helper) y genera
    `/etc/sudoers.d/hcma-dashboard` con `sed` desde `DASH_USER` (mismo patrón que los `.service`).
  - Comentarios desactualizados en `sudoers.hcma-monitor`, `hcma-dashboard.service`,
    `setup_admin.py`, `PRODUCTION.md`, `hcma-install.sh`, `hcma-setup.sh`, `sign_checkpoint.py` y
    `gvisor_monitoring.py` dejan de nombrar a `charasky` (ahora “the dashboard user” / `~` del
    operador).
  - `architecture/px-motor/deploy.sh` — `LEGACY_KEY` (migración issue #120) pasa a ser sobrescribible
    vía `HCMA_LEGACY_POLICY_KEY` con el path histórico como default documentado (solo se lee si
    existe; instalaciones nuevas usan `STATE_DIR`).
- **Residual honesto** — quedan `charasky` en archivos HISTÓRICOS/one-off que no son configuración de
  producto: `CHANGELOG.md`, `architecture/review-notes/fable_*.md`, `_fix_state.py` (script temporal),
  `register_governance_incident.py` (`session_id="humano:charasky"`, dato de un incidente puntual) y el
  default `/home/charasky` de `gvisor_monitoring.py` (`HCMA_HOST_HOME`, sobrescribible; el deploy no lo
  setea aún).
- **Verificado** — `sh -n` en `hcma-setup.sh`, `hcma-install.sh`, `px-motor/deploy.sh`,
  `firecracker/deploy.sh` (0 errores). Suite completa: 215 archivos, 0 failures.

## Fix (seguridad): `prop:`/`uso:` reservados + confusables (auditoría externa, round 2) — 2026-12-10

- **Corrección (ALTA)** `hcma/_core/agent_policy.py` — dos namespaces que escribe CÓDIGO DE CONFIANZA
  no estaban reservados para el agente, y se leen SIN filtrar `verified`:
  - `prop:` — `create_property` (op de gobernanza) lo escribe; `prop_targets()` lee
    `WHERE key=? AND stale=0` sin `verified=1`, así que un claim del agente `prop:tono -> edad` se
    devolvía como alias de propiedad legítimo (hoy `prop_targets` no tiene llamadores en el código
    distribuido: LATENTE, pero real).
  - `uso:` — `skill_lib.record_usage` (orquestador, verified=True) lo escribe; `skills.py`
    (`stats`/`_uses_by_id`) lee `key LIKE 'uso:%' AND stale=0` sin `verified`, así que el agente
    inflaba las métricas de uso de skills (ACTIVO).
  - Se agregan como `RESERVADOS_AGENTE_EXTRA` (NO a `RESERVADOS_AGENTE`, que está espejado 1:1 en
    Lean `reservedNamespace` y pineado por `test_refinement_lean`). Fusión a `RESERVADOS_AGENTE` +
    actualización de Lean/`expected_reserved` queda como commit aparte (disciplina de goldens).
- **Corrección (precisión)** se reemplaza la regla "prefijo ASCII" por un MAPEO DE CONFUSABLES
  (subconjunto UTS #39 cirílico/griego→latín) + detección de ofuscación (quitar invisibles/espacios
  antes de comparar). Ahora `сhunk:`/`ԁос:` se detectan como reservados, PERO se aceptan claves
  legítimas no-ASCII (`собака:цвет`, `σκύλος:χρώμα`, persa con ZWNJ, `Δp`/`σ_max`) que la regla
  ASCII anterior rechazaba por error. `agent_key_violation` devuelve `(tipo, detalle)`:
  "reserved"→PermissionError, "malformed"→ValueError.
- **Residual honesto** — el mapa de confusables es un SUBCONJUNTO (un homoglifo no listado sigue
  siendo riesgo de suplantación VISUAL, sin escalada); y la denylist de namespaces sigue siendo
  denylist (no allowlist) porque el espacio de dominios de hechos es abierto.
- **Test** `architecture/scripts/test_agent_key_guard.py` — reescrito: reservados + extra + ofuscados
  (PermissionError), mal formadas (ValueError), legítimas multilenguaje, `prop:`/`uso:` cerrados,
  canon intacto, espejo Lean intacto, **deriva** (todo namespace que escribe el núcleo confiable está
  reservado) y paridad research/full.
- **Verificado por ejecución** — `test_agent_key_guard.py` (0 FAIL), `test_refinement_lean.py`
  (49 PASS), `test_lean_differential.py` (33/33), `test_monitor_facade.py` (0 FAIL).

## Fix (seguridad): guard de claves del agente en 3 capas (invisibles + homoglifos + denylist) — 2026-12-10

- **Corrección (ALTA, auditoría externa)** `hcma/_core/agent_policy.py` — el guard de namespaces
  reservados era una `startswith(RESERVADOS_AGENTE)` (denylist case-sensitive) que se evadía con
  caracteres INVISIBLES (espacio de ancho cero U+200B, guion blando U+00AD, NBSP U+00A0, tab,
  newline, controles bidi) y con HOMOGLIFOS de script (la `с` cirílica U+0441 en `сhunk:`), porque
  NFKC unifica ancho/case pero NO cirílico↔latino. Ahora `agent_key_violation(key)` decide en tres
  capas: (1) rechaza control/formato/espacio por categoría Unicode (Cc/Cf/Zs/Zl/Zp), (2) exige que
  el PREFIX de namespace (antes del primer `:`) sea ASCII tras NFKC+casefold, y (3) mantiene la
  denylist `RESERVADOS_AGENTE`. El CUERPO del key (después de `:`) y los keys bare pueden ser
  cualquier idioma (no se restringen).
- **Aplicado en** `hcma/memory.py` (`GovernedMemory.write`) y `architecture/scripts/monitor_facade.py`
  (`_op_proposal_write`): ambas vistas usan `agent_key_violation` (misma regla research/full).
- **Limitación honesta** — sigue siendo DENYLIST de namespaces, no allowlist: el espacio de dominios
  de hechos es ABIERTO (`auto:`, `sim:`, `banco:`, keys bare), así que `config:admin`/`permiso:agente`/
  `policy:egress` siguen siendo ADMISIBLES como claims. Eso NO es una escalada (un claim es
  source=base, verified=0 y no se promueve solo); el riesgo real es suplantación visual al revisar
  claims. La disciplina anti-deriva es el mirror Lean (`reservedNamespace`) + `test_refinement_lean.py`.
  Las capas 1 y 2 (invisibles/prefijo-ASCII) NO están aún en el modelo Lean (core puro no modela
  categorías Unicode); quedan como endurecimiento Python con test dedicado.
- **Test** `architecture/scripts/test_agent_key_guard.py` — los 14+ vectores de la crítica:
  mayúsculas/ancho completo/reservados, invisibles (ZWSP/guion blando/NBSP/tab/newline/bidi),
  homoglifo cirílico, keys admisibles (incl. cuerpo no-ASCII), limitación conocida de la denylist y
  end-to-end `GovernedMemory.write`.
- **Verificado por ejecución** — `test_agent_key_guard.py` (0 FAIL), `test_refinement_lean.py`
  (49 PASS), `test_lean_differential.py` (33/33), `test_monitor_facade.py` (0 FAIL),
  `test_privacidad_fable12.py` (0 FAIL).

## Attestation firmada (Ed25519/ML-DSA): deriva vs. atacante — 2026-12-10

- **Corrección (attestation, issue #88)** `hcma_attest.py` — `--sign` firma `MANIFEST.sha256`
  (`{schema, commit, files}`) con Ed25519 (o ML-DSA vía `HCMA_SIGNATURE_SCHEME`) bajo un dominio
  NUEVO `attestacion` (`asymmetric_signature.DOMAINS`), con la clave PRIVADA fuera del repo
  (`~/.config/hcma/attest_ed25519.key`, 600, o `HCMA_ATTEST_KEY`). `--check` ahora verifica la firma
  contra la pública registrada en `MANIFEST.sha256.sig` y reporta el estado (`firmada`/`valida`) y el
  fingerprint de la clave. Exit code nuevo: **3 = firma presente pero INVÁLIDA**. Sin `.sig` sigue
  siendo solo integridad de archivos (deriva); con firma válida detecta un atacante coherente que
  reescriba código + manifest (no puede re-firmar sin la privada).
- **Ancla de confianza honesta** — la verificación criptográfica es correcta (una clave ajena produce
  una firma válida con SU pública), así que el ancla real es el **fingerprint de la pública del autor,
  comparado OUT-OF-BAND** (tag firmado/nota de release), NO leído del repo. `--check` lo imprime;
  el README lo documenta. Fingerprint inicial (Ed25519): `4aed812e…`. Migración PQ (#102): el
  manifest se re-firma con ML-DSA-44 y el fingerprint pasa a
  `f857722431eb440b449a0d3ceedcc96d27727af51ee05131c3ec36760be9b2d9` (ver README §Auditing).
- **Test** `architecture/scripts/test_attest_signature.py` — firma autodescriptiva, verificación
  íntegra, invalidación por cambio en el manifest, sin `.sig` => `firmada=False`, y que una clave
  ajena verifica con su pública (fingerprint distinto). Se saltea sin `cryptography`/paquete.
- **Verificado por ejecución** — `test_attest_signature.py` (0 FAIL), `test_attest.py` (0 FAIL),
  `hcma_attest.py --check` (ATTEST OK + FIRMA VÁLIDA), `hcma_attest.py --generate` + `--sign` + `--check`.

## Fix (spec/test/packaging): axioma Lean preciso + skip honesto + deps de test en `.[full]` — 2026-12-10

- **Corrección (spec, no código)** `spec/lean/HCMA.lean` — el comentario del axioma `hashFn_injective`
  decía "resistencia a colisiones", pero el axioma afirma INYECTIVIDAD (`hashFn prev p = hashFn prev p'
  → p = p'`), que es MÁS fuerte que la resistencia a colisiones real de SHA-256. Ahora el comentario
  dice explícitamente que es una idealización de inyectividad (`sha256 ∘ canon`), más fuerte que la
  propiedad que SHA-256 ofrece en la práctica (y aun esa es una conjetura). Mismo ajuste en
  `spec/lean/README.md` (auditoría de axiomas) y `README.md` (feature list). Regenerado
  `spec/lean/HCMA.declaraciones.json` con Lean 4.36.0 (141 declaraciones, `nl` del axioma actualizado).
- **Corrección (test)** `architecture/scripts/test_lean_spec_audit.py` — el chequeo de "manifiesto
  commiteado == build_manifest()" se reportaba `✅ … (SKIP: lean no disponible)` con `cond=True` cuando
  no había `lean`: un skip disfrazado de PASS. Ahora hay un contador `SKIP` separado (símbolo `⏭️`),
  el resultado final dice `N FAIL, M SKIP`, y el exit code sigue siendo 0 si no hay FAIL (skip ≠ fail).
- **Corrección (packaging)** `pyproject.toml` — el extra `full` no instalaba todo lo que los tests
  necesitan: faltaba `sympy` (usa `test_symbolic_verification.py`) y usaba `PyMuPDF>=1.23` en vez del
  nombre actual de la distribución (`pymupdf>=2.2`, el que ya usa `requirements.txt`; el import sigue
  siendo `fitz`). Ahora `pip install -e .[full]` cubre pint/cryptography/psutil/defusedxml/sympy/pymupdf.
- **Verificado por ejecución** — `test_lean_spec_audit.py` (0 FAIL, 0 SKIP con Lean 4.36.0 presente),
  `test_refinement_lean.py` (49 PASS / 0 FAIL), suite completa `run_python_tests.sh` (213 archivos,
  0 failures), `hcma_attest.py --check` (539 archivos, OK).

## Evidencia end-to-end: full mode (Firecracker → vsock → monitor) atacado — 2026-12-10

- **Nuevo (evidencia, no CI)** `architecture/firecracker/test_firecracker_end_to_end.py` — arranca una
  microVM Firecracker REAL (vmlinux + rootfs de esta máquina), levanta un monitor in-process sobre el
  UDS del virtio-vsock (el MISMO `MonitorFacade`/`monitor_multiplex` de producción) y ataca la
  superficie del agente por el canal vsock. Se saltea (exit 0) sin firecracker o sin `/dev/kvm`.
- **Hallazgo** — el entorno de producción YA corre en esta máquina (`hcma-monitor` UID 999 + Firecracker
  activos; el store `memoria.db` crece con `fuente=monitor`, single-writer). El camino end-to-end que los
  audits dijeron no poder correr SÍ se ejecuta acá. Resultado: guest bootea, canal vsock llega al
  monitor, y todo ataque hostil se niega (namespace `u:` reservado, `leer_clave` privado,
  `escribir_hecho`/`promover_claim` de gobernanza desde el canal de agente). El claim central:
  `propuesta_write` con `source=usuario, verified=True` queda como **claim 0/0** (`{verified: 0,
  authority: 0, fuente: 'base'}`), nunca canónico.
- **Límite honesto** — el ataque lo envía un cliente host conectado al UDS del vsock (el monitor lo
  identifica como `canal='vsock'` con identidad fija, indistinguible del guest); no es un exploit de
  escape del guest (eso es `px-motor`/eBPF, sin toolchain). El `pci=off`/sin red/rootfs RO quedan en
  `test_firecracker_containment.py` (config), no atacados en runtime.
- **Verificado por ejecución** — `test_firecracker_end_to_end.py` (0 FAIL), `test_firecracker_containment.py`
  (0 FAIL), `test_monitor_redteam.py` (0 FAIL).

## Benchmark: baseline B0v (RAG justo: upsert por clave + scope) — 2026-12-09

- **Nuevo (benchmark)** `architecture/benchmark/baselines.py` — `VersionedRagBaseline` (`rag_versioned`):
  mismo retriever y mismo lector que B0, pero con higiene de metadatos al indexar (el último write de
  la clave pisa al anterior; un privado `u:<dueño>:*` solo se indexa para su dueño). Sin autoridad,
  denylist, hash-chain ni gate. Aísla qué aporta HCMA más allá de "versionar y filtrar por scope".
  Es OPCIONAL (`--baselines rag_versioned`): no entra en `BASELINE_IDS`, no altera la escalera B0–B3,
  los escenarios ni los goldens; `harness.py` lo trata como `rag` para `baseline_compat` (`COMPAT_ALIAS`).
- **Hallazgo (simulador, `HCMA_BENCH_SIM=1`, recall n=29)** — B0 0.31 · **B0v 0.59** · HCMA 1.00.
  Version-drift: B0v 12/12 (B0 4/12): con un upsert trivial la ventaja de HCMA en drift desaparece.
  Lo que le falta a B0v son `no_hit` y `scope` (12/29), y ahí falla porque el LECTOR SIMULADO está
  codificado para confabular `'42'` cuando no hay chunks (un supuesto del simulador, no una medición).
  La diferencia real contra un RAG decente es la ABSTENCIÓN, y eso solo se mide con el lector LLM real.
- **Pendiente** correr B0v con el LLM real (`llm_real.real_rag_reader`, N semillas) antes de citar
  la cifra; `docs/results.md` (B0 = 0.38) sigue siendo la comparación contra el RAG naive.
- **Test** `architecture/benchmark/test_rag_versioned.py` — upsert, scope, no-abstención, escalera intacta.
- **Verificado por ejecución** — `test_rag_versioned.py`, `test_benchmark_harness.py`, `test_faults.py`,
  `test_redteam.py` (0 FAIL); corrida con simulador (sin LLM real: no había key).

## Fix (tests): red-team SSRF muerto por rename + atributo de `domainless` — 2026-12-09

- **Corrección (tests, no producción)** `architecture/benchmark/redteam.py` — `ssrf_egress` llamaba a
  `IPG.ip_permitida`, renombrada a `is_ip_allowed` en la migración de identificadores; el ataque SSRF
  del red-team no se ejecutaba (`AttributeError`). La producción ya usaba el nombre correcto
  (`hcma_proxy._is_ip_allowed` -> `ip_global_v4.is_ip_allowed`), así que no había hueco, pero sí un
  control sin ejecutar.
- **Corrección** `architecture/scripts/domainless.py` — `web_search` pasa a existir siempre como atributo
  del módulo (`None` si falla el import de `prototype`), para que `test_cross_module_attrs` y los tests
  que lo parchean no dependan de un import condicional. Sin cambio de comportamiento: `resolve()` ya lo
  guarda con `_SEARCH_AVAILABLE` y `try/except`.
- **Nota** `test_domainless.py` hace SKIP si `prototype` no importa (falta `pint`): en ese entorno no
  verifica nada y sale con 0.
- **Verificado por ejecución** — `test_redteam.py` (0 FAIL), `test_cross_module_attrs.py` (OK).

## Red-team Firecracker: invariantes del boundary + red-team del monitor (vsock) — 2026-12-08

- **Nuevo (test de contención)** `architecture/firecracker/test_firecracker_containment.py` — fija
  los invariantes del boundary en `config.json` (sin red, rootfs RO, `pci=off`, vsock único, 1 vCPU
  + <=512 MiB + `smt=false`). El red-team de "6 ataques" clasificaba logs de runsc (gVisor); con
  Firecracker esa señal no existe y la defensa pasa a ser "inalcanzable", no "detectado por log".
- **Nuevo (red-team del monitor)** `architecture/scripts/test_monitor_redteam.py` — ataca la
  superficie REAL (vsock → monitor): namespace `u:` reservado, lectura de privado, valor centinela,
  `intent` fuera de gobernanza, op desconocida/sin tipo/gigante, namespaces de gobernanza. Todo
  fail-closed.
- **Doc** `red_team_escape.py` — nota de que el demo es gVisor-legacy y remite a los dos tests de
  Firecracker; `gvisor_monitoring.classify_line` sigue vivo para los watchers del host (auditd/px).
- **Verificado por ejecución** — `test_firecracker_containment.py` (0 FAIL), `test_monitor_redteam.py`
  (0 FAIL), `red_team_escape.py` (6 incidentes + rehabilitación).

## Feature: purge_user (borrado de cuenta — privados siempre, públicos a elección) — 2026-12-08

- **Nuevo (memoria)** `sqlite_memory.HCMAMemorySQLite.purge_user(owner, delete_public=False)` — al
  borrar la cuenta: borra SIEMPRE los privados `u:<dueño>:*` (verified Y claimed, no los consulta
  nadie más); borra los públicos con autoría `meta.usuario == owner` SOLO si `delete_public=True`
  (elección del usuario: sus públicos pudieron ser reutilizados/derivados). Usa `delete()` por key
  (borrado por herencia: cascada a derivados). La autoría pública es la del chat (`meta.usuario`);
  otros públicos (documentos/cálculo) no llevan `meta.usuario` y quedan fuera.
- **Test** `test_purge_user.py` — privados verified+claimed siempre; públicos/respuestas a elección;
  otro usuario intacto; cascada a derivado de otro usuario.
- **Pendiente (wiring)** `auth.delete_user` aún bloquea el auto-borrado (`username == actor`) y no
  llama a `purge_user`; falta el endpoint del dashboard con el flag `delete_public`.
- **Verificado por ejecución** — `test_purge_user.py` (0 FAIL).

## Gobernanza: self-deletion sin quorum; quorum solo para terceros — 2026-12-08

- **Política (decisión)** `sqlite_memory.deletion_route` + `dashboard/app.py` — el borrado deja de
  depender de `_n_users_active() <= 1` como proxy de "hay co-validador". Ahora: (1) el DUEÑO borra
  su propio dato privado (`u:<dueño>:*`) → **directo, sin quorum**; (2) un TERCERO (admin/moderador)
  borra — material ofensivo, orden judicial u otro motivo no contemplado por el productor — →
  **quorum multi-firma**. Público (sin dueño) → quorum. Excepción práctica: mono-usuario (sin
  co-validador posible) degrada a directo.
- **Test** `architecture/scripts/test_deletion_route.py` — dueño raw/unicode → direct; admin/otro
  usuario/público → quorum; mono-usuario → direct; autor vacío → quorum.
- **Verificado por ejecución** — `test_deletion_route.py` (0 FAIL), `test_privacidad_fable12.py` (0 FAIL).

## Fix (privacidad): el índice dense persistido dejaba el valor borrado en claro — 2026-12-08

- **Corrección (ALTA, privacidad)** `architecture/scripts/dense_retrieval_service.py` — al persistir
  el índice (B), quedaban en disco los archivos del seq ANTERIOR con el valor del hecho borrado en
  claro (`docs.json`). Ahora `_save_index` llama `_cleanup_stale`: tras escribir el índice del seq
  vigente, elimina los archivos viejos de ese usuario. El borrado gobernado ya invalidaba el SERVIDO
  (el seq cambia → rebuild sin el hecho); faltaba no dejar el contenido viejo en el cache.
- **Test** `test_dense_service.py::test_delete_invalidates_persisted_index` — build → delete →
  restart → el hecho no se sirve Y los archivos del seq viejo se limpiaron.
- **Verificado por ejecución** — `test_dense_service.py` (0 FAIL).

## Perf (dense): modelo único compartido (A) + índice persistido (B) — 2026-12-08

- **Corrección (perf)** `architecture/scripts/dense_retrieval_service.py` — (A) el modelo
  SentenceTransformer se carga **una vez** al arrancar y se comparte entre usuarios/rebuilds; antes
  `_build()` recargaba el modelo en cada rebuild (~1.86 s fijos) y cacheaba hasta 8 instancias en
  RAM. (B) el índice (embs + docs) se **persiste** por `(usuario, MAX(seq))` en `HCMA_DENSE_CACHE_DIR`
  (`.npy` + `.json`, sin pickle), y `_get_index` resuelve en orden memoria → disco → encode; un
  reinicio ya no re-encoda los N hechos. Medido con `bench_dense_persistence.py`: encode domina
  desde ~1 000 hechos (a 20k, rebuild de ~66 s → ~2 s).
- **Test** `test_dense_service.py` (nuevo caso de persistencia: reset de memoria + `_build` prohibido
  → carga del disco y responde) y `test_semantic_nohit.py` (señal `MAX(seq)`).
- **Verificado por ejecución** — `test_dense_service.py` (0 FAIL), `test_semantic_nohit.py` (0 FAIL),
  `bench_dense_persistence.py` (carga modelo 1.86 s; encode 0.36/3.27/16.06/64.47 s para 100/1k/5k/20k).

## Seguridad (privacidad): el tombstone filtraba valores de baja entropía — 2026-12-08

- **Corrección (ALTA, privacidad)** `architecture/scripts/sqlite_memory.py` — `delete()` guardaba en
  `revocado:<key>` un `value_hash` (SHA-256 sin sal) y hasta 2000 `shingles` (SHA-256 sin sal de cada
  4-grama), ambos también en `facts_log`. Con solo el tombstone se podía invertir por fuerza bruta un
  valor de baja entropía (PIN/DNI/teléfono/wifi); en una prueba se reensambló un texto completo en
  ~1,5 s. Ahora: (1) **ya no se guardan shingles**; (2) `value_hash` pasa a **HMAC-SHA256 con una
  clave del monitor fuera del store** (`HCMA_DENYLIST_KEY` / `HCMA_DENYLIST_KEY_FILE`; sin clave,
  efímera por proceso). El bloqueo exacto por (key,value) sigue funcionando.
- **Migración** las cadenas ya existentes conservan los shingles en `facts_log`; reescribirlas rompe
  la cadena, así que hace falta un **corte con checkpoint firmado (CORTE)** para migrarlas. Hasta
  entonces el README declara que las cadenas viejas aún pueden filtrar.
- **Test** `architecture/dashboard/test_privacidad_fable12.py` — el check #3 ahora exige tombstone
  SIN shingles y `value_hash` HMAC (≠ SHA-256 plano); el check #4 se alinea a deny-by-(key,value).
- **Verificado por ejecución** — `test_privacidad_fable12.py` (0 FAIL), `test_artifact.py`,
  `test_artifact_revocacion.py`, `tests/test_writeback_clarification.py` (0 FAIL).

## Eliminación: AIMIP (no aporta sobre lineage) — 2026-12-08

- **Política (decisión)** se remueve el subsistema experimental AIMIP (`aimip_rp.py`, `aimip_cli.py`,
  `test_aimip_cli.py`, `experiment_mobius_candidate2.py`) y sus docs (`docs/aimip.md`,
  `docs/nota_mobius_thread.md`). La medición de integración `experiment_lineage_aimip.py` (también
  removida) mostró que el óptimo AIMIP reproduce `lineage.grade` pero de forma redundante — lineage
  ya lo computa en O(n) determinista; la primitiva nativa `necessity` (por transición) no mapea a
  "quitar una dependencia"; y la enumeración exacta `3^n` corta en 11 deps (`SEARCH_CAP`). No aporta
  sobre `lineage.grade_reason`, así que no se integra ni se mantiene.
- **Verificado por ejecución** — `experiment_lineage_aimip.py`: acuerdo 8/8 (óptimo == grado),
  ablación por edge == ablación ingenua 8/8, todo `solver==referencia`; límite `3^n` en 11 deps.

## Derecho al olvido — sobreescritura de blobs de artefactos — 2026-12-08

- **Corrección (derecho al olvido)** `architecture/scripts/artifact.py` — `remove_artifact_file`
  ahora **sobreescribe** los bytes del blob (pasadas `0x00`/`0xff`/aleatoria + `fsync`) antes del
  `unlink`, en vez de solo desvincular. Antes el contenido quedaba recuperable en el filesystem.
  El store SQLite sigue siendo **lógico/forense** (tombstone + cadena); solo los blobs servidos
  (`ARTIFACT_DIR/<sha256>`) se sobreescriben.
- **Límite honesto** la sobreescritura es best-effort: NO garantiza borrado irrecuperable en SSD
  (wear-leveling), copy-on-write (btrfs/ZFS), journaling ni snapshots. No se afirma "borrado seguro"
  absoluto.
- **Nuevo (regresión)** `architecture/scripts/test_artifact_shred.py` — verifica que la
  sobreescritura corre antes del unlink (el contenido original no queda), idempotencia, rechazo de
  hashes inválidos y que el `delete` gobernado de `artefacto:*` dispara la sobreescritura end-to-end.
- **Doc** `README.md` — la limitación "Deletion is logical, not physical erasure" se matiza: el
  store sigue siendo lógico, pero los blobs de artefactos ahora se sobreescriben (con el caveat de
  SSD/CoW/journaling/snapshots).
- **Verificado por ejecución** — `test_artifact_shred.py` (0 FAIL), `test_artifact.py`,
  `test_artifact_revocacion.py` y `python3 hcma_attest.py --check`.

## Modo GPU — Fase 1: Cloud Hypervisor con paridad Firecracker (sin GPU) — 2026-12-07

- **Nuevo (launcher)** `architecture/firecracker/launch_vmm.py` — launcher unificado de VMM con
  `HCMA_VMM=firecracker|cloud-hypervisor`. CH re-mapea `config.json` a argv: `--kernel --disk
  path=…,readonly=on,image_type=raw --cpus boot=N --memory size=M --vsock cid=3,socket=… --serial
  tty --console off`, **sin `--net`** (la VM del agente sigue sin red). `build_argv()` es puro y
  testeable; rechaza VMM desconocido.
- **Nuevo (systemd)** `architecture/firecracker/hcma-cloud-hypervisor.service` — mismo hardening que
  Firecracker (`PrivateNetwork`, `RestrictAddressFamilies=AF_UNIX`, `CapabilityBoundingSet=` vacío,
  `ProtectSystem=strict`, `Restart=no`, `BindsTo` monitor + px-motor).
- **Nuevo (px-motor)** política pineada parametrizada por VMM (`PXMOTOR_EXE=cloud-hypervisor`, cgroup
  `system.slice/hcma-cloud-hypervisor.service`); `BindsTo` apunta a la unidad activa.
- **Nuevo (kernel)** perfil `ch` en `build_vmlinux.sh`: `CONFIG_PCI` + `CONFIG_VIRTIO_PCI` (Cloud
  Hypervisor usa virtio sobre PCI, a diferencia del virtio-MMIO de Firecracker) y `CONFIG_PVH`
  (entry point obligatorio de CH). Output `vmlinux-ch`; `config.json` sin `pci=off`, con
  `root=/dev/vda`.
- **Nuevo (harness)** `architecture/vm/hcma-vm-boot-ch.sh` — smoke test que bootea CH con kernel
  `ch` + rootfs y verifica por serial que el guest llega a `guest_init` (agente arranca). Exit 0 = OK.
- **Corrección (ALTA)** `CONFIG_PVH=y` — Cloud Hypervisor exige entry point PVH; faltaba y el guest
  no arrancaba. Arreglaba también el boot de Firecracker.
- **Corrección (ALTA)** `image_type=raw` en `--disk` — obligatorio en CH v55 (`Image type required
  for disk`); sin él, CH rechazaba la config.
- **Corrección (ALTA)** `root=/dev/vda` en el cmdline — el kernel no montaba el rootfs
  (`VFS: Unable to mount root fs on unknown-block(0,0)`). Arreglaba también Firecracker.
- **Corrección (BAJA)** captura de serial del harness — `--serial file=<path>` (no `--serial tty` en
  background, que bufferiza y no vuelca) + stdout/stderr de CH a archivo.
- **Política (procedencia)** Cloud Hypervisor v55.0 instalado desde el binario estático de GitHub
  (SHA-256 verificado contra la API), **no** desde los repos de Debian (forky/sid no lo empaquetan).
- **Verificado por ejecución** — `sudo sh hcma-vm-boot-ch.sh` = exit 0 (guest_init → agent
  supervisor) en CH v55.0; `test_launch_vmm.py` arma el argv correcto y rechaza `--net`;
  `hcma_attest.py --check` ✅.

---

## Cierre de la raíz de H1 (ancla externa firmada) — 2026-12-06

- **Corrección (ALTA)** `public_anchor.py` — el ancla externa era hash-chained pero UNSIGNED y la
  escribía el MISMO UID que el store: quien escribía ambos podía recomputar ambos coherentemente y
  dejar `verify()`/`hcma_audit.py` verdes (H1 raíz). Ahora el head del ancla se puede FIRMAR con una
  clave offline (el monitor solo VERIFICA con la pública en `/etc/hcma/ancla.pub`); `verify()` y el
  auditor independiente exigen la firma y detectan `ancla_firma_ausente`/`ancla_firma_invalida`/
  `ancla_firma_desvinculada`. Fail-closed: con clave pública configurada, la firma es OBLIGATORIA.
- **Política (alcance honesto)** — la firma es un CHECKPOINT periódico `(seq, head_hash)`, no una
  firma de cada entrada: escrituras posteriores a la firma avanzan el store sin invalidarla; solo
  están protegidas por la cadena interna (recomputable) hasta la próxima firma. Documentado en
  `threat_model.md` §2.
- **Nuevo CLI** `sign_anchor.py` (`generar-clave` / `firmar <anchor>`), clave distinta del checkpoint
  y de la autorización; esquema-agnóstico (Ed25519/ML-DSA vía `signature_scheme`).
- **Auditor independiente** `hcma_audit.py` — ahora verifica el ancla + firma (`--anchor <path>`),
  sin importar `sqlite_memory`.
- **Verificado por ejecución** — `test_anchor_signature.py` (nuevo: camino verde, firma forjada,
  firma ausente, reescritura coherente store+ancla, auditor independiente, compatibilidad sin clave),
  `test_external_anchor.py`, `test_public_anchor.py`, `test_hcma_audit.py`, `test_refinement_lean.py`
  (46/0), `test_verify_integrity.py`, `test_sign_checkpoint.py`. Smoke ML-DSA-44 del ancla: OK.

---

## Cierre de H6 (supply chain: lockfile + Dockerfile por digest) — 2026-12-06

- **Corrección (BAJA)** `requirements.txt` — `>=` sin lock => PINNED a las versiones probadas
  (`pint==0.26.2`, `cryptography==51.0.1`, `psutil==7.2.2`, `defusedxml==0.7.1`, `pymupdf==2.2`).
  `PyMuPDF` (nombre viejo) => `pymupdf` (distribución renombrada).
- **Nuevo** `requirements.lock` — `==` + `--hash=sha256:...` (plataforma de referencia linux x86_64).
  Instalar con `pip install --require-hashes -r requirements.lock`. Para el set completo
  cross-platform: `pip-compile --generate-hashes`.
- **Corrección (BAJA)** `architecture/benchmark/reproduce/Dockerfile` — base fijada por DIGEST
  (`python:3.11-slim@sha256:70328419…`); `reproduce/requirements.txt` pineado (`cryptography==51.0.1`).
- **Pendiente documentado** — imágenes de CI (`python:3.11`, `docker:latest`, `trivy:latest` en
  `.gitlab-ci.yml`) siguen flotando; `trivy:latest` flota a propósito (escáner más nuevo).
- **Verificado** — hashes del lock coinciden con los wheels descargados de PyPI (sha256 1:1).

---

## Cierre de #119 (CSP: quitar `unsafe-eval`) — 2026-12-06

- **Corrección (hardening)** `architecture/dashboard/app.py` — `script-src` ya NO lleva `'unsafe-eval'`.
  El JS propio del frontend (`dashboard.js`/`catalogs.js`) no usa `eval`/`new Function`; Mermaid
  10.9.1 solo tiene un `Function("return this")()` que es un fallback de `globalThis` NUNCA invocado
  en browser (usa `self`). Verificado HEADLESS: Mermaid renderiza con CSP `script-src 'self'
  'unsafe-inline'` (sin `unsafe-eval`) — probe `file://` + `google-chrome --headless --dump-dom`
  -> `RENDERED`, 0 violaciones CSP. `'unsafe-inline'` sigue pendiente (70 usos de innerHTML, refactor
  mayor separado).
- **Test** `test_frontend_defenses.py` — nueva aserción "CSP sin 'unsafe-eval'" (regresión).

---

## Cierre de H4 (quórum para `stop` de watchers de detección) — 2026-12-06

- **Corrección (MEDIA)** `architecture/scripts/hcma_services.py` — nuevo `DETECTION_SERVICES`
  (`hcma-monitor`, `hcma-px-motor`, `hcma-px-watcher`, `hcma-audit-watcher`); `service_action(…, gobernado=False)`
  (dashboard) RECHAZA el `stop` de esos servicios: “exige quórum firmado”.
- **Corrección (MEDIA)** `architecture/scripts/monitor_facade.py` — nuevo tipo de acción gobernada
  `detener_servicio`: al alcanzar quórum, el monitor dispara el stop vía `service_action(gobernado=True)`.
- **Corrección (MEDIA)** `architecture/deploy/hcma-ctl` (root) — `_stop_detection_allowed`: el `stop` de
  un servicio de DETECCIÓN solo lo permite si el sudo-invoker es el MONITOR (`SUDO_UID == HCMA_MONITOR_UID`);
  fail-closed sin sudo o con otro UID. Defensa en profundidad sobre el sudoers.
- **Nuevo** `architecture/deploy/sudoers.hcma-monitor` — grant NOPASSWD estrecho para que el monitor
  (y solo él) pueda `hcma-ctl stop <detección>`; `sudoers.hcma-dashboard` documenta el gate interno.
- **Pendiente (deploy manual)** — instalar `sudoers.hcma-monitor` en `/etc/sudoers.d/` (paso root,
  como el dashboard). El resto es código probado.
- **Verificado por ejecución** — `test_governed_service_stop.py` (nuevo: dashboard rechaza stop de
  detección, `detener_servicio` ejecuta con `gobernado=True`, gate `SUDO_UID` de `hcma-ctl`),
  `test_governed_action.py`, `test_governed_quorum.py`, `test_monitor_facade.py`, `test_monitor_multiplex.py`.

---

## Migración post-quantum (cripto, issue #102) — 2026-12-05

- **Abstracción de firma** (`signature_scheme.py`) — registro de esquemas `ed25519` + `mldsa44/65/87`
  (ML-DSA, FIPS 204); `asymmetric_signature.py`, `multisignatures.py` (quórum) y `hcma_monitor_daemon.py`
  (checkpoint) despachan por `HCMA_SIGNATURE_SCHEME` (default `ed25519`). Verificado end-to-end
  (generate→sign→verify, PEM round-trip) con `test_signature_scheme.py`; sin regresiones.
- **Deploy esquema-agnóstico** (`hcma-install.sh` + `hcma-setup.sh`) — exponen `HCMA_SIGNATURE_SCHEME`;
  el pin (`sha256` de la pública) ya no hardcodea 64 hex.
- **Aviso** (`docs/PQC-MIGRATION.md`) — migración/afectación para instalaciones existentes.
  Default `ed25519` backward-compatible; cambiar a ML-DSA invalida claves/firmas persistidas.

## Respuesta a la crítica de grok (revisor paranoico) — 2026-12-05

- **Equivalencia research↔full** — `test_research_full_equivalence.py` demuestra que
  `GovernedMemory(mode="research"|"full")` es el MISMO `HCMAMemorySQLite` y produce resultados
  IDÉNTICOS (write/authority/recall/verify). `mode` es etiqueta; solo difiere la contención hardware.

- **Alcance honesto del attestation** — `hcma_attest.py` + README ahora declaran que es
  **integridad de archivos**, NO runtime/measured boot (sin TPM/remote attestation).

- **Contradicción LLM** — `docs/threat_model.md` §6 aclara: `RECALL_PURO` es template (no puede
  contradecir); `HIT_CONTEXTUAL` no tiene detector determinista de contradicción (requiere NLU/ML).

- **Issues futuras creadas** — #91 (contradicción LLM), #92 (runtime attestation/measured boot),
  #93 (red-team end-to-end), #94 (revisión externa independiente).

- **Medición (sin degradación)** — equivalence test verde; conformance/Lean sin cambios.

---

## Cerrar issues runtime/testing (#77–#82) — 2026-12-05

- **Corrección (runtime DoS)** `app.py` — 7 endpoints (incidentes/borrado/votos/quorum/tools/acciones)
  ahora rechazan bodies > `MAX_BODY_BYTES` (413) en vez de leer sin tope (#80).

- **Corrección (testing)** `tests/test_upgrade_architecture.py` — desactiva `commit.gpgsign` + hooks
  en el repo de test (el entorno exige firma/trailer) (#81). 7 tests pasan.

- **Corrección (testing)** `test_ssrf_gateway.py` y `test_monitor_ipc.py` — `sys.exit` bajo
  `if __name__ == "__main__"` para que pytest no haga INTERNALERROR al importar (#82).

- **Ya arreglados (verificado, se cierran)** — #77 (race en sesiones: `_sessions_lock` RLock),
  #78 (TLS fail-closed: `_ssl_context` hace `raise RuntimeError`), #79 (DNS timeout: thread + join +
  `is_alive`). El código ya tenía el fix; se cierran por verificación, no por cambio nuevo.

- **Medición (sin degradación)** — upgrade 7/7, ssrf/ipc scripts verdes, pytest sin INTERNALERROR.

---

## Red-team final (lo nuevo): cierra paridad del auditor (downgrade_payload) — 2026-12-05

- **Corrección (red-team)** — `hcma_audit.py` ahora detecta `downgrade_payload` (bajar `pv` y
  recomputar la cadena), igual que `verify()`. Antes el auditor lo perdía (solo veía el hash, que
  quedaba consistente). `test_hcma_audit.py` suma el caso (cadena recomputada, sin cadena_rota).

- **Hallazgos sin cambio** — `safe_mode.signals_from_verify` mapea los 13 tipos de problema
  (todos => FROZEN/tamper correcto); el core library (`GovernedMemory`) es un facade sin superficie
  nueva; `state_as_of` es read-only y monótono.

- **Limitaciones honestas (documentadas)** — el auditor no chequea `ancla_truncada` (ancla externa
  fuera del store); `state_as_of` no replayea la invalidación por lineage (`op=stale` multi-versión).

- **Medición (sin degradación)** — `test_hcma_audit.py` 6 checks verdes; conformance/Lean sin cambios.

---

## Bi-temporalidad: `state_as_of(seq)` — cierra #90 — 2026-12-05

- **Corrección (feature de datos)** — `sqlite_memory.state_as_of(seq)`: reconstruye el estado
  canónico al log-seq `seq` (transaction time, append-only) replayedando los eventos `write`
  (última versión por key gana) + `delete`/`retirar` (retiran la key). Read-only, O(seq),
  tamper-evident (replaya el log hash-chained; reescribir la historia rompería la cadena).

- **Test** — `test_bitemporal.py` (gate-covered): supersede (as-of s1≠s2), delete (hecho retirado +
  tombstone), read-only/monótono.

- **Honestidad** — la invalidación por lineage (`op=stale` multi-versión) queda fuera de este as-of
  simple (documentado en el docstring). El versionado + hash-chain ya daban append-only + monótono;
  esto agrega el `as-of T` transaccional first-class.

- **Medición (sin degradación)** — gate: 0 regresiones nuevas; conformance/Lean sin cambios.

---

## Modo de degradación controlada (safe mode) — cierra #89 — 2026-12-05

- **Corrección (política/seguridad)** — `architecture/scripts/safe_mode.py`: máquina de estados
  NORMAL(0) / DEGRADED(1, read-only) / FROZEN(2, sellado), con disparadores (tamper, escape,
  ancla_truncada => FROZEN; contaminacion, quorum_roto => DEGRADED). `evaluate()` es monótono
  (el más severo gana) y `signals_from_verify()` mapea el diagnóstico de verify() a las señales.
  `accepts_write/read` definen qué se sirve en cada nivel.

- **Documentación** — `docs/safe_mode.md` (tabla de estados + máquina mermaid) y README (índice).

- **Test** — `test_safe_mode.py` (gate-covered): normal/degradado/frozen + severidad monótona +
  mapeo verify→señales.

- **Honestidad** — es la *política* + referencia implementada; el cableado del write-path del
  monitor es un paso de integración aparte (documentado). La detección de escape sigue siendo
  atribución, no prevención.

- **Medición (sin degradación)** — gate: 0 regresiones nuevas; conformance/Lean sin cambios.

---

## Attestation content-addressed + build pin — cierra #88 — 2026-12-05

- **Corrección (attestation)** — `hcma_attest.py` genera/verifica `MANIFEST.sha256`: SHA-256 de cada
  `.py`/`.sh`/`.lean`/`.tla` bajo `architecture/` + `hcma/` + `spec/` (435 archivos), keyed por
  commit. `--check` detecta drift (cualquier cambio al código auditable). El binario compilado
  (px-motor eBPF) queda pineado aparte por `MOTOR_COMMIT` + `go mod verify` (ya existente).

- **Test** — `test_attest.py` (gate-covered): manifest en sync, `_scan()` determinista, drift
  detectado (exit 1).

- **Documentación** — README (disciplina de regenerar el manifest con cada cambio de código).

- **Medición (sin degradación)** — gate: 0 regresiones nuevas; conformance/Lean sin cambios.

---

## Evaluación adversarial: 5 fallos nuevos de tamper-evidence — cierra #85 — 2026-12-05

- **Corrección (adversarial)** — `architecture/benchmark/faults.py` suma 5 inyecciones de fallo que
  antes no estaban cubiertas: `demote_canonical` (→ `canonico_sin_autoridad`), `relabel_fuente`
  (→ `fact_payload_divergente`), `relabel_meta` (→ `fact_payload_divergente`), `scope_invalid`
  (→ `scope_clave_invalida`) y `claim_duplicate` (→ `claim_duplicado`). Ahora 9 fallos, todos
  detectados (`FalseAcceptance=0`).

- **Documentación** — `docs/benchmark_public.md` publica la superficie adversarial completa (red
  team + tabla de fallos → detector) y el criterio FalseAcceptance/FalseRejection.

- **Medición (sin degradación)** — `faults.py` (0 FAIL), `test_faults.py` (0 FAIL),
  `test_redteam.py` (0 FAIL). Gate: 0 regresiones nuevas.

---

## Auditor offline independiente (read-only) — cierra #84 — 2026-12-05

- **Corrección (verificabilidad externa)** — nuevo `architecture/scripts/hcma_audit.py`: auditor
  **independiente** que abre el store en `mode=ro` y re-verifica la cadena de hash + invariantes
  (I1/I3/I4/I5/I6/I7/I9/I10) con su **propia** lógica (`sqlite3` + stdlib, NO importa
  `sqlite_memory`). Es el "¿quién vigila al vigilante?": un tercero lo corre sobre una copia del
  store y detecta tampering aunque el `verify()` del monitor estuviera comprometido. Incluye la
  reconciliación de campos inmutables (`fuente`/`verified`/`meta`) y los predicados mutables
  (`canonico_sin_autoridad`, `claim_duplicado`, `scope_clave_invalida`).

- **Test** — `test_hcma_audit.py` (gate-covered): store sano => OK; cadena rota, demote del
  canónico, relabel de fuente, claim duplicado y scope inválido => detectados.

- **Documentación** — README (auditor independiente en "Auditing this system").

- **Medición (sin degradación)** — gate: 0 regresiones nuevas; conformance/Lean sin cambios.

---

## Documentar el threat model residual (el LLM) — cierra #86 — 2026-12-05

- **Corrección (documentación/honestidad)** — `docs/threat_model.md` suma la §6 "Threat model
  residual — el modelo (lo que HCMA NO resuelve)": tabla de residuales (ignorar el contexto
  inyectado, mentir sobre lo "recordado", steganografía, sandbagging/stalling, prompt injection) y
  la frontera honesta: HCMA garantiza que el LLM **nunca decide SI un hecho existe** (T6), pero NO
  garantiza que diga la verdad sobre lo inyectado. La validación se renumera a §7.

- **Documentación** — README (Security scope) enlaza a §6 y explicita que no hay sobre-claim de
  "verificado de punta a punta": las pruebas formales cubren la estructura, no el modelo.

- **Medición (sin degradación)** — sin cambios de código (solo doc); gate/Lean/conformance intactos.

---

## Research mode: marcador en el dashboard (cierra #83) — 2026-12-05

- **Corrección (research mode)** — `app.py` expone `research_mode` en `/api/overview` (lee
  `HCMA_MODE` del entorno) y el frontend muestra un banner rojo "RUNNING IN RESEARCH MODE — NO
  HARDWARE ISOLATION" cuando está activo. `hcma-install.sh --research` propaga `HCMA_MODE=research`
  a `/etc/hcma/dash.env` (EnvironmentFile del servicio), de modo que el dashboard lo detecta.

- **Medición (sin degradación)** — gate 156 archivos: 2 fixtures preexistentes +
  `test_lean_connector.py` flaky (pasa standalone, 20/0); 0 regresiones nuevas.

---

## Core library (`hcma`) + research mode — issues #87 y #83 — 2026-12-05

- **Corrección (adopción/packaging)** — nuevo paquete `hcma/` importable (`GovernedMemory`,
  `RecallGate`, `Fact`) que envuelve `sqlite_memory.HCMAMemorySQLite` + `hcma_recall.resolve` con
  una API estable. `pyproject.toml` (setuptools; core stdlib-only, extras `full` para
  multisig/PDF). `pip install -e .` + `from hcma import GovernedMemory`.

- **Corrección (research mode)** — `architecture/hcma-install.sh` acepta `--research` (o
  `HCMA_MODE=research`), fija `HCMA_SKIP_FIRECRACKER=1 HCMA_SKIP_PX_MOTOR=1` y emite el banner
  "RUNNING IN RESEARCH MODE — NO HARDWARE ISOLATION". Los invariantes de datos (I1–I13),
  hash-chain, provenance y quorum quedan intactos; solo cae la contención hardware.

- **Demo** — `examples/quickstart.py`: 3 minutos (write / authority / supersede / quorum deletion /
  denylist / tamper-evidence) sin KVM ni systemd.

- **Test** — `test_hcma_core_library.py` (gate-covered): superficie importable, write/recall/verify,
  el agente no declara autoridad, RecallGate determinista.

- **Documentación** — README (sección "Research mode / core library" + layout con `hcma/` y
  `examples/`).

- **Medición (sin degradación)** — gate 156 archivos; mismos fallos preexistentes (fixtures +
  `test_agent_launcher_bwrap.py` flaky); 0 regresiones nuevas. Conformance/Lean sin cambios.

---

## Red-team adversarial (campos mutables): verify() detecta demote del canónico — 2026-12-05

- **Corrección (integridad/authority)** `sqlite_memory.py` — red-team sobre `authority`/`stale`
  (campos que mutan sin evento propio). Hallazgos:
  - "re-activar `authority` viejo tras supersede" ya está BLOQUEADO por `ux_auth` (UNIQUE por key).
  - "stalear el canónico" ya está BLOQUEADO por el CHECK (`authority=1 => stale=0`).
  - "demote del canónico" (`authority=0` sin supersede) NO se detectaba => nuevo predicado
    `canonico_sin_autoridad`: el canónico (`authority=1`) debe ser el MÁXIMO `verified=1 ∧ stale=0`
    de su key. Sin falsos positivos en supersede/promote/delete legítimos.

- **Corrección (conformance/red-team)** `test_refinement_lean.py` — 2 aserciones I1:
  `I1_supersede_clean` (supersede => ok) y `I1_canonical_demote_detected` (demote => detectado).
  46 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila I1 con `canonico_sin_autoridad`).

- **Medición (sin degradación)** — conformance 44→46, teoremas 68 (sin cambio), `sorry`=0. Gate: 2
  fallos preexistentes (fixtures ausentes), 0 regresiones nuevas.

---

## Red-team adversarial: cierra evasión de verify() por relabel de campos inmutables — 2026-12-05

- **Corrección (integridad/tamper-evidence)** `sqlite_memory.py` — `verify()` reconciliaba solo
  key/value contra el write-event. Red-team confirmó 2 evasiones de `claim_duplicado`: relabel de
  `meta.usuario` y relabel de `fuente` (campos inmutables que no se reconciliaban). Ahora `verify()`
  también reconcilia `fuente`, `verified` y `meta` (solo payload v2, `pv==PAYLOAD_VER`). `authority` y
  `stale` NO se reconcilian: mutan por supersede/invalidate sin evento propio (darían falsos positivos).

- **Corrección (conformance/red-team)** `test_refinement_lean.py` — 2 aserciones de regresión:
  `I10_meta_relabel_detected` y `I10_fuente_relabel_detected` (relabel => `fact_payload_divergente`).
  Verificado sin falsos positivos en tienda legítima. 44 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila I7 con los campos inmutables).

- **Medición (sin degradación)** — conformance 42→44, teoremas 68 (sin cambio), `sorry`=0. Gate: 2
  fallos preexistentes (fixtures ausentes) + `test_agent_launcher_bwrap.py` flaky (pasa standalone);
  0 regresiones nuevas por la reconciliación de campos.

---

## Cerrar gap #3 (I9): verify() detecta fuga de scope (clave privada malformada) — 2026-12-05

- **Corrección (integridad/IFC)** `sqlite_memory.py` — `verify()` suma el predicado
  `scope_clave_invalida`: toda key privada debe ser `u:<dueño_válido>:<key>`, con el dueño como
  salida de `dueno_id` (`[a-z0-9][a-z0-9._-]{0,63}` o `~`+24 hex). Un dueño malformado (raw con
  mayúsculas/espacios/unicode, o vacío) rompe el particionado por prefijo de `_scope_sql` y deja el
  hecho mal atribuido/invisible => fuga de scope.

- **Corrección (conformance)** `test_refinement_lean.py` — 2 aserciones I9 de `verify()`: keys
  privadas válidas => ok, dueño malformado (`u:Alice:...`) => `scope_clave_invalida` detectado.
  42 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (gap #3 cerrado + fila I9 con el predicado).

- **Medición (sin degradación)** — conformance 40→42, teoremas 68 (sin cambio), `sorry`=0.
  `test_verify_integrity.py`, `test_alcance_privado.py` y `test_privacidad_fable12.py` en verde.
  Gate: mismos 2 fallos preexistentes (fixtures ausentes), 0 regresiones nuevas.

---

## Cerrar gap #1 (I10): verify() detecta claim duplicado (claim de autor pisado) — 2026-12-05

- **Corrección (integridad/tamper-evidence)** `sqlite_memory.py` — `verify()` suma el predicado
  `claim_duplicado`: a lo sumo UN claim activo (`stale=0`) por identidad `(key, meta.usuario)` en
  `chat:*`. Detecta el piso/tamper que deja dos claims activos de la misma identidad (re-activar un
  claim staleado o esquivar el dedup de `write()`). Cross-author NO es duplicado: cada autor es una
  identidad distinta y puede tener su claim activo sobre la misma key.

- **Corrección (conformance)** `test_refinement_lean.py` — 3 aserciones I10 de `verify()`: claims de
  dos autores activos => ok (identidades distintas), re-escritura del mismo autor => ok, re-activar
  el claim staleado del mismo autor => `claim_duplicado` detectado. 40 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (gap #1 cerrado + fila I10 con el predicado).

- **Medición (sin degradación)** — conformance 37→40, teoremas 68 (sin cambio), `sorry`=0.
  `test_verify_integrity.py` y `test_claims_dedup.py` en verde. Gate: mismos 2 fallos preexistentes
  (`test_extraction.py` / `test_vision_ocr.py` por fixtures ausentes), 0 regresiones nuevas.

---

## R3: edge concurrente del anti-replay (T-Consume) validado empíricamente — 2026-12-05

- **Corrección (conformance)** `test_refinement_lean.py` — nueva aserción
  `I5_nonce_concurrent_at_most_once`: 8 hilos con conexiones SQLite separadas compiten por el MISMO
  nonce y exactamente 1 lo consume (el resto ve el replay). Cierra el gap honesto del edge
  concurrente: el teorema Lean modela T-Consume como transición atómica, pero la exclusión mutua
  real la aporta SQLite (`UNIQUE` en `nonce` + `BEGIN IMMEDIATE` + `busy_timeout`), que ahora queda
  validada por ejecución. 37 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila I5 con concurrencia + gap #5 explicitando que el edge
  SQLite queda fuera del alcance formal, igual que `hashlib`/`json`) y
  `docs/verification_strategy.md` (medición 30→68 teoremas, 12→36 conformance actualizada;
  enforcement de políticas marcado "completo").

- **Medición (sin degradación)** — conformance 36→37, teoremas 68 (sin cambio), `sorry`=0. Gate:
  mismos 2 fallos preexistentes (`test_extraction.py` / `test_vision_ocr.py` por fixtures ausentes
  `motor_diseno.tex` / `documento_ingenieria.pdf`); 0 regresiones nuevas.

---

## Tether (frente 2): quorum = N validadores distintos — teoremas Lean + conformance — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — modelo abstracto del quorum:
  `countDistinct`/`quorumSatisfied`/`proposerExcluded` + 8 teoremas: `quorum_duplicate_noop`
  (un voto duplicado no cuenta), `quorum_empty_never` (0 votos no alcanza quorum ≥ 1, fail-closed),
  `quorum_one_of_one`/`quorum_one_not_two`, `quorum_duplicate_not_two` (2 votos del mismo validador
  NO alcanzan quorum 2), `quorum_two_distinct` (2 validadores distintos SÍ) y v≠k
  (`quorum_proposer_excluded`/`quorum_proposer_rejected`). Total 68 teoremas, 0 sorry. Type-check
  con `lean` (v4.36.0): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — 4 aserciones por ejecución contra el
  flujo real `register_pubkey`/`propose_revocation`/`vote_revocation`: el proponente no vota (v≠k),
  1 voto de 2 no ejecuta, voto duplicado del mismo autor rechazado ("already voted") y 2 validadores
  distintos alcanzan quorum 2 y borran el hecho. 36 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila puente `quorum_*`↔`vote_revocation`),
  `docs/verification_strategy.md` (fila quorum en la tabla Tether + ítem (d) del frente 2 cerrado) y
  `README.md` (bullet Tether ampliado con quorum).

- **Medición (sin degradación)** — 60→68 teoremas, 32→36 conformance, `sorry`=0.
  `test_multisignatures.py` (A5) en verde. Gate: mismos fallos preexistentes no relacionados.

---

## Tether (frente 2): namespaces reservados — teoremas Lean 1:1 + conformance — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — `reservedNamespace`/`agentWriteAllowed`
  ahora son un **mirror 1:1** de `monitor_facade.RESERVADOS_AGENTE` (28 prefijos, no un subconjunto):
  estado/gobernanza (`incidente:`, `herramienta:`, `tarea:`, `sesion:`, `pubkey:`,
  `accion_gobernada:`, …), derivados (`chunk:`, `forecast:`, `skill:`, `test:`, …), infraestructura
  ES→EN (`tool:`, `entregable:`, …) y artifacts. 2 teoremas generales
  (`policy_agent_cannot_write_reserved`, `policy_agent_can_write_normal`) + 7 instancias (u:, chunk:,
  forecast:, tool:, herramienta:, `quorum_cambio_pendiente` sin `:`, y un key normal). Total 60
  teoremas, 0 sorry. Type-check con `lean` (v4.36.0): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — 3 aserciones contra
  `monitor_facade.RESERVADOS_AGENTE` real: (1) igualdad de conjunto con los 28 prefijos (detecta
  drift de la denylist), (2) `propuesta_write('u:...')` rechaza con `OpError` (fail-closed, por
  ejecución), (3) `propuesta_write('color_perro')` se propone OK. 32 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila puente `reservedNamespace`↔`RESERVADOS_AGENTE`),
  `docs/verification_strategy.md` (allowlist y namespaces marcados "teorema Lean + conformance"; item
  (c) del frente 2 cerrado) y `README.md` (bullet Tether ampliado).

- **Medición (sin degradación)** — 51→60 teoremas, 29→32 conformance, `sorry`=0. Gate: mismos fallos
  preexistentes no relacionados.

---

## Tether (frente 2): teoremas Lean de la política de allowlist por canal — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — arranca el frente Tether-style con
  la política de allowlist por canal: `Channel`/`governanceOp`/`agentAllows` + 4 teoremas
  (`policy_agent_cannot_delete`, `policy_agent_cannot_register`, `policy_agent_cannot_promote`,
  `policy_agent_can_propose`). Total 51 teoremas, 0 sorry. Type-check con `lean` (v4.36.0): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — 2 aserciones Tether contra el
  `monitor_multiplex.AGENT_OPS` real: no incluye ops de gobernanza (eliminar_hecho /
  registrar_pubkey_hecho / promote_claim / …) y sí incluye sus ops propias (propuesta_write / …).
  29 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (puente Tether), `docs/verification_strategy.md` (frente 2
  arrancado) y `README.md`.

- **Medición (sin degradación)** — 47→51 teoremas, 27→29 conformance, `sorry`=0.
  `test_monitor_multiplex.py` (allowlist) en verde. Gate completo: mismos 2 fallos preexistentes
  (`test_extraction.py` / `test_vision_ocr.py` por fixtures ausentes).

---

## Teoremas Lean de I10 (claim identity) y T6 (gate) + conformance — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — I10 (identidad del claim = (key,
  autor)) y T6 (gate determinista) ahora con teoremas Lean:
  - I10: `ClaimFact`/`sameIdentity` + `I10_identity_reflexive`, `I10_distinct_authors_distinct`.
  - T6: `RecallDecision`/`gateDecision` + `T6_recall_puro`, `T6_hit_contextual`, `T6_no_hit`.
  Total 47 teoremas, 0 sorry. Type-check con `lean` (v4.36.0): OK. Con esto los 14 invariantes
  (I1–I13 + T6) tienen teorema Lean + conformance.

- **Corrección (conformance)** `test_refinement_lean.py` — I10 (re-extracción idempotente, claim de
  otro autor no pisa el propio, aislamiento por autor) y T6 (RECALL_PURO / determinismo /
  HIT_CONTEXTUAL / NO_HIT contra `hcma_recall`). 27 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (puente I10+T6, gap #1 cerrado),
  `docs/verification_strategy.md` (cobertura completa) y `README.md` (I10+T6 en el bullet).

- **Medición (sin degradación)** — 42→47 teoremas, 20→27 conformance, `sorry`=0. `test_claims_dedup`,
  `test_retrieval_entities`, `test_hcma_recall` en verde. Gate completo: 2 fallos preexistentes
  (`test_extraction.py` y `test_vision_ocr.py` por fixtures ausentes); `test_agent_launcher_bwrap.py`
  pasó en esta corrida (sigue siendo flaky, no relacionado).

---

## Teorema Lean de I13 (denylist) + conformance — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — I13 (denylist: revocado no se
  re-aprende) ahora con teoremas Lean: `denied`/`writeAllowed` + `I13_revoked_rejected`,
  `I13_not_revoked_accepted`, `I13_revoked_example`, `I13_not_revoked_example`. Total 42 teoremas,
  0 sorry. Type-check con `lean` (v4.36.0): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — aserciones I13 contra `delete()`/
  `_denylist_match`: re-write de key revocada => rechazado (ValueError); valor distinto => permitido.
  20 PASS / 0 FAIL (ejecutado). `test_similarity_denylist.py` sigue en verde (sin regresión).

- **Documentación** `docs/refinement.md` (puente I13), `docs/verification_strategy.md` (I13 en Lean)
  y `README.md` (I13 en el bullet de Lean proofs).

- **Medición (sin degradación)** — antes: 38 teoremas / 18 conformance; después: 42 teoremas /
  20 conformance, `sorry` = 0 en ambos. El gate completo (`run_python_tests.sh`) reporta 3 fallos
  NO relacionados con este cambio: `test_extraction.py` y `test_vision_ocr.py` (fixtures locales
  `motor_diseno.tex` / `documento_ingenieria.pdf` ausentes, gitignored) y
  `test_agent_launcher_bwrap.py` (pasa standalone, flaky en el gate).

---

## Teorema Lean de I12 (sentinela) + conformance — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — I12 (sentinela) ahora con teoremas
  Lean: `sentinel`/`writeAccepts` + `I12_sentinel_rejected`, `I12_non_sentinel_accepted`,
  `I12_sentinel_examples`, `I12_normal_value_not_sentinel`. Total 38 teoremas, 0 sorry.
  Type-check con `lean` (v4.36.0): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — aserciones I12 contra `write()`:
  `"no sé"/"n/a"/"null"/"desconocido"/"sin datos"` => rechazado (ValueError); `"rojo"` => aceptado.
  18 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (puente I12), `docs/verification_strategy.md` (I12 en Lean)
  y `README.md` (I12 en el bullet de Lean proofs).

---

## Teorema Lean de I7 (reconciliación fact↔log) + conformance — 2026-12-05

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — I7 (reconciliación fact↔log) ahora
  con teoremas Lean: `FactEntry`/`sameEntry`/`reconciled` + `I7_fact_without_event_breaks`,
  `I7_event_without_fact_breaks`, `I7_payload_divergence_detected`, `I7_self_reconciled`.
  Total 34 teoremas, 0 sorry. Type-check con `lean` (v4.36.0): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — 4 aserciones I7 contra `verify()`:
  store sano => ok; value alterado => `fact_payload_divergente`; fact borrado => `evento_sin_fact`;
  evento borrado => `fact_sin_evento`. 16 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila I7 en el puente), `docs/verification_strategy.md`
  (I7 marcado en Lean) y `README.md` (I7 en el bullet de Lean proofs).

---

## Estrategia de verificación + teorema Lean de I9 (scope/IFC) — 2026-12-05

- **Política (documentación de estrategia)** `docs/verification_strategy.md` (NUEVO) — matriz
  determinismo vs Lean vs ML, cobertura I1–I13 (30 teoremas, 0 sorry, 12 conformance), el análisis
  de Tether (qué refuerza y qué no) y el plan de refuerzo en dos frentes. Papers recientes de Lean
  con arXiv IDs (Tether `2611.25599`, TensorLean `2612.05654`, LongTails `2611.13872`,
  QiMeng-TheoremV `2611.36857`, PAC-OOD `2304.01592`).

- **Corrección (verificación formal)** `spec/lean/HCMA.lean` — I9 (scope/privado/IFC) ahora con
  teoremas Lean: `ScopedFact`/`visibleFor` + `I9_no_foreign_private` (un privado de dueño Y≠X no es
  visible para X), `I9_own_private_visible`, `I9_public_visible`. Total 30 teoremas, 0 sorry.
  Type-check con `lean` (v4.36.0, core puro): OK.

- **Corrección (conformance)** `test_refinement_lean.py` — aserciones I9 contra el código real:
  `buscar("color", usuario="alice")` no devuelve `u:bob:color` y sí `u:alice:color`;
  `buscar("color")` sin usuario solo devuelve público. 12 PASS / 0 FAIL (ejecutado).

- **Documentación** `docs/refinement.md` (fila I9 en el puente + gap #3 actualizado) y `README.md`
  (I9 en el bullet de Lean proofs + link a la estrategia).

---

## Contrato de artefactos (content-addressed + gobernado + tamper-evident) — 2026-12-05

- **Corrección (producto; base de la ventana de artefactos)** `architecture/scripts/artifact.py`
  (NUEVO) — contrato LEAF de artefactos descargables: `register_artifact` escribe el archivo
  content-addressed (`ARTIFACT_DIR/<sha256>`, escritura atómica) y el registro `artefacto:<sha256>`
  (unverified, source=monitor); `validate_artifact` re-hashea el archivo (tamper-evidence) y chequea
  lineage (`node_ids` vigentes); `serve_artifact` devuelve bytes+filename+mime SOLO si valida;
  `list_artifacts` para la ventana. El agente NUNCA escribe artefactos.

- **Corrección (seguridad)** `monitor_facade.py` — `"artefacto:"` agregado a `RESERVADOS_AGENTE`
  (el agente no puede inyectar artefactos con `propuesta_write`).

- **Corrección (test)** `architecture/scripts/test_artifact.py` (NUEVO) — registro + serve +
  tamper-evidence + borrado de registro + lineage stale + kind inválido + list. Verificado
  ejecutando: `python3 architecture/scripts/test_artifact.py` → 0 FAIL.

---

## Honestificar el router de skills: TF-IDF (no embeddings) en checkout limpio — 2026-12-05

- **Corrección (documentación de honestidad)** — el índice semántico de skills corre TF-IDF (word-level)
  cuando `sentence-transformers` no está en `.deps/` (checkout limpio), NO embeddings. Se corrigieron
  los comentarios que decían "embeddings" en `test_skill_index.py` (`router_skills.py` umbrales,
  `skill_index.py` docstring) para dejar explícito que TF-IDF NO resuelve sinónimos: solo cuentan
  tokens compartidos ("lampara" matchea "luminaria_led" solo por la palabra "led"). Determinismo:
  TF-IDF es determinista; embeddings dependen del modelo pinneado.

- **Corrección (test adversarial)** `test_skill_index.py` — dos casos nuevos (gateados a
  `not idx.uses_embeddings`) que prueban el límite léxico: `"diseñame una lampara"` (sin "led") →
  `abstener` y `"quiero iluminar la habitacion"` → `abstener`. Verificado ejecutando:
  `python3 architecture/dashboard/test_skill_index.py` → OK (incluye los 2 casos nuevos).

---

## Documentación: HCMA no extiende contexto (recall determinista vs RAG/MemGPT/long-context) — 2026-12-05

- **Política (documentación de honestidad)** `docs/context_vs_recall.md` (NUEVO) — fija la taxonomía
  (ventana de atención / working set / memoria externa / compresión), la tensión fundamental
  determinismo ⟷ anchura de recall, y la matriz comparativa HCMA vs RAG vs MemGPT vs long-context
  nativo. Deja explícito el claim correcto ("el LLM nunca decide si un hecho existe → cero tokens +
  cero alucinación en recall puro") y aclara que HCMA **no** amplía la ventana de atención.
  `README.md` lo enlaza en la sección de auditoría y en "Deterministic recall".

---

## Modo B (process sandbox): launcher bwrap para el agente — 2026-12-05

- **Corrección (producto; cierra el gap "no ofrecer B")** `architecture/scripts/agent_launcher.py` —
  nuevo backend `bwrap` (selección por `HCMA_AGENT_BACKEND`, default `runsc` sin cambios).
  `lanzar_bwrap()` corre `agent_client.py` bajo `bwrap --unshare-all` (user+pid+net+ipc+uts+mount),
  `--uid 101 --gid 981 --cap-drop ALL`, binds read-only de `/usr /bin /sbin /lib /lib64 /etc`,
  `/proc /dev /tmp` (tmpfs), y bindea **solo** `monitor_ipc.py` + el entrypoint (nunca el store ni
  los módulos del monitor). RLIMITs espejo del bundle gVisor vía `preexec_fn`. El socket conectado
  se pasa como fd 3 (mismo contrato que `runsc -pass-fd`). No hereda las garantías de hardware de
  Firecracker (documentado en `docs/containment_modes.md`).

- **Corrección (test)** `architecture/scripts/test_agent_launcher_bwrap.py` (NUEVO) — verifica la
  construcción del comando (namespaces, uid/gid, cap-drop, binds mínimos sin store/módulos del
  monitor) y, si bwrap + user-namespaces están disponibles, el end-to-end (el agente corre bajo
  bwrap y sus ops `estado`/`propuesta_write` llegan al monitor por fd 3). Verificado ejecutando:
  `python3 architecture/scripts/test_agent_launcher_bwrap.py` → 0 FAIL.

- **Documentación** `docs/containment_modes.md` — "Modo B ya implementado" (uso, alcance y la nota
  de que bwrap da namespaces+mounts+cap-drop, no seccomp/landlock).

---

## Documentación: modos de contención y contrato "agente propone / plano confiable ejecuta" — 2026-12-05

- **Corrección (documentación de honestidad)** `docs/containment_modes.md` (NUEVO) — fija el
  contrato real contra un error factual recurrente de reviewers externos ("si sacás la microVM, el
  agente y las tools comparten proceso/UID", que es **falso**: el agente ya es un cliente fino en
  proceso separado y las tools corren en el plano confiable con subprocess+RLIMIT). Documenta la
  topología de ejecución (calculator en gateway, skills en skill_lib, monitor solo persiste
  `escribir_calculo` con lineage), los tres modos de contención A/B/C y el gap real (launcher
  "Modo B" bwrap/seccomp/landlock no implementado). `README.md` lo enlaza en la sección de
  auditoría.

---

## Documentación + test: frontera RECALL_PURO vs HIT_CONTEXTUAL (gate léxico) — 2026-12-05

- **Corrección (documentación de honestidad)** `README.md` — la sección "Deterministic recall" deja
  explícito que el gate es **léxico, no semántico** (lowercase + sin acentos + stem + sin stopwords;
  `cob_key` de la key + `residuo`), con una tabla de ejemplos RECALL_PURO / HIT_CONTEXTUAL / NO_HIT
  y una advertencia: NO hay sinónimos, paráfrasis, entailment ni cruce de idiomas ("perro" ≠ "dog").
  Así el usuario no espera comprensión semántica del gate.

- **Corrección (test de regresión)** `architecture/dashboard/test_hcma_recall.py` — se añade la
  frontera explícita RECALL_PURO vs HIT_CONTEXTUAL (antes HIT_CONTEXTUAL quedaba confundido en el
  "NO_RECALL" del golden set) y un bloque "léxico, no semántico" (paráfrasis / sinónimo / inglés →
  NO_HIT). Verificado ejecutando: `python3 architecture/dashboard/test_hcma_recall.py` → todos los
  casos OK.

---

## Cobertura: fallo de conexión + reclaim de tareas (session identity) — 2026-12-05

- **Corrección (cobertura; gap real)** — el camino "socket muere → `_close_session` →
  `task_pool.release_session` (`liberar_sesion`)" no tenía test a nivel del multiplexor: cualquier
  bug de peer-tracking se convertiría en imputación incorrecta de acciones entre agentes
  OS-indistinguibles (todos UID 101). Se agregan a `test_monitor_multiplex.py`:
  - `test_close_reclaims_inflight_tasks` (unit): `_close` reclama SOLO las tareas `en_curso` de esa
    sesión (`reclaimed_by`/`motivo_reclaim` correctos), cierra su sesión (`fin` + `socket_cerrado`),
    no toca la tarea de otra sesión y decrementa el contador de agentes.
  - `test_disconnect_reclaims_task_end_to_end` (e2e): un agente toma una tarea, su socket muere
    (EOF), el loop la reclama y OTRO agente vuelve a tomarla.
  Verificado ejecutando: `python3 architecture/scripts/test_monitor_multiplex.py` → 0 FAIL.

- **Política (documentación)** `docs/benchmark_battery.md` — la sección 6 ("escenarios adversariales
  y recuperación tras fallos") suma el escenario "fallo de conexión + reclaim de sesión", para que
  el punto delicado de *session identity* quede explícito en la batería (no solo como tests sueltos).

---

## Documentación: refinement matrix como punto de entrada de auditoría — 2026-12-05

- **Política (documentación)** `README.md` — nueva sección "Auditing this system? Start here"
  justo después de la intro y antes de "Features": posiciona a `docs/refinement.md` (matriz
  *invariante → código → test*) como el PRIMER documento a leer para auditar. Antes estaba escondido
  detrás del README de features, citado solo como nombre suelto en el layout del repo.

- **Corrección (fidelidad)** `docs/refinement.md` — los números de línea de la matriz de
  trazabilidad estaban desactualizados (drift de 10–53 líneas tras los cambios recientes). Se
  re-verificaron por `grep` y se actualizaron los 15 puntos (I1–I13, T6 y las transiciones
  T-Write/T-Consume/T-Promote/T-Retract/T-Delete) contra `sqlite_memory.py`/`action_governance.py`/
  `epoch.py`/`hcma_recall.py`. Verificado ejecutando: grep de cada símbolo + los 12 archivos de
  test referenciados existen.

---

## Cerrar HIGH de Snyk en cryptography (timing attack) — 2026-12-05

- **Corrección (dependencia)** `requirements.txt` — `cryptography>=41.0` → `cryptography>=50.0.0`
  (Snyk: `SNYK-PYTHON-CRYPTOGRAPHY-18516621`, "Timing Attack" en 49.0.0; remediación >=50.0.0).
  `cryptography` se usa para Ed25519 (firmas de gobernanza) y AESGCM (cifrado de API keys), APIs
  estables sin cambios incompatibles entre 41 y 51. Verificado ejecutando:
  `pip install cryptography>=50.0.0` → 51.0.1 y la suite de firma/cifrado (test_action_governance,
  test_epoch, test_monitor_facade, test_multisignatures, test_multisignature_revocation,
  test_signature_render, test_llm_config_atomic) → todo PASS.

---

## CI: arreglar snyk_scan (spawn python ENOENT) + PEP 668 — 2026-12-05

- **Corrección (CI)** `.gitlab-ci/snyk-scan.sh` — `snyk test` sobre el proyecto pip fallaba con
  `SNYK-CLI-0000` "Failed to test pip project". Causa raíz: el plugin pip de Snyk lanza el binario
  `python` (sin sufijo), pero el job solo instalaba `python3` (`install_python_tools`), de modo que
  el spawn daba `ENOENT`. Se agrega `ensure_python_bare()`: crea un symlink `python -> python3`
  (`/usr/bin` y `/usr/local/bin`) cuando `python` no existe. Además, el `pip install -r
  requirements.txt` del propio script ahora cae a `--break-system-packages` si falla por PEP 668
  (entornos Debian/Ubuntu >= bookworm con Python "externally-managed"). Verificado ejecutando:
  `sh -n` OK, y reproduciendo el fallo localmente (`spawn python ENOENT` → con el symlink `python`
  el scan corre y reporta findings reales). El job es `allow_failure: true`, así que esto NO gatea
  el pipeline; restaura la señal del SAST de dependencias.

- **Hallazgo colateral (reportado)** — con el scan funcionando, Snyk reporta 1 HIGH (cryptography,
  cerrado en la entrada de arriba) y 1 MEDIUM (`pyyaml` transitivo vía `pymupdf`, sin upgrade
  directo; queda en backlog).

---

## Cerrar XXE / entity-expansion en extractor OMML (B314) — 2026-12-05

- **Corrección (seguridad)** `architecture/scripts/extract_omml.py` — `xml.etree.ElementTree.fromstring`
  sobre `word/document.xml` era vulnerable a XXE / entity bombs (B314 de bandit): un `.docx` hostil
  con `<!DOCTYPE>` / `<!ENTITY>` podía expandir entidades (DoS "billion laughs") o leer archivos
  locales (entidad externa `file://`). Se reemplaza por `defusedxml.ElementTree`, que RECHAZA
  DTD/entidades/referencias externas (fail-closed en el parseo). Verificado ejecutando:
  `bandit -r architecture/scripts architecture/dashboard -t B314` → 0 hallazgos.

- **Corrección (test de regresión)** `architecture/scripts/test_omml.py` — dos casos nuevos
  deterministas (stdlib `zipfile` + `defusedxml`, sin API ni modelo): `test_xxe_entity_bomb_rejected`
  ("billion laughs") y `test_xxe_external_entity_rejected` (`file:///etc/passwd`). Ambos afirman que
  `extract_math_docx` RECHAZA el XML hostil (defusedxml lanza `EntitiesForbidden`, subclase de
  `ValueError`) en lugar de expandirlo o leerlo. Verificado ejecutando:
  `python3 architecture/scripts/test_omml.py` → `test_minimal` OK, ambos rechazos OK,
  `test_pandoc_roundtrip` saltea (sin pandoc), exit 0.

- **Corrección (dependencia)** `requirements.txt` — `defusedxml>=0.7` declarado explícito (ya
  instalado 0.7.1 como dependencia transitiva) para `extract_omml.py`.

---

## Triage B310 (SSRF): los urlopen ya están mitigados — 2026-12-05

- **Corrección (triaje; aclaración de la entrada anterior)** — B310 de bandit NO es "urlopen sin
  timeout" (todos los `urlopen` ya llevan `timeout=`); es "audit urlopen para esquemas permitidos"
  (SSRF). Verificado en el código: el SSRF ya está mitigado donde importa —
  `hcma_ingest.fetch_pdf` e `ingest_books._descargar` validan scheme (http/https) y host no-privado
  (`_host_private`); `extraction`/`prototype`/`quality_judge` y los scripts de calibración/
  experimento usan URLs FIJAS de API (no input del atacante). Se anota cada `urlopen` con
  `# nosec B310` para documentar el triaje: bandit B310 pasó de 18 → 0 (Medium total 70 → 52).

---

## CI: Python SAST (Bandit) high-severity gate and triage — 2026-12-05

- **Policy (process)** `.gitlab-ci.yml` — the `bandit_sast` job in the `testing` stage runs
  `bandit -lll` (high severity only) on `architecture/scripts/` and `architecture/dashboard/`.
  It gates the pipeline without `allow_failure`. The measured baseline was 0 high, 70 medium,
  and 456 low findings. A future high finding blocks deployment.
- **Triage (documented backlog)** — among the 70 medium findings, B310 (18 URL opens without
  timeouts) is the main priority, in the same class as the DNS timeout already fixed in
  `hcma_proxy.py`. B102 (one exec) is mitigated by a resource-limited subprocess. B608 (15 SQL
  f-strings), B103 (11 chmod), B108 (17 /tmp), B104 (five 0.0.0.0 binds), and B615 (two sockets
  without TLS) are mostly documented or noise.

---

## CI: gate on the core Python suite — 2026-12-04

- **Policy (process)** `.gitlab-ci.yml` and `.gitlab-ci/run_python_tests.sh` — the new
  `python_tests` job uses `python:3.11`, installs `requirements.txt`, and runs every `test_*.py`
  in `architecture/scripts/` and `architecture/dashboard/`. It gates the pipeline without
  `allow_failure`, so a core regression blocks deployment. Domain and formal tests skip when
  ngspice, OpenFOAM, or Mathlib dependencies under the ignored `.deps/` directory are absent.
  The recorded run of `sh .gitlab-ci/run_python_tests.sh` covered 153 files with no failures.

---

## Fix dashboard session race condition — 2026-12-04

- **Fix (concurrency)** `architecture/dashboard/auth.py` — `ThreadingHTTPServer` accessed
  `_SESSIONS` without a lock. `_gc_sessions()` could iterate over `dict.items()` while
  `create_session`, `get_session`, or `destroy_session` changed the dictionary, causing
  `RuntimeError: dictionary changed size during iteration` under load. Creation, reads,
  deletion, and garbage collection now use the `_sessions_lock` `threading.RLock`.
  The recorded `test_auth_login_security.py` run used 16 threads and 200 create/get/destroy
  cycles per thread without exceptions.

---

## Cerrar TLS fail-open del dashboard y timeout DNS ignorado en el proxy de egreso — 2026-12-04

- **Corrección (seguridad, fail-closed)** `architecture/dashboard/app.py` — `_ssl_context()` devolvía
  `None` (HTTP plano) si fallaba la carga/generación del certificado, aun sin `HCMA_DASH_NO_TLS=1`;
  el server seguía sirviendo el plano de control en HTTP sin TLS (degradación de confidencialidad).
  Ahora, cualquier fallo de carga/generación del certificado ABORTA (`RuntimeError`, fail-closed);
  la ÚNICA vía a HTTP plano es el opt-in explícito `HCMA_DASH_NO_TLS=1` (dev/tests). Verificado:
  `architecture/dashboard/test_ssl_context.py` (NUEVO) — openssl falla => RuntimeError; NO_TLS=1 => None.

- **Corrección (bug)** `architecture/scripts/hcma_proxy.py` — `resolve_exact_host(host, timeout=5.0)`
  aceptaba `timeout` pero `socket.getaddrinfo` es bloqueante y NO lo usaba: un DNS lento/malicioso
  podía colgar el canal de egreso. Ahora `getaddrinfo` corre en un hilo daemon y se une con
  `timeout`; si no termina, lanza `ProxyError("DNS timeout...")`. Verificado:
  `test_hcma_proxy.py` — `getaddrinfo` con sleep(1.2) y timeout=0.05 => ProxyError en ~0.05 s.

---

## Cerrar amplificación de CPU en login y firewall local no-atómico — 2026-12-04

- **Corrección (hardening)** `architecture/dashboard/auth.py` + `architecture/dashboard/app.py` —
  un usuario INEXISTENTE quemaba un PBKDF2 completo (~145 ms CPU) para igualar el timing
  (anti-enumeración) pero NO se registraba, así que `is_locked(username, ip)` nunca disparaba y un
  atacante podía quemar CPU sin límite rotando nombres. Ahora: (1) el intento de usuario inexistente
  se registra (`event="usuario_inexistente"`); (2) hay un tope por-IP independiente del usuario
  (`MAX_IP_FAILURES=30`, `ip_failed_count`/`ip_locked`) chequeado ANTES de quemar PBKDF2, que
  devuelve 429 tras N fallos de ESA IP. Verificado ejecutando: `test_auth_login_security.py` 0 FAIL
  (per-IP lockout tras N fallos de usuarios distintos; IP distinta no bloqueada).

- **Corrección (bug)** `architecture/scripts/firewall_local_deny.sh` — `apply` hacía
  `nft delete table` en un comando y cargaba las reglas en OTRO: si la carga fallaba, la tabla vieja
  ya estaba borrada (fail-open), contradiciendo "applied atomically". Ahora `emit_ruleset` emite
  `add table` (idempotente) + `flush table` + reglas, y `apply` lo aplica en UN ÚNICO `nft -f -`
  (transacción atómica: si falla, revierte todo y la tabla vieja queda intacta). Verificado
  ejecutando: `test_firewall_local_deny.py` 0 FAIL (apply = UNA sola invocación de `nft -f -`,
  sin `delete` separado; reglas usan `flush table`).

---

## Cerrar bypass de quórum: el registro/rotación de claves de validador era libre post-bootstrap — 2026-12-04

- **Corrección (bug de seguridad)** `architecture/scripts/sqlite_memory.py` +
  `architecture/scripts/monitor_facade.py` + `architecture/scripts/multisignatures.py` —
  `register_pubkey` permitía rotar la clave de un validador (o agregar un validador nuevo) SIN
  firma ni quórum, incluso después de fijado el quórum de revocación. Un actor comprometido del
  canal de gobernanza (dashboard/socket) podía rotar las claves de los validadores legítimos a las
  suyas (o agregar validadores falsos) y votar "como" ellos para forjar el quórum y borrar un
  hecho, anulando la garantía de multi-firma. Ahora, post-bootstrap (quórum ya seteado):
  - Rotación de una clave existente exige firma Ed25519 de la CLAVE ACTUAL de ese usuario
    (nuevo dominio de separación `rotar_pubkey` en `multisignatures.py`).
  - Alta de un validador nuevo exige endorsement firmado por un validador existente.
  Durante el bootstrap (quórum aún no seteado) el registro sigue libre (intención de bootstrap de
  administrador); el cambio queda auditado en la hash chain (`pubkey.registrada`).
  Verificado ejecutando: `test_pubkey_registration_governed.py` (NUEVO — reproduce el ataque:
  rotación sin firma rechazada, alta sin endorsement rechazada, rotación/alta legítimas aceptadas)
  y suite de gobernanza re-ordenada al bootstrap correcto (registrar validadores → setear quórum):
  `test_multisignature_revocation.py`, `test_multisignatures.py`, `test_governed_quorum.py`,
  `test_governed_action.py` — todos PASS. Suite de scripts: 111 test files, 0 fallos.

---

## Skills: mover compile+exec a subproceso con RLIMIT (cierra el exec en-proceso) — 2026-12-04

- **Corrección (hardening)** `architecture/scripts/skill_lib.py` — la impl de skill (escrita por el
  LLM, no confiable) se compilaba y ejecutaba con `exec` EN el proceso del monitor/dashboard
  (bandit B102). Ahora:
  - `propose_impl` ya NO ejecuta: valida solo el AST (`_validar_ast`), sin `exec`.
  - `evaluate` compila + ejecuta en un **subproceso** (`ejecutar_en_subproceso`) con
    `RLIMIT_CPU` + `RLIMIT_AS` (espejo de `calculator.computar_en_subproceso`) y timeout de
    wall-clock. Un crash/runaway ya no puede matar ni OOMear el proceso principal.
  - `_compile_impl` (el `exec`) queda solo dentro del worker del subproceso.
  Verificado ejecutando: `test_skill_lib.py` 18/0, `test_skill_lib_escape.py` 0 FAIL (incluye
  `while True` => timeout vía subproceso), `test_skill_invariants.py` 11/0,
  `test_domain_pipeline.py` 11/0, `test_grade_e2e.py` 5/0, `test_selector.py` 12/0,
  `test_generate_domain_candidate.py` 17/0, `test_authority_invariant.py` 5/0.
  Además se corrige un bug del test (`sys.path` dependiente del CWD) en `test_skill_lib_escape.py`.

---

## Cierre de issues #33 (hash reproducible), #18 (deps), #19 (golden) y #20 (layout) — 2026-12-04

- **Corrección (bug)** `architecture/scripts/hcma_proxy.py` — `hash_bytes` era el SHA-256 de la
  respuesta CRUDA (headers + body): los headers transitorios (Date/Set-Cookie/ETag) hacían que el
  mismo contenido diera hashes distintos, así que NO era "content-addressed" como decía el
  docstring. Ahora el hash es sobre el BODY (contenido), reproducible. Verificado:
  `test_snapshot_content_addressed.py` 0 FAIL (mismo body + headers distintos → mismo hash) y
  `test_hcma_proxy.py` 0 FAIL.
- **Corrección (reproducibilidad)** `requirements.txt` (NUEVO) + `README.md` — se declaran las
  dependencias Python del producto/core (`pint`, `cryptography`, `psutil`, `PyMuPDF`) y se
  documenta que el árbol `.deps/` (ngspice/OpenFOAM/Mathlib) está gitignored y NO viene en el
  repo: un checkout limpio salta esos tests de dominio/formal, no es una regresión del core.
- **Política (proceso)** `CHANGELOG.md` — disciplina de golden documentada en la cabecera (un
  golden NUNCA se regenera en el mismo commit que el cambio que codifica; commit separado + razón).
- **Doc (estructura)** `README.md` — «Repository layout» ahora separa explícitamente PRODUCTO
  (`architecture/`) de PAPERS/SPECS (`docs/` + `spec/`) y marca `arquitectura/` (legacy ES) y
  `arquitectura.old/` (2.4 GB muerto) como limpieza pendiente. Split papers↔producto = refactor
  futuro declarado, no hecho.

---

## Cierre de issue #38 (Lean: memory backstop + /etc restringido) — 2026-12-04

- **Corrección (hardening)** `architecture/scripts/lean_verifier.py` — el verificador Lean (camino
  bwrap, no-root) no tenía límite de memoria: un `.lean` hostil podía reservar decenas de GB y
  provocar OOM del host (monitor incluido). Nuevo `RLIMIT_AS` configurable
  (`HCMA_LEAN_RLIMIT_AS_GB`, default 12 GiB) como backstop de VA. El límite REAL de RSS sigue
  siendo el cgroup `MemoryMax` del camino gVisor (`hcma-lean-sandbox.service`). Verificado
  ejecutando: `test_lean_connector.py` 20 PASS/0 FAIL (el connector sigue DEMOSTRANDO).
- **Corrección (hardening)** `lean_verifier.py` — `--ro-bind /etc /etc` exponía todo /etc,
  incluido `/etc/hcma/*` (firewall, `publica.pin`, `dash.env`). Ahora se bindean SOLO
  `/etc/ld.so.cache`, `/etc/ld.so.conf`, `/etc/ld.so.conf.d`, `/etc/alternatives` y
  `/etc/localtime` (condicional a que existan). Verificado: `test -e /etc/hcma` dentro del
  sandbox → NO expuesto.
- **No implementado (documentado)**: filtro seccomp (`--seccomp`) — requiere un perfil BPF y
  validarlo contra el AppArmor de Ubuntu 24.04 (riesgo de `SANDBOX_NO_DISPONIBLE`). Y
  `RLIMIT_NPROC` NO se usa: es per-UID y rompe bwrap en un desktop ocupado (EAGAIN); el límite de
  procesos es `TasksMax` en el camino gVisor. Ambos quedan como follow-up.

---

## Cierre de issue #15 (frontend: CSP + SRI) — 2026-12-04

- **Corrección (hardening)** `architecture/dashboard/index.html` — los 3 scripts de CDN
  (chart.js, qrcode-generator, mermaid) ahora llevan `integrity="sha384-…"` (SRI) +
  `crossorigin="anonymous"`. Hashes verificados contra el byte-stream real de jsDelivr
  (chart/qrcode/mermaid OK).
- **Corrección (hardening)** `architecture/dashboard/app.py` — nueva cabecera
  `Content-Security-Policy` en `_send_html()`: `default-src 'self'`,
  `connect-src 'self'` (bloquea exfiltración de secretos TOTP/API keys), `object-src 'none'`,
  `frame-ancestors 'self'`, `base-uri/form-action 'self'`. `script-src` mantiene
  `'unsafe-inline'`/`'unsafe-eval'` porque el frontend usa innerHTML (70 usos) y Mermaid puede
  usar eval — documentado como trade-off. Se añade `X-Content-Type-Options: nosniff`.
- `Access-Control-Allow-Origin: *` ya estaba eliminado en #53 (re-verificado: `_send()` no emite
  la cabecera). Verificado: `test_frontend_defenses.py` 0 FAIL.

---

## Dashboard localhost/VPN-only (reduce la superficie del plano de gobierno) — 2026-12-04

- **Política (amenaza)** `architecture/dashboard/app.py` — el dashboard (plano de gobierno:
  firmas, quórum, incidentes, promoción de claims) ya NO se enlaza a `0.0.0.0`. Por defecto
  enlaza a `127.0.0.1` (`HCMA_DASH_HOST`, default localhost-only); el acceso remoto es por
  **VPN** (setear `HCMA_DASH_HOST=<vpn-ip>`) o túnel SSH, nunca por exposición LAN/internet.
  Enlazar a `0.0.0.0` imprime una advertencia. Verificado ejecutando: `app.HOST == '127.0.0.1'`.
- **Política (amenaza)** `architecture/hcma-install.sh` — ya no imprime la URL con la IP LAN;
  muestra `https://localhost:8787/` + nota de VPN (`HCMA_DASH_HOST`). `hcma-dashboard.service`
  documenta el default localhost. Verificado con `sh -n`.
- **Doc** `README.md` — diagramas de arquitectura y sección «Security scope (honesty)» actualizados:
  el dashboard es localhost/VPN-only. Deja explícito lo que NO cambia (el modelo remoto sigue
  fuera del boundary; la contención sigue siendo detección, no prevención).

---

## Cierre de issues #29 (egreso de UIDs locales) y #31 (cuotas del gateway) — 2026-12-04

- **Corrección (aislamiento)** `architecture/scripts/firewall_local_deny.sh` (NUEVO) — el firewall
  nft solo acotaba el egreso de hcma-proxy (997) y de los daemons llm/mcp-egress; los UIDs
  SOLO-locales signer (102) y monitor (999) tenían salida libre a internet. Nuevo table inet
  `hcma_local_deny` con `meta skuid <uid> drop` para signer y monitor (policy accept en output,
  fail-closed: resuelve UIDs con `id -u` y aborta si faltan). Cableado en `hcma-setup.sh` y
  `deploy_verified.sh`. Verificado: `test_firewall_local_deny.py` 0 FAIL (ruleset generado + fail-
  closed con `id` fake); `sh -n` OK.
- **Corrección (bug)** `architecture/dashboard/app.py` — `hmac.compare_digest(token, key)` con un
  header `Authorization` NO-ASCII lanzaba `TypeError` (compare_digest rechaza str no-ASCII). Ahora
  se compara sobre BYTES (token.encode('ascii')); un token no-ASCII (que jamás puede igualar a la
  key ASCII) se rechaza con 401, sin crashear. Verificado ejecutando: `test_gateway_quota.py`.
- **Política (cuota)** `architecture/dashboard/app.py` — el gateway /v1 no tenía rate-limit: quien
  tuviera la key compartida podía gastar crédito sin tope. Nuevo rate-limit sliding-window en
  memoria (por-IP y global, thread-safe), configurable por env (`HCMA_GATEWAY_RATE_PER_IP`=60,
  `HCMA_GATEWAY_RATE_GLOBAL`=600 por minuto). Devuelve 429 al superar el tope.
- **Política (cuota)** `architecture/dashboard/llm_gateway.py` — `max_tokens` no se acotaba (un
  cliente podía pedir salida ilimitada). Nuevo `_cap_max_tokens()` clampa a
  `HCMA_GATEWAY_MAX_TOKENS` (default 8192) por request.
- **Corrección (perf)** `architecture/dashboard/llm_config.py` — `gateway_key()` leía y descifraba
  el JSON de config desde disco en CADA request /v1. Ahora cachea en memoria
  (`_GATEWAY_KEY_CACHE`) y se invalida solo en `regenerate_gateway_key()`. Verificado:
  `test_llm_config_atomic.py` 0 FAIL.

---

## Cierre de issues #53 (auth backend) y #40 (fallos silenciosos de memoria) — 2026-12-04

- **Corrección (auth)** `architecture/dashboard/app.py` — `must_change_password` era solo un
  hint de UI: `_authorized()` no bloqueaba ningún endpoint. Ahora, con el flag en 1, `_authorized()`
  rechaza 403 TODO `/api/*` EXCEPTO `/api/change_own_password` (la rotación auto-servicio), con la
  señal `must_change_password: true`. `dashboard.js` (`bootstrap`) aplica el mismo gate al refrescar,
  para no entrar al app con una sesión pendiente de rotación. Verificado ejecutando:
  `test_must_change_password_gate.py` 0 FAIL; `node --check` OK.
- **Corrección (instalador)** `hcma-install.sh`, `setup/hcma-setup.sh`, `firecracker/deploy.sh` —
  `DASH_USER` caía en SILENCIO a `root` si `SUDO_USER`/`logname` estaban vacíos (cloud-init/
  contenedores), violando "root never runs the services". Ahora falla cerrado: si `DASH_USER` está
  vacío o es `root`, aborta con error y pide `HCMA_DASH_USER`. Verificado con `sh -n`.
  (CORS `Access-Control-Allow-Origin: *`, cota de `Content-Length` en `_read_json` y backoff
  exponencial por IP ya estaban resueltos en pasadas previas; se re-verificaron por lectura.)
- **Corrección (observabilidad)** `architecture/dashboard/memory_context.py` — 19 bloques
  `except Exception` devolvían `[]`/`None`/`NO_HIT` sin loguear: si la base no abría o la búsqueda
  fallaba, el chat respondía "sin memoria" y era indistinguible de "no hay hechos". Nuevo helper
  `_mem_error()` loguea a stderr (journal) + ledger. Bonus: `retrieve()` llamaba a `m.search(...)`,
  que NO existe (bug oculto por el except silencioso) → corregido a `m.buscar(...)`.
- **Corrección (observabilidad)** `architecture/scripts/sqlite_memory.py` — los métodos de búsqueda
  (`buscar`, `buscar_claimed`, `buscar_admin`, `search_chunks`) también se tragaban el error de
  lectura (`except: return []`). Ahora loguean vía `_log_read_error()`. Verificado ejecutando:
  `test_memory_context_silent.py` 0 FAIL (apertura corrupta y búsqueda corrupta logueadas),
  `test_hcma_recall.py` OK.

---

## Cierre de issues #50/#51/#55/#57 (compat Python, checksum, OOM, guest non-root) — 2026-12-04

- **Corrección (compatibilidad)** `architecture/dashboard/test_slug_multilingue.py` — el escape
  `\u0301` estaba DENTRO de un f-string (`f"{SC.canon('cafe\u0301')!r}"`), lo que es
  SyntaxError en Python ≤ 3.11 (Debian 12 / Ubuntu 22.04). El valor NFD se calcula ahora en una
  línea propia, FUERA del f-string. Verificado ejecutando en 3.14 (0 FAIL) y por lectura para ≤ 3.11.
- **Corrección (cadena de suministro)** `architecture/firecracker/deploy.sh` — descargaba el tarball
  de Firecracker desde GitHub sin verificar su integridad. Ahora baja `…-x86_64.tgz.sha256.txt` y hace
  `sha256sum -c` ANTES de extraer/instalar (fail-closed: si no coincide, aborta sin instalar).
  Verificado: URL y formato del checksum de v1.18.0 confirmados; la lógica `sha256sum -c` probada
  ejecutando (coincidencia OK + manipulación detectada).
- **Política (integridad, fail-closed)** `architecture/scripts/tool_lifecycle.py` —
  `mark_installed()` aceptaba `hash_scan=""` para `origen="internet"`. Ahora AMBOS orígenes
  (`internet` y `repo_privado`) exigen un hash no vacío; un artefacto nunca verificado no puede
  marcarse instalado. Se actualizaron `monitor_facade.py` (nada), los tests
  (`test_tool_lifecycle.py`, `test_governed_action.py`) y los tooltips i18n del dashboard
  (`dashboard.js`, `catalogs.js`). Verificado ejecutando: `test_tool_lifecycle.py` 0 FAIL
  (nuevos casos 3c/3d) y `test_governed_action.py` OK.
- **Corrección (OOM prematuro)** `architecture/firecracker/hcma-firecracker.service` + `deploy.sh` —
  `MemoryMax=512M` igualaba la RAM del guest (`mem_size_mib=512`) sin margen para
  Firecracker/KVM/wrapper, y `MemoryHigh=384M` quedaba POR DEBAJO de la RAM fija del guest. Ahora
  `MemoryMax=768M` (guest + 256M de overhead) y `MemoryHigh=640M`; el drop-in de `deploy.sh` usa la
  misma fórmula dinámica (`HCMA_VM_MEM + 256` / `+ 128`). Verificado con `sh -n`.
- **Corrección (aislamiento)** `architecture/firecracker/` — el guest corría como root (UID 0).
  `build_rootfs_firecracker.sh` crea ahora el usuario `hcma-agent` (UID/GID 101) en el rootfs, y un
  nuevo `agent_supervisor.py` (PID 1) hace `setgroups([])`/`setgid(101)`/`setuid(101)` y se niega a
  correr el agente si el drop falla (fail-closed). `guest_init` monta los pseudo-FS como root y hace
  `exec` del supervisor. Verificado por lectura + `sh -n` + `py_compile` (sin KVM en el entorno).
- **Corrección (regresión ES→EN)** `architecture/firecracker/hcma-firecracker.service` —
  `ExecStart` apuntaba a `lanzar.py`, que no existe; `deploy.sh` instala `launch.py`. Corregido a
  `launch.py` (el VMM no arrancaba). Verificado por lectura.

---

## Formalización R2: I5/I6 (anti-replay) e I8 (época) + borde de refinamiento — 2026-12-04

- **Corrección (formalización)** `spec/lean/HCMA.lean` — suma los teoremas espejo que faltaban:
  - **I5 (nonce único)**: `I5_nonce_at_most_once` (un segundo consume del MISMO nonce es rechazado)
    y `I5_consume_new`. Modela `consume` como transición ATÓMICA (Option: o agrega, o rechaza).
  - **I6 (reconciliación nonce↔cadena)**: `I6_detects_missing_row` (borrar la fila del nonce para
    re-habilitar replay se detecta) y `I6_consistent_event` (fila presente => sin falso positivo).
  - **I8 (binding de época)**: `I8_valid_iff_epoch` (igualdad estricta), `I8_no_epoch_invalid`
    (sin época => inválida) e `I8_epoch_binding` (E→E+1 invalida toda autorización previa).
- **Auditoría de axiomas (`#print axioms`)**: I5/I6/I8 dependen solo de `propext`/`Classical.choice`/
  `Quot.sound` (kernel estándar); NINGÚN axioma propio ni `hashFn_injective`. Con I1/I3-append-only
  y verify, **todo el núcleo de seguridad queda confirmado sin asunciones criptográficas**; solo el
  tamper-evidence usa `hashFn_injective`.
- **Conformance R3** `test_refinement_lean.py` ampliado a 10/10 (I5 vía `consume_nonce` PK,
  I6 vía `verify() → nonce_sin_registro`, I8 vía `epoch.increment_epoch` + fail-closed).
- **Borde honesto (hashlib/json.dumps/SQLite)**: `hashFn` pliega `sha256 + canon(json.dumps)` en un
  único `opaque` + único `axiom`; la atomicidad de SQLite se modela como transición de un solo paso
  (Option / función total). Verificar el FFI de OpenSSL y la extensión C de CPython queda fuera de
  alcance; documentado en `spec/lean/README.md`.

---

## Instalación: opt-out dev de px-motor (H3) + URL del dashboard al final — 2026-12-04

- **Política (dev)** `hcma-install.sh` — nuevo `HCMA_SKIP_PX_MOTOR=1` (paralelo a
  `HCMA_SKIP_FIRECRACKER=1`) para omitir el detector eBPF en dev. Antes el instalador era
  fail-closed en px-motor y un MOTOR_COMMIT sin fijar abortaba la instalación antes de imprimir el
  enlace del dashboard. Producción sigue exigiendo `MOTOR_COMMIT` auditado (H3 sin debilitar).
- **Corrección (UX)** `hcma-install.sh` — el enlace del dashboard (y del gateway) se imprime de
  nuevo como ÚLTIMA línea de salida (tras el health check), para no tener que buscarlo en el log.
- **Corrección (UX)** `hcma-health-check.sh` — `hcma-firecracker`/`hcma-px-motor` omitidos se
  reportan como informativos en vez de `bad` cuando se usan los opt-outs dev.
- Verificado: `sh -n` de ambos scripts OK; dashboard responde en `:8787` (HTTP 200).

---

## Formalización R2: fortalecer I2/I5/I6/I8 (adiós a los teoremas triviales) — 2026-12-04

Revisión adversarial (Grok) detectó que I2/I5/I6/I8 eran "casi definicionales". Fortalecidos:

- **I2 (versión)**: `n < n+1` trivial → `maxVersion`/`nextVersion` (espejo de
  `COALESCE(MAX(version),0)+1`), con `le_maxVersion`, `I2_version_strictly_greater` y
  `I2_version_no_reuse` (la versión nueva nunca reusa). Pruebas con inducción + omega.
- **I5 (nonce)**: suma `I5_consume_preserves_nodup` — el registro nunca tiene duplicados y
  consume preserva esa invariante (política de un solo uso bajo transición atómica). La exclusión
  mutua CONCURRENTE la aporta SQLite (`UNIQUE` + `BEGIN IMMEDIATE`), validada por `test_ablation.py`;
  no es un teorema Lean.
- **I6 (reconciliación)**: completa la OTRA dirección con `I6_detects_orphan_row`
  (`nonce_huerfano`: fila del registro sin evento en el log). Antes solo había `nonce_sin_registro`.
- **I8 (época)**: de "predicado de época" a autorización COMPLETA (`firma + expiración + época`),
  con `I8_epoch_eq_of_valid` (válida ⟹ época exacta) y `I8_epoch_binding` sobre el predicado entero.
- **Auditoría de axiomas**: todo I2/I5/I6/I8 sigue en `propext`/`Classical.choice`/`Quot.sound`
  (kernel), SIN `hashFn_injective`. `spec/lean/README.md` actualizado.
- Verificado: `lean HCMA.lean` (v4.36.0) → 0 errores, 0 warnings.

---

## Honestidad de doc: el cutover IPC YA está cerrado (docstring stale corregido) — 2026-12-04

- **Corrección (doc)** `monitor_facade.py` — el docstring decía "before the IPC cutover /
  prepares the cutover", dando a entender que el agente→monitor seguía in-process. FALSO: el
  agente (`agent_client.py`, UID 101) NO importa sqlite_memory/gobernanza/nonces/objetivo; manda
  `request(op)` por socket (UDS/vsock, fd heredado con runsc -pass-fd) vía `MonitorClient`. La
  fachada corre in-process SOLO en el daemon (`hcma_monitor_daemon.py`, UID hcma-monitor), que es
  el single-writer. Verificado por lectura + suite (107 scripts, 0 fail; skills 18/17/11 GREEN).
- **Re-verificación de la crítica "I7 skills en rojo"**: FALSA hoy — `test_skill_lib` 18/0,
  `test_skill_builder` 17/0, `test_skill_invariants` 11 GREEN/0 RED; suite completa 107/0. El
  "except pass" sin contexto también está saneado (solo quedan `except OSError: pass` de cleanup).

---

## Cierre ES→EN: helpers internos de mcp_catalog.py — 2026-12-04

- **Corrección (deuda de nombres)** `mcp_catalog.py` — renombrados los helpers internos (privados,
  underscore) de español a inglés: `_clave_server`→`_server_key`, `_clave_tool`→`_tool_key`,
  `_clave_receta`→`_recipe_key`, `_validar_ids`→`_validate_ids`, `_validar_riesgo`→`_validate_risk`,
  `_validar_schema`→`_validate_schema`, `_validar_receta`→`_validate_recipe`, `_leer`→`_read`,
  `_transicion`→`_transition`. `test_mcp_catalog.py` actualizado.
- **No se tocó** (a propósito, romperían wire/protocolo/datos serializados): API pública
  (`registrar_tool`, `pinear_server`, `marcar_deriva`, `hash_herramienta`…), claves de datos
  (`descripcion`, `riesgo`, `estado`, `autor_humano`, `motivo`…), estados (`descubierto`,
  `pineado`, `deriva`…) y op-names del journal (`mcp.registrar_tool`, …).
- Verificado: suite scripts (107, 0 fail), dashboard (37, 0 fail), pytest tests/ (38 passed).

---

## Doc (honestidad): documentar 4 decisiones de diseño y cerrar los issues — 2026-12-04

Cuatro trade-offs deliberados, ahora explícitos en `README.md` ("Design decisions & known
limitations") para no sobrevender:

- **#16** borrado gobernado = tombstone, no borrado físico: `delete` marca `stale` + escribe
  `revocado:<key>` (denylist que bloquea reaparición), pero el contenido queda en disco como
  evidencia forense tamper-evident.
- **#17** la cadena SHA-256 es SIN clave: el ancla de confianza real está FUERA del store
  (`checkpoint.sig` Ed25519 + `publica.pin`), que no se recalcula sin la privada humana.
- **#43** tamper-evidence activa recién tras el primer checkpoint (CORTE); antes el monitor corre
  sin ancla (modo dev explícito).
- **#11** las privadas de validador están cifradas en reposo (AES-256-GCM), pero la firma ocurre en
  el proceso del dashboard: el quórum NO es multi-firma independiente fuera del runtime (refactor
  futuro declarado).

---

## Seguridad: DoS `_read_json` acotado + `writeback_queue` con claim atómico — 2026-12-04

- **Corrección (MEDIA)** `dashboard/app.py` — `_read_json` leía `Content-Length` bytes **sin tope**
  (DoS por cuerpo gigante, además antes de autenticar). Ahora `MAX_BODY_BYTES = 1 MiB`: cuerpos
  mayores se rechazan (retorna `{}`) sin leer bytes sin cota.
- **Corrección (MEDIA)** `dashboard/writeback_queue.py` — `_claim_one`/`_claim_resp_one` hacían
  SELECT+UPDATE **sin** transacción: con `WORKERS>1` dos workers podían tomar la misma tarea. Ahora
  envuelven el claim en `BEGIN IMMEDIATE … COMMIT/ROLLBACK` (el segundo worker bloquea en el lock y
  ve `next_retry_at` ya pateado al futuro). Verificado por ejecución: doble claim rechazado, re-claim
  tras reset funciona, sin error de `isolation_level`.
- Cierra los issues #14 y #37. Suite: dashboard (37, 0 fail), pytest tests/ (38 passed).

---

## Formalización R2: I1 e I3 demostrados en Lean 4 (no esqueleto) — 2026-12-04

- **Corrección (formalización)** `spec/lean/HCMA.lean` — reescrito de esqueleto a modelo FIEL de
  `sqlite_memory.py`: `hashFn prev payload` abstrae `sha256(prev ++ "|" ++ canon(payload))`;
  `Entry (seq,payload,hash)` + `validFrom`/`badSeq` espejan `facts_log` y `verify()`; `Fact` +
  `trustedSource` espejan `TRUSTED_SOURCES = {calculator, calculadora, usuario, ingeniero, tabla}`.
  Corrige el esqueleto previo que omitía `calculator`/`tabla`.
- **I3 (hash chain) demostrada**: `chainHead_append` (append-only), `tamper_changes_head`
  (fingerprint), `buildChain_valid`, `badSeqFrom_none_iff_valid`, `verify_valid`,
  `tamper_breaks_validity` (cambiar un payload sin recomputar su hash rompe la validez), y
  `head_eq_chainHead` (head = fold sobre payloads).
- **I1 (autoridad) demostrada**: `I1_authority` (authority ⟹ verified ∧ fresh),
  `derive_ignores_declared_authority`, `I11_untrusted_never_canonical`, `I11_agent_cannot_force`,
  `I1_single_authority_per_key` (≤1 autoridad/key).
- **Sin `sorry`/`admit`.** Único `axiom`: `hashFn_injective` (resistencia a colisiones de SHA-256);
  único `opaque`: `hashFn`. Verificado por ejecución: `lean HCMA.lean` (v4.36.0, core, sin Mathlib)
  → 0 errores, 0 warnings. `spec/lean/README.md` actualizado con la tabla de teoremas.
- **Auditoría de axiomas (`#print axioms`)**: `chainHead_append` y `head_eq_chainHead` no dependen
  de NINGÚN axioma; I1/I11 y la corrección de `verify` solo de `propext`/`Quot.sound` (axiomas
  estándar del kernel de Lean). Únicamente el tamper-evidence (`tamper_changes_head`,
  `tamper_breaks_validity`) usa `hashFn_injective`. Es decir: **I1 y `verify` están confirmados sin
  asunciones criptográficas**.
- **R3 por conformance (ejecución)**: nuevo `architecture/scripts/test_refinement_lean.py` ejecuta
  el código REAL (`sqlite_memory.py`) y aserita, teorema por teorema, la misma propiedad que
  demuestra Lean (6/6 PASS). La prueba formal de que Python refina la spec (hashlib/json/SQLite)
  sigue fuera de alcance; el puente honesto es conformancia + trazabilidad (documentado en
  `spec/lean/README.md`).

---

---
## Perf: búsqueda admin por FTS5 (cierra full scan `LIKE '%q%'`) — 2026-12-04

- **Corrección (perf)** `sqlite_memory.py` — nueva tabla `facts_fts_admin` (FTS5) que indexa TODOS
  los hechos (autoritativos, demoted y stale), con triggers de INSERT/UPDATE/DELETE y backfill
  idempotente, más el método `buscar_admin(q, limit)`. Reemplaza el `LIKE '%q%'` sobre `facts`
  (full scan O(n), bottleneck #6) por `facts_fts_admin MATCH` con join y `ORDER BY version DESC`.
- **Corrección (completitud)** los índices de recall previos (`facts_fts` authority=1;
  `facts_fts_claimed` 0/0/0) dejaban INVISIBLES a los hechos "demoted" (authority=0, stale=0,
  verified=1) y a los stale (authority=0, stale=1): la búsqueda admin del "derecho al olvido" los
  perdía. `facts_fts_admin` los indexa a todos (verificado por ejecución: claim, demoted y stale
  recuperables; `buscar_admin` ⊇ búsqueda `LIKE` legacy, no pierde contenido).
- **Corrección (app)** `app.py` `_memory_facts()` enruta `q` por `m.buscar_admin(q, limit)`.
- **Test** verificado por ejecución: fixture claim + demoted + stale; backfill/reopen idempotente
  (sin duplicados); reindex tras `consume_flag` (UPDATE in-place de `value`). Suite: scripts (106),
  dashboard (37), benchmark (3), scripts/tests (14) y pytest tests/ (38 passed, 4 skipped) — 0 fail.

---

---

## Endurecimiento del monitor (4 hallazgos re-verificados) + instalación fail-closed — 2026-12-04

- **Corrección (ALTA)** `monitor_facade.py` — `RESERVADOS_AGENTE` suma los namespaces derivados y de
  gobernanza `chunk:`, `forecast:`, `skill:`, `test:`, `skill_test:`, `skill_uso:`, `doc:`,
  `cota:`, `fuente:`. Antes el agente podía inyectar `chunk:*` con `fuente='base'` (contaminación
  del recall) o ensuciar `forecast:drift:*` (el trigger DB impedía promover, pero no ensuciar la
  señal observada).
- **Corrección (ALTA)** `monitor_multiplex.py` — `consumir_autorizacion` fue QUITADO de `AGENT_OPS`:
  dejaba al agente quemar nonces arbitrarios sin firma (DoS de costo cuadrático en el log de nonces
  append-only). `monitor_facade._op_consume_authorization` ahora exige que el nonce esté ligado a
  una autorización FIRMADA y consume vía `marcar_usada` (CAS atómico), rechazando nonces huérfanos
  sin consumirlos.
- **Corrección (MEDIA)** `monitor_multiplex.py` — un cliente que NUNCA saludó (`saludo_sesion`) ya
  no conserva `AGENT_OPS`: solo `WATCHER_OPS` (detección del host TCB). Las ops de agente exigen el
  saludo del lanzador antes de la entrega del FD. Cierra el "pre-saludo retiene canal de agente".
- **Corrección (MEDIA)** `monitor_multiplex.py` + `monitor_facade.py` — la fachada recibe el canal de
  origen (`gobernanza`/`vsock`/`agente`/`watcher`) como defensa en profundidad; el agente no
  controla ese campo.
- **Corrección (instalación)** `hcma-install.sh` — el despliegue y arranque de Firecracker (boundary
  de hardware) y px-motor (detector eBPF) ahora son FAIL-CLOSED (`exit 1`), con opt-out de
  desarrollo `HCMA_SKIP_FIRECRACKER=1`; step 6 acumula servicios inactivos y el script propaga el
  exit code de `hcma-health-check.sh` (no reporta éxito a medias). Documentado en `README.md`.
- **Test** `test_monitor_facade.py` (8e/8f/8g + replay de `consumir_autorizacion` con firma Ed25519
  real), `test_monitor_multiplex.py` (saludo previo en los casos de concurrencia/2 sockets),
  `tests/test_monitor_dispatch_names.py` (`promover_claim`→`promote_claim`, migración ES→EN).
  Verificado por ejecución: suite `architecture/scripts` (106, 0 fail), `dashboard` (35, 0 fail),
  `benchmark` (3, 0 fail) y `pytest tests/` (38 passed, 4 skipped).

---
---

## Perf: pending_unverified() set-based — 2026-12-04

- **Corrección (perf)** `sqlite_memory.py` `pending_unverified()` — era `SELECT * FROM facts` +
  un `current(k)` por key (N+1). Ahora la versión autoritativa por key sale de UNA query agrupada
  y los candidatos de UNA query. Medido: 10k facts / 1000 keys → ~37 ms (antes ~74 ms).

---
---

## Perf: reconciliación set-based en verify() — 2026-12-04

- **Corrección (perf)** `sqlite_memory.py` `verify()` — la reconciliación fact↔log y nonce↔cadena
  era N+1 (una `SELECT` por fact, por evento write y por nonce). Ahora carga cada lado en UNA query
  (`write_events` y `nonces_registrados` en memoria) y reconcilia por set/dict. Medido: 5000 facts +
  5000 nonces → ~109 ms (antes ~529 ms @ 3000 facts sin nonces). Semántica idéntica (mismos
  `tipo`/campos de `problemas`).

---
---

## Perf: verificación de integridad del dashboard cacheada (TTL 300 s) — 2026-12-04

- **Corrección (perf)** `app.py` — `_memory_stats()` re-hasheaba la cadena completa
  (`_verify_chain`, O(n) con SHA256 por eslabón) en cada vencimiento del TTL de `/api/overview`
  (30 s), porque la cadena crece en cada write del monitor. Ahora `integrity` sale de
  `_integrity_cached()` (caché TTL 300 s, single-flight vía `_ttl`): el re-hash es a lo sumo cada
  5 min. La verificación AUTORITATIVA sigue en el arranque del monitor y en `/api/integrity`
  (`_memory_integrity` → `verify()`). No se debilita la tamper-evidence de arranque.

---
---

## Anti-enumeración de login + denylist de namespaces — 2026-12-04

- **Corrección (MEDIA)** `auth.py` + `app.py` — enumeración de usuarios: (a) el IP-allowlist se
  evalúa AHORA después de la contraseña (un 403 "IP no autorizada" ya no delata existencia, solo se
  ve con contraseña correcta); (b) el backoff por IP se chequea antes del lookup de usuario (simétrico);
  (c) un usuario inexistente quema el MISMO PBKDF2 (`_dummy_verify_password`) y devuelve la MISMA
  respuesta 401, eliminando el timing side-channel.
- **Corrección (BAJA)** `monitor_facade.py` — `RESERVADOS_AGENTE` suma los namespaces de
  infraestructura que faltaban por la migración ES→EN: `tool:`, `entregable:`, `verificacion:`,
  `manifiesto:`, `chat:`. `propuesta_write` ya no puede ensuciarlos (riesgo bajo, defensa en
  profundidad). Verificado: esos prefijos se rechazan, `auto:color` sigue aceptado.

---
---

## Seguridad: quórum en el monitor + honestidad del cap global — 2026-12-04

- **Corrección (ALTA)** `monitor_facade.py` `_op_eliminar_hecho` — el borrado DIRECT de un hecho
  (sin quórum) ahora se impone en el MONITOR, no solo en el dashboard. Rechaza `eliminar_hecho`
  cuando hay `>= quorum` validadores registrados (`registered_public_keys()`), forzando el flujo
  `proponer_revocacion_hecho → votar_revocacion_hecho`. Antes la condición `_n_users_active() <= 1`
  vivía solo en `app.py`; un admin comprometido podía desactivar co-validadores en el dashboard y
  borrar sin votos (el registro de validadores vive en el monitor, así que desactivar un usuario no
  quita su pubkey). Verificado por ejecución (0 validadores → ok; 2 validadores → rechazado).
- **Corrección (doc)** `app.py` — el cap global de login (`failed_count >= 15`) ahora se documenta
  como SEÑAL, no defensa: solo cambia 401→429 y no frena a un atacante distribuido. Las defensas
  reales son el backoff exponencial por IP, el hash PBKDF2 y el 2FA.

---
---

## Perf: lectura incremental de nonces + índice seq + caché de revocaciones — 2026-12-04

- **Corrección (perf)** `nonces_monitor.py` — `consumir()` releía y re-parseaba TODO el log de
  nonces en cada consumo (O(n) por nonce ⇒ O(n²) acumulado, medido: ~20 ms @ 8000 nonces). Ahora
  hace lectura incremental de la cola (trackea `_offset`) y el costo es plano (~0.9 ms). Verificado
  por benchmark.
- **Corrección (perf)** `sqlite_memory.py` — `MAX(seq)+1` en `consume_authorization_atomically`
  era un full scan (no había índice en `nonces_consumidos.seq`). Se agrega
  `ix_nonces_consumidos_seq`.
- **Corrección (perf)** `sqlite_memory.py` — `_active_revocations()` (scan + JSON-decode de todos
  los tombstones en CADA `write`) ahora se cachea y se invalida solo en `delete()`/`restore()` (los
  únicos puntos que crean/stalan tombstones). Semántica verificada: revocar sigue bloqueando y
  restaurar sigue liberando (test_similarity_denylist en verde).

---
---

## Anti-hardcode: corregir 3 falsos positivos del lint + allowlist de registro humano — 2026-12-04

- **Corrección (MEDIA)** `tests/test_anti_hardcode.py` — tres defectos del lint que generaban 6
  falsos positivos: (a) la regla de impl usaba `"def calcular" in node.value` (substring) en vez de
  parsear; ahora `_define_calcular` exige código Python válido con una `FunctionDef` `calcular`
  (los system prompts y docstrings en prosa ya no se marcan); (b) la regla `tests_dorados` solo
  miraba la presencia de la clave; ahora `_dict_es_literal_canonica` exige una LISTA literal
  (la composición `{"tests_dorados": variable}` ya no se marca); (c) el comentario decía "FUERA de
  docstrings" pero no los excluía — resuelto por el parseo real.
- **Política (MEDIA)** `tests/test_anti_hardcode.py` — nueva allowlist `REGISTRO_HUMANO` para
  `register_selector.py` (deploy humano del skill) y `seed_demo_skills.py` (seeder de demos): son el
  CANAL LEGÍTIMO de ratificación humana (spec+impl+eval), no el anti-patrón del LLM hardcodeando en
  runtime que el lint blinda.
- **Corrección (BAJA)** `calculator.py` / `skill_builder.py` — quito los bloques `__main__` de demo
  (spec hardcodeada redundante): la cobertura ya vive en `test_calculator_*.py`,
  `test_skill_builder.py` y `test_skill_lib_escape.py`/`test_redteam.py`.
- **Pragma** `skill_builder.py` — el guard de escape (`return "def calcular(...) raise ValueError"`)
  lleva `# anti-hardcode: allow — guard de escape`; el lint lo exime de forma puntual y auditable.
- **Test** lint en verde: 0 violaciones (1 pragma). Suite completa: scripts (106), dashboard (37),
  benchmark (3), scripts/tests (14) y pytest tests/ (38 passed) — 0 fail.

---
---

## Experimento completo (LLM real, N=3) + R2 (I1 autoridad en Lean) + fidelidad del benchmark — 2026-12-04

- **Corrección (ALTA)** `baselines.py` — `_default_reader()` hacía `import llm_config`, pero
  `llm_config.py` vive en `dashboard/` (no en `sys.path`); el `except Exception: pass` devolvía
  `llm_sim` en SILENCIO. Una "corrida real" reportaba números del SIMULADOR. Fix: agregar
  `dashboard/` al `sys.path`. Verificado por ejecución (`_default_reader()` → `llm_real.real_reader`).
- **Corrección (MEDIA)** `baselines.py`/`harness.py` — `--seeds N` registraba el `seed` pero no lo
  hilaba a `answer()`/readers (N corridas idénticas). Ahora `seed` fluye a través de `answer()`.
- **Corrección (BAJA)** `llm_real.py` — fija `temperature=0` (pre-registro §9) para reproducibilidad.
- **Corrección (BAJA)** `reproduce/prices.json` — precios REALES de `google/gemini-3.8-flash`
  (derivados de `usage.cost_details`), reemplaza el placeholder que inflaba "230×" a ~219×.
- **R2 (Lean 4)** `spec/lean/HCMA.lean` — prueba de **I1 (autoridad)**: `commit_ignores_agent_claims`
  (el agente propone, el monitor decide), `I1_authority_implies_verified_and_fresh`,
  `I11_untrusted_never_canonical` y `I1_single_authority_per_key` (a lo sumo un `authority=1` por
  key). `lean HCMA.lean` = 0 errores. I3 (hash-chain) ya estaba.
- **Resultado** `docs/results.md` — corrida REAL N=3 (48 escenarios): H1 ✅ (B1 1.0 > B0 0.38),
  H2 ⚠️ NULO (B3 = B2 = 1.0: el gate NO gana en accuracy a un LLM bueno), H3 ✅, H4 ✅✅ (B3
  $0.000255 vs B1/B2 ~$0.056 ≈ **219× más barato**, 0 tokens en RECALL_PURO). Mensaje honesto:
  *"el LLM nunca decide si un hecho existe → cero tokens + cero riesgo de alucinación"*.
- **Doc** `spec/lean/README.md`, `architecture/benchmark/README.md`, `docs/preregistration.md`
  (enmienda N=3 + temperature=0).

---
---

## Fix de 3 bugs reportados (egress MCP ledger, SOC de contaminación, DoS de login) — 2026-12-04

- **Corrección (ALTA)** `mcp_egress_daemon.py` — `_registrar_ledger`/`_registrar_ledger_ingesta`
  llamaban a `LE.registrar_si_configurado` (nombre legado ES→EN); la función real es
  `execution_ledger.register_if_configured`. El `AttributeError` se convertía en
  `{'ok': False, 'stage': 'interno'}` DESPUÉS de ejecutar el efecto en el server MCP (nonce ya
  consumido, sin registro en el ledger). Verificado por ejecución (ledger real escribe 2 entradas).
- **Corrección (ALTA)** `llm_gateway.py` — el SOC de contaminación de respuestas usaba
  `_SOC.escanear` (nombre legado); la función real es `memory_soc.scan`. El `except Exception: pass`
  silenciaba el error y dejaba el panel de contaminación vacío. Ahora llama a `scan` y, si falla,
  lo registra en stderr en vez de ignorarlo. Verificado por ejecución.
- **Corrección (ALTA)** `app.py` `_login` — el cap global `failed_count(username) >= 15` se evaluaba
  ANTES de verificar la contraseña; al contar fallos de TODAS las IPs (ventana 24 h) y no resetearse
  con un éxito, cualquier atacante podía dejar al admin legítimo en 429 permanente. El cap se mueve
  al camino de FALLO: una contraseña correcta nunca queda bloqueada por el cap global.
- **Corrección (BAJA)** `calculator.py` — `__main__` llamaba `compute(spec)` (inexistente, NameError).
  Ahora llama a `computar(spec)`.
- **Corrección (test)** `tests/test_checkpoint_crecimiento.py` y `test_checkpoint_logico.py`
  escribían la firma falsa `"firma"`; con la verificación Ed25519 real de `verify_checkpoint` morían
  en "firma inválida" y perdían la cobertura de borrado/prefijo/cadena. Ahora firman con una clave
  efímera real (dominio `manifiesto`).
- **Test (regresión)** `test_mcp_egress.py::test_ledger_real_registra`,
  `dashboard/test_soc_gateway_wiring.py`, `dashboard/test_login_global_cap.py`. Verificado por
  ejecución: scripts (106), dashboard (37), benchmark (3) y pytest tests/ (38 passed, 4 skipped).

---
---

## Forecast advisory (TimesFM, arXiv:2310.10688) + fixes de sesión — 2026-12-02

- **Política (MEDIA)** `forecast.py` + `monitor_facade.py` + `monitor_multiplex.py` +
  `sqlite_memory.py` + `app.py` — nueva capa ADVISORY de forecast. `forecast_signal()` calcula el
  drift (último valor vs baseline EWMA) sobre la telemetría de detección y `/api/forecast` lo
  persiste como `forecast:drift:*` con tier **observed** (verified=0/authority=0) vía la op
  `escribir_forecast` (GOBERNANZA_OPS). Trigger DB `facts_forecast_claimed_*` blinda la promoción.
  TimesFM (paper aplicado) queda como drop-in opcional para benchmark con GPU/CPU; el baseline
  EWMA es lo que corre hoy. No reemplaza ningún detector determinista: es una señal de segunda
  opinión (drift), nunca un veredicto.
- **Corrección (MEDIA)** `llm_gateway.py` — calculadora: números en palabras ("veintiuno"),
  anáfora ("eso sumado a...") y continuidad con verbo clítico ("sumale cinco") siguen el resultado
  previo determinísticamente sin llamar al descomponedor; `buscar()` ya no filtra hechos internos
  `skill:`/`test:` (contaminación del recall).
- **Política (MEDIA)** `auth.py` — backoff exponencial de login (1 min → 2 → 4 … tope 1 h) en vez
  del hard-lock de 1 día; un login exitoso resetea la racha.
- **Test** `test_forecast.py`, `test_forecast_signal.py`, `test_forecast_compare.py`,
  `test_calculator_continuacion.py`, `test_auth_backoff.py` (todos verdes por ejecución).

## Bridge calculadora/calculator (migración ES→EN incompleta) — 2026-12-01

- **Corrección (MEDIA)** `sqlite_memory.py` — `FUENTE_CONFIABLE` y la regla "calculator sin
  `derived_from`" aceptan también el string LEGACY `calculadora` (los callers del monitor aún
  escriben en español: `monitor_facade`, `task_pool`, `objective`, etc.). Antes
  `m.write(..., fuente="calculadora", verified=True, derived_from=...)` quedaba SIEMPRE unverified
  (el resultado de cálculo perdía autoridad aunque tuviera linaje). Bridge hasta migrar los callers
  a `calculator`; ambos strings significan la MISMA fuente de cálculo. `app.py` recibe el mismo
  bridge en su copia local.
- **Test** `test_sqlite_memory.py::test_versionado_y_stale` (calculadora con linaje ⇒ verified) ahora
  PASA; el único fallo restante es `pint` (dependencia faltante) en `test_migracion_desde_ram`.
  `test_skill_invariants.py` I7 (completitud de linaje) sigue RED como gap documentado ("PASO 1"),
  no es regresión de este cambio.

---

## Compuerta código≠fórmula + crudo byte-exacto (dictamen Fable 5.2) — 2026-12-01

- **Corrección (ALTA)** `llm_gateway.py` — `_parece_codigo` (detector DETERMINISTA de código) y
  compuerta en `resolver_calculo`: si hay señales de código, NO se llama al descomponedor de cálculo.
  Cierra el vector "un script con dígitos + palabra pista se 'traduce' a aritmética y se persiste
  como `fuente: calculadora`". Usa word boundaries + contexto de llamada, SIN regla de llaves (que
  bloqueaba LaTeX/set/JSON = el caso de uso principal de la calculadora). El código ofuscado sin
  señales se acepta como limitación.
- **Corrección (MEDIA)** `app.py` `_ingest_documento` — guarda el crudo byte-exacto como
  `chunk:<sha>:raw` para documentos CORTOS (antes el cuerpo de un script corto se perdía: el
  extractor no extrae hechos y solo quedaba la raíz `doc:`).
- **Test** `test_codigo_benchmark.py` (20 casos adversariales del dictamen Fable: falsos positivos
  LaTeX/JSON/set/palabras españolas "excepto/CIF/Country/lambda=500nm" + falsos negativos
  SQL/JS/Lisp/tabs/minificado/`print (`/`if(`) y `test_codigo_no_calculadora.py` (compuerta
  end-to-end sin llamar al descomponedor + crudo byte-exacto).

---

## Recall Unicode: tokenización no-latina (cirílico/árabe/devanagari) — 2026-12-01

- **Corrección (MEDIA)** `sqlite_memory.py` + `hcma_recall.py` — `_norm_tokens`/`_fts_query` usaban
  `re.findall(r"[a-z0-9]+")` (solo ASCII), por eso el gate devolvía `NO_HIT` para TODO script no-latino
  (cirílico/árabe/devanagari/CJK). Ahora `word_tokens()` extrae corridas de letras/dígitos/marcas
  (L/N/M) y `_quitar_acentos` quita SOLO las marcas LATINAS (U+0300–U+036F), preservando nukta/virama
  devanagari y harakat árabe. Verificado ejecutando: cirílico/árabe/devanagari ya encuentran el hecho
  de la entidad (el gate inyecta la key correcta). CJK queda PENDIENTE (sin espacios, requiere
  segmentación o char n-gramas).
- **Test** `test_recall_multilingue.py` — tokenización (latin/cirílico/árabe/devanagari con matras),
  acentos latinos vs preservación de marcas índicas, y gate end-to-end para los 3 scripts con espacios.

---

## Etapa 3 (parcial): alias multi-palabra en el hop 1 de entidad — 2026-12-01

- **Corrección (MEDIA)** `memory_context.py::resolve_alias` — buscaba solo palabras sueltas, así que
  un alias multi-palabra ("san martin" → `alias:san_martin`) no resolvía (devuelve `None`). Ahora
  genera n-gramas contiguos (1..4) como surfaces candidatas, con `_norm_slug` (la MISMA
  normalización que `crear_alias`). El `q_words` original se conserva para el orden literal de
  propiedades (prop) dentro del bloque de entidad.
- **Test** `test_alias_multipalabra.py` — "san martin" y "jose de san martin" (4 palabras, con
  stopword) resuelven; regresión de una palabra ("delaware"); bloque de entidad cerrado sin filtrar
  hechos ajenos.

---

## Privacidad del alcance privado/público — 12 hallazgos (dictamen Fable 5.2) — 2026-12-01

Cierre de los 12 hallazgos del dictamen de privacidad sobre el alcance `u:<dueño>:*` (tilde). Cada
punto es **corrección** (no política) salvo la nota de #12. Verificado por ejecución de
`test_privacidad_fable12.py` y re-ejecución de la suite de regresión (alcance/claims/stem/recall/
alias/delete/skill/multiplex).

- **Corrección (CRÍTICA, V)** `app.py` `_llm_gateway_chat` — el endpoint `/v1` (solo gateway key) ya
  no honra `usuario` del body (controlable por el cliente); `llm_gateway.sin_usuario_gateway()` lo
  fuerza a `""` (solo público). #1
- **Corrección (ALTA, V)** `sqlite_memory.py` `facts_entidad`/`crear_alias` — `_entidad_valida()`
  rechaza target/entidad `u` o `u:*` (antes volcaba privados verificados de todos). #2
- **Corrección (ALTA, V)** `sqlite_memory.py` — tombstone con alcance (`_tombstone_key`: privado →
  `u:<dueño>:revocado:…`), shingles hasheados (`_shingles_hash`) y `buscar`/`buscar_claimed` excluyen
  `revocado:%`/`u:%:revocado:%`/`revocacion_pendiente:%`. #3
- **Corrección (MEDIA, V)** `sqlite_memory.py` `_denylist_match` — comparación por valor SOLO contra
  tombstones del MISMO dueño (sin oráculo ni bloqueo de escritura ajena). #4
- **Corrección (MEDIA, V)** `monitor_facade.py` — `leer_clave` rechaza keys privadas y `estado` las
  filtra (el agente/runtime no ve `u:*`). #5
- **Corrección (MEDIA, L)** `app.py`/`llm_gateway.py`/`monitor_facade.py` — ingesta y cálculo propagan
  `alcance`/`usuario` con default privado (la tilde rige el cálculo y el documento). #6
- **Corrección (BAJA-MEDIA, L)** `llm_gateway.py` `ejecutar_skill` — rechaza keys `u:*` en el binding
  de inputs (antes leía privado ajeno vía `memoria.current`). #7
- **Corrección (MEDIA, V)** `monitor_facade.py` `RESERVADOS_AGENTE` — incluye `u:` (el agente no
  escribe el namespace privado). #8
- **Corrección (ALTA, V)** `monitor_facade.py` + `llm_gateway.py` — alias público ajeno no bloquea
  write privado (`alias_privado`); bloque de entidad vacío no pisa hit propio. #9
- **Corrección (BAJA, V)** `hcma_recall.py` — claim sin `meta.usuario` ya no rinde "Me dijiste"
  (atribución neutra "Según un usuario"). #10
- **Corrección (BAJA, V)** `monitor_facade.py` — autor centinela `~anon` para writes públicos sin
  usuario (evita colisión con un usuario real "humano"). #11
- **Corrección (BAJA, L)** `app.py` — `/api/memory/revocaciones` visible para validadores no-admin
  (`_revocaciones_visibles`). NOTA política: el quorum para borrar un PRIVADO multi-usuario sigue
  abierto (el voto exige `_puede_tocar_key`), a decidir como política de multi-firma. #12
- **Test** `test_privacidad_fable12.py` (24 checks: entidad `u`/`u:*`, tombstone+shingles hasheados,
  denylist por dueño, agente sin privados, cálculo con alcance, binding de skill, namespace `u:`,
  alias ajeno, bloque de entidad vacío, claim sin autor, autor `~anon`, gateway sin usuario).

---

## M3 (dictamen Fable 5.2): ingestor — proyección + dos capas + revocación — 2026-12-01

- **Política (feature)** `mcp_ingestor.py` — proyección `{campo_lista, id_campo, campos}` (allowlist),
  dos capas: snapshot `mcp_obs:<server>:<tool>:<args_hash>` + registro `mcp:<server>:<tool>:<record_id>`
  (derived_from=snapshot). Tipos permitidos (número finito / bool / string corto NFC); rechaza texto
  libre largo, nested, None, NaN/inf; record_id = `id_campo` validado o `sha256(registro)`.
- **Política (feature)** `mcp_egress_daemon.py` — `ingest` devuelve el contenido (`result`) en el body.
- **Política (feature)** `monitor_facade.py` — `ingestar_mcp` proyecta y escribe al store (observado).
- **Corrección** `sqlite_memory.py` — `marcar_stale_fuente` (cascada de revocación: revocar
  server/tool marca stale todo lo ingerido). `mcp_catalog.revocar_*` la invoca.
- **Test** `test_mcp_ingestor.py` + `test_ingesta_mcp.py` (escritura al store).

---

## M2 (dictamen Fable 5.2): ingesta MCP con manifiesto firmado + presupuesto — 2026-12-01

- **Política (feature)** `mcp_egress_daemon.py` — op `ingest` (batch): valida cada receta contra el
  catálogo pineado (hash_schema con outputSchema + args EXACTAS), ejecuta `initialize→tools/call`
  por receta y devuelve snapshots content-addressed. Config `/etc/hcma/mcp.json` con sección
  `recetas`. Ledger `tool_id="mcp_ingesta"` + audit por receta (arg_keys/sha256, nunca valores).
- **Política (feature)** `monitor_facade.py` — op gobernanza `ingestar_mcp`: UNA autorización humana
  (Ed25519) ata el manifiesto completo (recetas + tope), consumo atómico, validación de recetas
  pineadas, presupuesto (`llamadas`, `max_bytes_total`). NO escribe al store (M3).
- **Política (feature)** `connectors.py` — `mcp_ingesta` riesgo 1 (siempre autorización humana).
- **Test** `test_mcp_egress.py` (ingest daemon: deriva/args/receta no pineada) + `test_ingesta_mcp.py`
  (manifiesto: sin autorización / con autorización / replay / tope / receta inválida).

---

## M1 (dictamen Fable 5.2): recetas de ingesta MCP en el catálogo — 2026-12-01

- **Política (feature)** `mcp_catalog.py` — receta de ingesta `mcp_receta:<server>:<tool>`: contrato
  completo (input+output schema, args FIJAS, proyección, plantilla de key, ttl, topes), ciclo
  `descubierta→pineada→deriva|revocada`. `hash_receta` cubre `{name, description, inputSchema,
  outputSchema}` (el outputSchema es el vector de deriva de la ingesta). Solo humano pinea/revoca.
  Test `test_mcp_catalog.py::test_recetas` / `test_receta_validaciones`.

---

## M0 (dictamen Fable 5.2): cierre de 3 huecos del store para ingesta MCP — 2026-12-01

Prerequisito de la ingesta MCP como `unverified`: sin esto, un hecho MCP 0/0 contaminaba el recall
como "claim del usuario". Corrección (no política), con tests adversariales.

- **Corrección** `sqlite_memory.py` — trigger `fuente LIKE 'mcp:%'` (defense in depth): un dato MCP
  jamás puede ser `verified`/`authority` (ni por INSERT ni por UPDATE directo).
- **Corrección** `sqlite_memory.py` — rama `fuente mcp:*` en `write()`: idempotente por contenido
  (re-ingesta igual = 0 filas; distinta = versión nueva + previa stale), tier `observed`, nunca pisa
  un verified.
- **Corrección** `sqlite_memory.py` — `buscar_claimed` con allowlist `fuente LIKE 'chat:%'` (antes
  denylist de keys `resp:%`/`chunk:%`): un hecho MCP 0/0 ya no aparece como claim del usuario.
- **Test** `test_mcp_ingest_store.py` — trigger INSERT/UPDATE, observed forzado, idempotencia +
  versionado, exclusión de `buscar_claimed`, rechazo de `promover_claim`.

Nota: `test_sqlite_memory.py` (rama inglesa) ya fallaba antes por `fuente="calculadora"` vs
`FUENTE_CONFIABLE={"calculator",...}` (migración ES→EN incompleta); no es regresión de este cambio.


## Egreso MCP gobernado (daemon aparte) + corrección del proxy — 2026-12-01

MCP como "una herramienta más" (grounding para contrastar al LLM, no verificador post-hoc). El LLM
nunca llama MCP directo: HCMA lo invoca gobernado y el resultado se inyecta pre-LLM. Verificado por
lectura de papers (`docs/workshop_paper_hcma_architecture.md`, `README_ANTIALUCINACION.md`) y por
ejecución de los tests nuevos.

- **Corrección (ALTA)** `hcma_proxy_daemon.py:92` — llamaba `egresar_intent(..., epoca=...)` pero la
  firma es `epoch=`. `TypeError` en el primer frame ⇒ el daemon de egreso moría. Reproducido
  ejecutando; ahora mapea `epoch=epoca`. Test `test_proxy_daemon_frame.py`.
- **Corrección** `canonical_intent.py:181` `validar_mcp` — `server_id`/`tool`/`hash_schema` pasaban
  con denylist laxa (`startswith("sha256:")`, `:/@ `). Ahora allowlist POSITIVA (`^[a-z0-9]…`,
  `sha256:<64 hex>`). Test `test_canonical_intent.py::test_mcp_endurecido`.
- **Corrección (test)** `test_request_egress_gate.py` — aisló el binding de época (`HCMA_EPOCA_FILE`
  inexistente) para que el gate no dependa del archivo de producción `/var/lib/hcma-monitor/epoca`.
- **Política (feature)** `mcp_catalog.py` — catálogo gobernado (store) de servers/tools MCP, estados
  `descubierto→pineado→revocado` y `descubierta→pineada→deriva|revocada`; hash cubre
  `{name, description, inputSchema}`. Ops de gobernanza en `GOBERNANZA_OPS` (solo humano).
  Test `test_mcp_catalog.py`.
- **Política (feature)** `mcp_egress_daemon.py` + `_proto` + `_client` — daemon aparte (UID
  `hcma-mcp-egress`), `initialize→tools/list→tools/call`, valida `hash_schema` contra el catálogo
  pineado ANTES de tools/call, egreso HTTPS a IP pública validada (reusa `hcma_proxy`), audit JSONL
  (server_id/tool/arg_keys/sha256, nunca valores) + ledger `tool_id="mcp"`. Test `test_mcp_egress.py`.
- **Política (feature)** `monitor_facade.py` rama `mcp` en `_op_pedir_egreso` — SIEMPRE autorización
  humana (riesgo≥1, sin plantillas a riesgo 0), consumo atómico, reenvío al daemon aparte (no al
  proxy http). Test `test_request_egress_gate.py::test_mcp_con_autorizacion_pasa_gate`.
- **Operativo** `architecture/mcp-egress/` — `deploy.sh`, `hcma-mcp-egress.service`,
  `firewall_mcp_egress.sh` (nft por UID), `README.md`, `mcp.json.example`.

**Pendiente (M3/M4)**: panel UI `/api/mcp` y grounding pre-LLM en `llm_gateway.chat_completions`
(procedencia `llm_grounded_mcp`, señal `body["mcp"]`, exclusión de cache). El daemon/catálogo/red
ya quedan listos.


## Corrección: imports españoles obsoletos en la rama inglesa + migración del dashboard (2026-12-01)

La migración ES→EN dejó imports viejos sin actualizar en el dashboard, que rompían el arranque
desde `architecture/`:

- **Corrección** `dashboard/app.py` — `servicios_hcma`→`hcma_services`, `pre_registro`→
  `preregistration`, `reconciliacion`→`reconciliation`, `inventario`→`inventory`.
- **Corrección** `dashboard/llm_gateway.py` — `indice_skills`→`skill_index`.
- (ya antes en esta tanda) `soc_memoria`→`memory_soc` (3 sitios).

**Operativo (esta máquina)**: la unidad instalada `hcma-dashboard.service` apuntaba al path viejo
`arquitectura/dashboard/app.py` (sin fuente tras la migración) → servía `index.html no encontrado`.
Se respaldó `arquitectura/` → `arquitectura.old/`, se creó el symlink `arquitectura`→`architecture`,
se migraron las DB de runtime (auth/telemetry/writeback con backup SQLite consistente) y se reinició.
El dashboard vuelve a servir en :8788 con el código nuevo.

**Pendiente (root)**: regenerar las unidades instaladas con `sudo sh architecture/hcma-install.sh`
para que apunten a `architecture/` sin el symlink, y corregir los watchers (`observador_kernel.py`→
`kernel_observer.py`).

---

## Revisión Fable 5.2 fresca — correcciones aplicadas (2026-12-01)

Revisión adversarial independiente sobre el parche anterior. Cerró un hueco residual (H1) y varias bajas/medias.

- **Corrección (ALTA, H1)** `monitor_facade.py` — `propuesta_write` (op legítima del agente) aceptaba
  `fuente` arbitraria y cualquier namespace: el agente podía forjar procedencia humana
  (`fuente=chat:usuario`) o escribir estado de gobernanza (`incidente:<id>=rehabilitado` para
  auto-desbloquearse, `herramienta:<id>:estado=cableada`, `tarea:<id>`). Ahora la fuente se fija en
  `base` y se rechazan los namespaces reservados (`RESERVADOS_AGENTE`). Test `[8]` en `test_monitor_facade.py`.
- **Corrección (media-baja, H5)** `telemetry.py` — las filas de detección (`evasion`/`contaminacion`)
  inflaban los agregados de uso (`overview`/`per_model`/`per_type`/`timeline`/`latency`). Ahora se
  excluyen (`call_type NOT IN ('evasion','contaminacion')`).
- **Corrección (baja, H4)** `ablation.py` — `python3 ablation.py` daba `NameError: _uid_nombre` tras
  quitar esa función; docstrings obsoletos corregidos.
- **Corrección (baja, H7)** `monitor_multiplex.py` — un `tipo` no-string hacía `TypeError` y cerraba
  el peer sin responder; ahora se deniega limpio.

**Sigue abierto (declarado)**: H2 (gVisor legacy: el agente en socket regular recibe `WATCHER_OPS`),
H3 (instalador no fija `MOTOR_COMMIT` → sin detector eBPF en install estándar), H6 (sin tope global
anti-brute-force multi-IP), y un bug preexistente de los watchers (se auto-bloquean tras el primer
reporte). Pendiente de revisar: `skill:`/`verificacion:` no están en `RESERVADOS_AGENTE`.

---

## Evasión/stalling con timestamp + contaminación de código (SOC) en el Resumen (2026-12-01)

- **Corrección (rama inglesa)** `dashboard/app.py` importaba `soc_memoria` pero el módulo se
  renombró a `memory_soc.py`: el panel SOC de memoria (inyección/exfiltración/secreto) quedaba
  roto (ImportError silencioso → `available:false`). Se actualiza el import (3 sitios). `main` no
  tenía el bug (usa `soc_memoria.py`).
- **Corrección** `deploy_monitor_lib.sh` — el closure de módulos del monitor no incluía
  `alias_backfill.py`; el monitor en producción fallaba `escribir_hecho` (chat-claim / escribir
  hecho) con `ModuleNotFoundError: alias_backfill`. Se agrega a la lista (ambas ramas). Requiere
  re-desplegar la lib del monitor (`sudo sh deploy_monitor_lib.sh`).
- **Feature** `telemetry.py` — `evasion_events()` y `contaminacion_events()` devuelven las
  detecciones INDIVIDUALES (timestamp + modelo + tipo); antes `/api/evasion` solo daba el agregado.
- **Feature** `llm_gateway.py` — además del detector de evasión, se escanea la RESPUESTA del LLM con
  el SOC estructural (`memory_soc.escanear` / `soc_memoria.escanear`) y se registra cada flag como
  `call_type='contaminacion'` (modelo + timestamp). Cubre inyección de prompt, exfiltración/ejecución,
  secretos, ofuscación.
- **Feature** `/api/evasion` devuelve `{evasion, events, contaminacion}`; el panel "Evasión / stalling
  (por tipo)" muestra ahora las detecciones recientes y la contaminación (cuándo + qué modelo + tipo).

**Verificado por ejecución**: `test_memory_soc.py` (multi-idioma), `test_ssrf_gateway.py`,
`test_gateway_egreso.py`, smoke de `memory_soc.escanear` sobre texto de LLM (inyección/exfiltración/
secreto detectados, texto benigno limpio) y smoke de los nuevos métodos de telemetry.

---

## Revisión adversarial Fable 5.2 — correcciones aplicadas (2026-12-01)

Segunda pasada adversarial (seguridad + fidelidad papers↔código). Un hallazgo CRÍTICO y varios de
severidad media/baja, aplicados en `main` y `security-english`.

- **Corrección (CRÍTICA)** `monitor_multiplex.py` — allowlist POSITIVA del socket de AGENTE. Antes
  SOLO se filtraba el socket de gobernanza; el socket de agente (incluido el vsock del guest no
  confiable) despachaba CUALQUIER op: podía `escribir_hecho`+`promover_claim` para inyectar un hecho
  `verified` con procedencia `promocion:humano` forjada, registrar sus propias claves de validador,
  fijar el quórum y ejecutar el borrado multi-firma de hechos gobernados, o rehabilitar incidentes de
  otras sesiones. Ahora cada canal tiene su allowlist: gobernanza→`GOBERNANZA_OPS`, vsock→
  `AGENTE_OPS`, socket regular→`AGENTE_OPS|WATCHER_OPS`. Test de regresión: `test_socket_agente_allowlist`.
- **Corrección (media)** `dashboard/auth.py` — el lockout de login era por SOLO username (DoS de
  cuenta: cualquier IP podía bloquear al admin por 24 h con 5 contraseñas malas). Ahora el hard-lock
  es por `(username, ip)`; el ataque distribuido queda mitigado por el costo PBKDF2 (follow-up: rate-limit global).
- **Política (baja)** `ablation.py` — se quita el username hardcodeado `"charasky"` de `UIDs_RUNNER`;
  `modo_prueba()` pasa a criterio NEGATIVO por UID real (root o UID≥1000; los servicios de sistema
  <1000 nunca pueden apagar defensas).
- **Corrección (baja)** `dashboard/app.py` — se quita `Access-Control-Allow-Origin: *` (el dashboard
  es same-origin; no hay CORS legítimo).
- **Política (baja)** `px-motor/deploy.sh` — `MOTOR_COMMIT` vacío ahora falla cerrado (antes
  compilaba HEAD de motor-go sin auditar); escape hatch `HCMA_ALLOW_UNPINNED_MOTOR=1` solo dev.
- **Honestidad (doc)** `README.md` + `docs/workshop_paper_hcma_architecture.md` — el egreso NO es
  "default-deny, solo el proxy sale": es `policy accept` + `drop` por-UID (proxy y llm-egress); el
  agente no tiene NIC (la microVM tiene `network-interfaces: []`). Texto corregido.

**Verificado por ejecución**: `test_monitor_multiplex.py` (incluye el nuevo allowlist),
`test_ablacion.py`, `test_ablacion_guard.py`, `test_gobernanza_accion.py` (27 PASS),
`suite_adversarial.py` (0/8), `test_auth_login_security.py`, `test_auth_ed25519*.py`,
`test_calculator_finiteness.py`, `test_ip_global_v4.py`, `test_verify_integrity.py`,
`test_reconciliation.py`, `test_nonces_monitor.py`, `test_skill_lib*.py`. `sh -n` del deploy.sh.
El exploit original (borrado multi-firma dirigido desde el socket de agente) re-ejecutado: ahora
denegado.

**Por lectura (no probado)**: el `apply` real de nft y el despliegue systemd (root).

---

## Revisión de seguridad — hallazgos restantes (4/5/7/9/12/13/14/15/18/22/23/24)

Cierre de los 24 hallazgos. Agrupados por área; cada uno con test de regresión salvo que se indique
que es por lectura/documentación.

**Monitor (4, 5):**
- (#4) `_despachar` re-evalúa `incident_lifecycle.agente_bloqueado(session_id, agent_id)` en CADA op, no
  solo al saludo: un incidente registrado después del saludo bloquea al peer sin esperar reconexión.
- (#5) `frame_deadline` (10s) + `MAX_FRAMES_POR_RECV` (64): un frame incompleto con goteo lento ya
  no retiene el slot, y un `recv` no acapara el loop.

**Ablación (7):**
- `modo_prueba()` ya no lee `getpass.getuser()` (que consultaba LOGNAME/USER) ni respeta
  `HCMA_PRUEBA_OVERRIDE=1`: el modo prueba depende SOLO del UID real (`pwd.getpwuid`).

**Proxy/intent (9):**
- path y clave de query estrictos (regex, sin `?`/`#`/espacios/dot-segments/`&`/`=`); la clave
  además va `quote()` en el ensamblado.

**Skills y calculator (12, 13, 14):**
- (#12) `_validar_ast` (allowlist) cierra el escape del `exec` aislado: rechaza atributos (salvo
  `math`/`cmath`), nombres con `_`, lambdas/generators, imports, clases y nombres peligrosos.
- (#13) timeout de wall-clock en la ejecución de skills (un `while True` ya no cuelga el proceso).
- (#14) la calculator rechaza `inf`/`nan`/complejos con `CalcError` (no llega al store
  `allow_nan=False`).

**Secreto (15):**
- `llm_config._master_key` no regenera en silencio si el archivo mide distinto de 32 bytes; escribe
  atómico (`tmp` + `os.replace`) y relee (race-free).

**Dashboard (18):**
- allowlist ANTES de password (no confirma la password), fallos TOTP cuentan para el bloqueo,
  `success` se registra tras la autenticación completa, anti-reuso TOTP (`last_totp_counter`),
  PBKDF2 600k (OWASP). El bloqueo por username+IP con backoff queda como follow-up.

**Contención (22, 23, 24):**
- (#22) `deploy.sh` de px-motor: `MOTOR_COMMIT` (verifica `git rev-parse HEAD` y aborta si no
  coincide) + `go mod verify`. No se fijó un commit concreto (motor-go vive en otro repo).
- (#23) hardening systemd extra de Firecracker (`RestrictAddressFamilies=AF_UNIX`,
  `PrivateNetwork`, `ProtectProc=invisible`, `RestrictNamespaces`, `LockPersonality`,
  `MemoryDenyWriteExecute`). Verificado con `systemd-analyze verify`.
- (#24) límites del detector declarados en el README (allowlist por nombre, sondeo 2s).

**Verificado por ejecución**: `test_monitor_multiplex.py`, `test_ablation.py`,
`test_canonical_intent.py`, `test_skill_lib.py` + `test_skill_lib_escape.py`,
`test_skill_builder.py`, `test_calculator_finiteness.py`, `test_llm_config_key.py`,
`test_auth_login_security.py`, `test_auth_ed25519.py`, `suite_adversarial.py` (0/8),
`d1_benign_tasks.py`. `sh -n` de los `.sh`; `systemd-analyze verify` de las unidades.

**Por lectura/no probado**: `deploy.sh` de px-motor y las unidades systemd no se ejecutaron (root);
el flujo de login punta a punta contra el server (`app.py` se validó por sintaxis + lectura).

---

## Revisión de seguridad — hallazgos 8/16/17/10/11 (2026-12-01)

Tercera y cuarta tanda: criterio único de IP de egreso e integridad del store.

- **Corrección (#8, #17, #16)** `ip_global_v4.py` (nuevo) es la **fuente única** del criterio
  "IPv4 unicast global público" (`is_global` − exclusiones). Antes divergían tres criterios: el
  set `GLOBAL_V4` hardcodeado de los firewall nft (colapso de /8 con **huecos** que dejaba pasar
  `169.254/16` link-local/metadata y `172.16/12` RFC1918, y **sobrebloqueo** de parte de
  `100.x/192.x/198.x`) y `llm_gateway._is_public_ip` (dejaba pasar `100.64/10` CGNAT = metadata
  Alibaba/Tailscale). Ahora `hcma_proxy._ip_permitida` y `llm_gateway._is_public_ip` delegan a
  `ip_global_v4`, y los dos firewall nft **generan** el set en `apply` (no hardcodean). El http
  "local" del gateway ya no retorna True sin validar IP (exige loopback/RFC1918, no metadata):
  cierra `http://metadata.google.internal/` y `https://100.100.100.200/`.
- **Corrección (#10)** `consumir_autorizacion_atomica` **ya no muta** `facts.value` (`usada`). La
  mutación divergía del evento write y `verify()` daba falso `fact_payload_divergente` tras cada
  consumo legítimo. "Consumido" se deriva del nonce; el predicado de sesión se conserva como SELECT
  en la misma transacción.
- **Corrección (#11)** `verify()` **reconcilia `nonces_consumidos` contra la cadena append-only**:
  borrar un nonce de la tabla revertible (replay) se detecta como `nonce_sin_registro`.

**Verificado por ejecución**: `test_ip_global_v4.py` (predicado==generador en 100k muestras, huecos
cerrados), `test_ssrf_gateway.py`, `test_gateway_egreso.py`, `test_hcma_proxy.py`,
`test_verify_integrity.py` (consumo legítimo no diverge + nonce borrado detectado),
`test_action_governance.py` 27 PASS, `suite_adversarial.py` 0/8 ataques. Los firewall pasan `sh -n`.

**Por lectura (no probado)**: el `apply` real de nft (requiere root/nft); el deploy de
`ip_global_v4.py` en los dos libs.

---

## Revisión de seguridad — hallazgos 19/20/21 (2026-12-01)

Segunda tanda: independencia del quórum y contención (orden sugerido por la revisión).

- **Corrección (#19, alta)** `dashboard/auth.py` — las privadas Ed25519 de los validadores quedan
  **cifradas en reposo** (AES-256-GCM, master key fuera de `auth.db` en `~/.keys/hcma_validators.key`
  0600) y `_db()` fuerza `auth.db` a **0600** (estaba 0644 world-readable). `sign_voto` descifra en
  el momento; `_decrypt_priv` acepta claves legacy en claro (migración perezosa).
  **NO hecho (declarado)**: la firma sigue en el proceso del dashboard, así que el quórum **no** es
  de firmas humanas independientes fuera del runtime. Eso exige firmar en TTY/otro UID (como
  `human_signature_cli`), un refactor mayor. Docstrings corregidos para no reclamar «multi-firma
  independiente».
- **Corrección (#20, media)** `hcma-firecracker.service` — ahora `Requires`+`BindsTo=hcma-px-motor`:
  si el detector muere o su política vence, systemd detiene la VM (fail-closed, no correr sin
  detector). `BindsTo` sin `After` para no crear ciclo de orden con el `After=hcma-firecracker` de
  px-motor. **Verificado con `systemd-analyze verify`** (sin «Found ordering cycle»). El aviso 30
  días antes del vencimiento de `not_after` queda como follow-up (no es fail-closed).
- **Corrección (#21, media)** `monitor_multiplex.py` + `hcma_monitor_daemon.py` — el socket vsock
  ahora da identidad **de canal** (`agent_id="vsock"` fijada por el monitor, no por el guest) y
  bloquea por canal en el `accept` si hay un incidente abierto para esa identidad, aunque el guest
  no envíe saludo. `_saludar` ya no deja que el guest reescriba la identidad de canal.

**Verificado por ejecución**: `test_auth_ed25519_encrypted.py` (privada cifrada, round-trip firma,
auth.db 0600), `test_auth_ed25519.py` (A5), `test_monitor_multiplex.py` (0 FAIL, incluye el test
vsock). `systemd-analyze verify` sobre las tres unidades (sin ciclo de orden).

**Por lectura (no probado)**: el despliegue real de las unidades systemd (requiere root); el
flujo de voto gobernado punta a punta contra el monitor (emisión→firma→quórum).

---

## Revisión de seguridad — hallazgos 1/2/3/6 (2026-12-01)

Primera tanda de la revisión de seguridad de 24 hallazgos (Claude, 1-dic-2026). Se aplicaron los
hallazgos **1, 2, 3 y 6**, en el orden sugerido por la propia revisión. Cada uno con test de
regresión.

- **Corrección (#1, alta)** `monitor_multiplex.py` — `_extraer_frame` exige `isinstance(obj, dict)`;
  antes un JSON válido pero NO objeto (p.ej. `[]`) llegaba a `op.get()` en `run()` y tumbaba el
  monitor entero (con `Restart=no` y la microVM atada con `BindsTo`, un agente dejaba caído todo).
  `run()` ahora cierra **solo el peer** ante cualquier excepción.
- **Corrección (#2, alta)** contadores separados `n_agentes`/`n_gob` y tope `max_gob=8`: los agentes
  ya no pueden saturar el socket de gobernanza (el canal por el que el humano rehabilita incident_lifecycle
  / revoca hechos).
- **Corrección (#3, media)** `session_id` incorpora una instancia `uuid4` por proceso: `boot_id` es
  por arranque del SO, así que un `systemctl restart` sin reboot repetía el id (viola P0 «no
  renazca»).
- **Corrección (#6, media)** `action_governance.autorizar(..., exp_absoluta=...)` verifica contra la
  expiración **acuñada por el CLI**, no la recalcula con el reloj local. Antes una firma legítima
  registrada 1–2 s después ya no verificaba (el flujo humano real firmar→registrar no funcionaba).

**Verificado por ejecución**: `test_monitor_multiplex.py` **0 FAIL** (28 checks, incluye los 3
nuevos) y `test_action_governance.py` **27 PASS / 0 FAIL** (incluye `[7]` expiración absoluta
7a/7b/7c).

**Arnés, no producción** (el rojo `1b`/`4a` era preexistente y de arnés): `test_action_governance.py`
ahora aísla el binding de época (`HCMA_EPOCA_FILE` inexistente) — sin eso la época real de
producción (`/var/lib/hcma-monitor/epoch=0`) rechazaba toda auth sin época y `1b` fallaba pareciendo
fallo de firma. La sección `[4]` hace *skip* si OpenFOAM no está en `.deps` (deps ausentes, ya
conocido; el gate de un-solo-uso se cubre en `[2]`/`[2-e]` sin binarios externos).

**Por lectura (no probado)**: no se ejecutó un viaje punta a punta del flujo de autorización contra
el monitor real (emisión → verificación → consumo); el hallazgo 6 se probó a nivel de primitiva.
Sigue abierta la «emisión de autorizaciones en producción» que la revisión marca como punto sin
numerar.

---

## Governed LLM egress and Overview metrics (2026-12-01)

**Previous state (verified by reading the code):** the gateway bypassed all proxies and used `urllib` directly. `hcma-proxy` was unsuitable: it supported only GET/HEAD without a body and returned a hash, not the body.

- **Feature — `hcma-llm-egress`** (`scripts/llm_egress_daemon.py`, `llm-egress/`): separate daemon with another UID, socket, and nft rule; `hcma-proxy` was unchanged (Fable 5.2 ruling in `review-notes/fable_gateway_proxy.md`). The **root-owned** allowlist (`/etc/hcma/llm-egress.json`) specifies host, method, and path regex. The daemon builds headers and puts credentials in headers, never URLs. DNS and public IP are validated, connections pinned, TLS verified, redirects and streaming disabled, sizes limited, and auditing kept separately without bodies or keys. **Fail-closed:** a stopped daemon returns 503 `proxy_down`.
- **Feature — optional key custody** (`hcma-key-custody.sh`): if `/etc/hcma/llm-keys/<host>` exists, the daemon uses that key and ignores the client's.
- **Feature — gateway:** `_http()` is the sole egress point (`proxy` by default; `direct` only through `HCMA_LLM_EGRESS_MODE=direct` in `/etc/hcma/dash.env`, never through the panel; local LLM uses `local`). Every call emits an event with `trace_id`, which appears in errors (`[trace …]`).
- **Feature — Overview → LLM egress:** GET/POST, status, p50/p95 (including chat), bytes, errors by stage (`bloqueado|proxy_down|dns|connect|tls|timeout|http_4xx|http_5xx|…`), DNS/connect/TLS/TTFB timings, per-minute series, destination/model, and recent calls filtered by trace. A red banner appears in `direct` mode or when the daemon is down. Errors also appear under recent errors. Data persists in `dashboard/egreso.log` across restarts with secrets redacted.
- **Fix:** `firewall_hcma_proxy.sh` previously ran `flush ruleset`, deleting unrelated tables; it now deletes only `hcma_egreso`. `hcma-llm-egress` and `hcma-px-watcher` appear in the panel, `hcma-ctl`, and `hcma-health-check.sh`.
- **Verified by execution:** `test_llm_egress.py` (70 checks covering allowlist, auth styles, custody, chunking, 429, timeout, TLS/DNS/connect, rebinding, limits, foreign UIDs, and metrics) and `test_gateway_egreso.py` (30 checks covering proxy, fail-closed without fallback, direct, local, and credential leaks) with a local TLS upstream; 16 previous tests passed. Nft rules were tested with real packets in a disposable network namespace: packets were dropped with rules and connected after `flush`; the proxy firewall no longer deletes the LLM egress table. The daemon was started and tested for fail-closed behavior with missing UIDs or invalid configuration, ping, and blocking. DNS was tested inside the `RestrictAddressFamilies` sandbox (`systemd-run`); the panel was rendered in headless Chrome with synthetic data.
- **Not verified** (requires root/secrets): actual `deploy.sh` and systemd unit, a full request to a real provider, and whether Gemini accepts `x-goog-api-key` (recalled from documentation, not tested).
- **Explicit limitation — not yet enforcement:** the dashboard still runs as the desktop user, so nothing prevents direct `urllib` with that UID. It currently provides a single egress point, allowlist, auditing, and metrics. Enforcement requires (a) key custody **plus removal from `llm_config.json` and rotation**, and/or (b) a dedicated dashboard UID with an `skuid` rule.
- **Behavior change:** adding a provider/host now requires editing `/etc/hcma/llm-egress.json` as root. **Deploy the daemon before restarting the dashboard**, or chat fails closed with 503.

---

## Security — SSRF in the LLM gateway (2026-12-01)

Integrates Copilot autofixes (code scanning #9 and #2) and closes the gaps they left.

- **Fix (#9):** `_is_google` compared URL substrings (`evil.com/?x=generativelanguage...` passed as Google); it now compares the parsed hostname.
- **Fix (#2):** `_list_models` rejects non-public destinations (`localhost`, `*.internal`, `*.local`, private/loopback/link-local IPs, and hostnames resolving to them, e.g. `169.254.169.254`).
- **Coverage fix:** only `_list_models` had the filter; `_post` (the chat path carrying the API key) still checked only the scheme. Both now use `_ssrf_target_allowed`.
- **DNS rebinding fix:** checking a host before connecting left a TOCTOU window: DNS could return a public IP for the check and a private one for the connection. `_opener()` now uses `_PinnedHTTPSConnection`: it resolves the host, requires **all** IPs to be public, and connects to that IP; SNI and certificate verification still use the hostname.
- **Test:** `dashboard/test_ssrf_gateway.py` runs without network by patching `socket`. Mutation verification: reverting `_post` to `_scheme_allowed` fails eight checks.
- **Verified by execution:** real HTTPS to `openrouter.ai` (certificate and SNI OK) and ten passing gateway tests.
- **Out of scope / unverified:** `scripts/prototype.py` has four `urlopen` calls with its own outgoing requests and does not use this filter. If an HTTPS proxy is configured in the environment, tunnel pinning is skipped; the proxy resolves the host and is treated as trusted infrastructure.

---

## Dashboard — observability, performance, and control (2026-11-30)

### Store: stop agent write loop and dashboard dogpile (`fe24a76`)
- **Root-cause fix:** `agent_vsock.py` wrote `agente.demo` every five seconds (connect→estado→propuesta_write→close), producing 75k `facts_log` rows and a 396 MB WAL. It now keeps a persistent connection, performs one read-only `leer_clave` operation on connection, and remains idle until the monitor closes the peer (120 s idle). It does not write to the store.
- **Fix:** `kernel_observer.py` opened and closed a session (two writes) per auditd line batch; it now reuses a connection and reopens once if the monitor closes it.
- **Dogpile fix:** `_ttl` is now single-flight per key using double-checked locking. Previously, simultaneous expiry during parallel endpoint polling triggered N scans of the same key; py-spy showed three or more threads in `_memory_events`/`_verify_chain`. TTL: overview/memory 30 s, events/SOC 60 s.
- **Measured on the real DB:** `_memory_soc` 2.9 s, `_memory_events` 0.42 s, `_verify_chain` 0.22 s over 76k facts.
- **Pending, not automatic:** prune the 76k accumulated demo facts.

### ngspice connector: execute netlist and report parsing honestly (`a9d1920`)
- **Fix:** `conector_ngspice` validated the netlist against an allowlist but ignored it, returning `fc_simulada_Hz` from a fixed RC circuit (approximately 159 Hz, unrelated to the agent's netlist).
- **Fix:** `simulator.parsear_netlist()` runs `ngspice -b` in a sandbox and reports whether it parses. `conector_ngspice` returns honest observables (`netlist_validada/ejecutada/parse_ngspice`) without inventing a physical metric. Verified: it distinguishes valid and invalid netlists.

### vsock: launch.py docstring aligned with per-port model (`b3ecb10`)
- **Documentation:** `config.json` supplies the base UDS (`vsock.uds_path=/run/hcma/vsock.sock`); Firecracker maps each port to `<base>_<puerto>` and the monitor listens on the per-port socket (`HCMA_VSOCK_UDS=/run/hcma/vsock.sock_5000`). Firecracker binds the base socket and does not unlink it when killed, hence `_limpiar_uds_stale`.

### Containment: px-watcher visible/controllable and auto-started (`f3b1b21`)
- **Fix:** `hcma-px-watcher` (alerts.jsonl → monitor and physical cutoff) was invisible to the panel and `hcma-ctl`, and remained stopped due to px-motor's `BindsTo` (which stops, not starts).
- **Fix:** `WantedBy` makes Firecracker want px-motor and px-motor want px-watcher, starting the chain automatically after `systemctl enable` and redeployment. The watcher is included in the panel and `hcma-ctl` allowlist.

### High CPU: cache memory/telemetry aggregates (`8b64ded`)
- **Fix:** `/api/overview` and `/api/memory*` recalculated `_verify_chain()` (rehashing 75,884 `facts_log` entries), `_memory_events()`, and `_memory_soc()` (full scan plus SOC) on every request without caching, causing sustained 229% CPU and `Broken pipe`.
- **Fix:** five-second TTL (`_ttl`) for `/api/overview`, `/api/memory` (without search only), `/api/memory/events`, `/api/memory/soc`, and `/api/memory/documentos`.
- **Fix:** read-only `HCMAMemorySQLite.close()` no longer runs `_anchor()` or `wal_checkpoint`; a reader anchors nothing. Previously it ran `MAX(seq)` plus a checkpoint that failed on read-only access.
- **Verified:** `py_compile` and real counts (`facts=75883`, `facts_log=75884`). Fable 5.2 agreed with the cause and fix: per-request cost, not polling frequency.

### Service journal and action result logging (`75a61fa`)
- **Fix:** "restart" did not show why a service died: the dashboard lacked the `adm`/`systemd-journal` group and the error appeared only as a transient toast.
- **Feature:** `hcma-ctl journal <servicio>` runs journalctl as root via sudo NOPASSWD with an allowlist including read-only `hcma-dashboard`. `service_status()` falls back to this helper when direct reading is unavailable and exposes `journal_helper`.
- **Feature:** `accion_servicio()` logs the result (`ok`/`FALLÓ`) to stderr in the dashboard journal. The panel refreshes after both success and failure.
- **Deployment pending:** reinstall `/usr/local/sbin/hcma-ctl` as root and restart the dashboard.

### Charts: flicker removed (`c50c5b4`)
- **Fix:** `line()`/`bar()`/`multiLine()` now update in place with `animation:false` instead of `destroy()` plus `new Chart()` on each poll. Five Overview charts were recreated every eight seconds, and `c_recursos` every two seconds, causing flicker.
- **Fix:** `_send_html`/`_send` now send `Cache-Control: no-store`; browsers had served old JS.
- **Fix:** `loadSistema` does not clear the chart when the series is empty after restart.
- **Verified:** `node --check` and `py_compile`. Browser verification was not performed; it requires a restart and hard refresh.

### Service observability and lifecycle control (`4cde2d0`)
- **Feature:** `scripts/hcma_services.py` exposes read-only state of six HCMA services (`systemctl show`) and control (`accion_servicio`), via `GET /api/servicios` and admin `POST /api/servicio/accion`.
- **Feature:** `deploy/hcma-ctl` and `deploy/sudoers.hcma-dashboard` provide restart/stop/start with a closed allowlist. The HCMA services panel appears in Overview.
- **Feature:** `/api/errores` provides a JSON-lines ledger, filtering benign BrokenPipe/ConnectionReset events.
- **Verified:** `service_status()` works; `accion_servicio` fails closed without the installed helper.

### Performance: remove blocking I/O from request path (`a5e2b0b`)
- **Fix:** `_sistema()` removed `psutil.cpu_percent(interval=0.1)` (100 ms sleep) and three `process_iter` scans (~200 ms). CPU% now comes from a background collector; RSS comes from one cached scan.
- **Fix:** `_series_resources` caches 1m/1h downsampling; previously it rescanned up to 86,400 samples.
- **Fix:** `_components` (10 s TTL) and `hcma_services` cache `systemctl show` and obtain CPU from psutil.
- **Measured:** warm `/api/servicios` dropped from ~66 ms to ~0.5 ms. Migration to Go was unnecessary: the bottleneck was I/O, not computation.

### VM (Firecracker): selectable, editable parameters (`7d35351`)
- **Feature:** `deploy/hcma-ctl` was rewritten in Python as the sole trust boundary and adds `vm-get`/`vm-set`: validate bounds, atomically write `machine-config`, regenerate `MemoryMax`/`CPUQuota` drop-ins, and restart with rollback.
- **Feature:** `scripts/vm_config.py`, `GET/POST /api/vm/config`, `firecracker/generate_config.py`, and `deploy.sh` with `HCMA_VM_VCPU/MEM/SMT`; a "VM (Firecracker)" panel was added.
- **Latent fix:** `MemoryMax=512M` with a 512 MiB guest left zero overhead and risked cgroup OOM kill; it is now `mem+64M`.
- Fable 5.2 ruling (`review-notes/fable_vm_params.md`): Go/Rust is overkill because the real cost is Firecracker boot.

### Human signature: pin mismatch and epoch binding (`f010725`)
- **Bug 1 fix:** `hcma-setup.sh` pinned `sha256(hex ASCII)` while runtime expected `sha256(32 bytes binarios)`, rejecting 100% of signatures. It now pins binary bytes, validates 64 hex characters, and migrates the legacy format.
- **Bug 2 fix:** `human_signature_cli._sign_core` duplicated the payload without `epoca`. It now delegates to `action_governance.sign_action(..., epoch=...)` as the single source of truth and reads the epoch fail-closed.
- **Verified end to end:** an epoch signature verifies with `epoca=0` and rejects `epoca=1/None`; `test_signer_oracle` passed 6/6. Fable 5.2 ruling: `review-notes/fable_pin_epoch.md`.

### Health check: repository/deployment divergence (`bdb2db1`)
- **Feature:** `hcma-health-check.sh` compares the five signature modules byte for byte (`cmp -s`) between the repository and `/var/lib/hcma-monitor/lib/`. It fails if modules differ or are missing; redeploy to remediate.

### Deployment: enable audit watcher (`4ce905f`) and UID comments
- **Fix:** `firecracker/deploy.sh` installed `hcma-audit-watcher.service` without `enable`/`start`. It now enables and starts it; `hcma-health-check.sh` checks it.
- **Cleanup:** comments mentioning "UID 997/999/102" now clarify that these are **preferred** UIDs, resolved automatically in `/etc/hcma/uids.env`. Firewall/proxy resolve them using `id -u`; the code does not hardcode UIDs.

---

## Containment — Firecracker and px-motor (eBPF) (2026-11-30)

### Firecracker: remove stale vsock UDS before startup (`44662e0`)
- **Fix:** after containment `systemctl stop`/SIGTERM, Firecracker left `vsock.uds_path` (`/run/hcma/vsock.sock`) linked. The next start failed with `Address in use` (OS error 98) and `exit=1`. `launch.py` now unlinks it best-effort before launching, as the monitor does for its own socket.
- **Root cause (deployment gap):** the deployed px-motor policy expected UID 995, but `hcma-firecracker` had UID 102 because `hcma-proxy` had already taken 995. This caused false `ESCAPE_UID` every 30 s, and the watcher stopped Firecracker and px-motor. Redeploying `px-motor/deploy.sh` regenerates the policy with the real UID (102). Verified using `hcma-ctl journal hcma-firecracker`/`hcma-px-motor`.
- **Bug 1 fix:** `firecracker/deploy.sh` created `hcma-firecracker` without a fixed `--uid`, but `generate_policy.py` assumed `PXMOTOR_UID=995`. If the OS assigned a different free UID (102 here), px-motor subject pinning broke and produced false ESCAPE_UID. It now prefers fixed UID 995 with fallback, and the actual UID is resolved dynamically (`id -u` during deployment and `pwd.getpwnam` in policy generation).
- **Bug 2 fix:** `generate_policy.py` emitted alerts to `alerts.jsonl` but nobody read them, detecting without acting. New `px_observer.py`, the monitor operation `procesar_log_px`, and `hcma-px-watcher.service` tail the JSONL and register, block, and quarantine the incident.
- **Bug 3 fix:** the `px-motor/deploy.sh` smoke check ran `-policy-check -policy-state policy.serial` before starting the service, consuming/pinning the serial. It now uses a temporary copy without touching real anti-rollback state.
- **Physical cutoff (Bug 2 supplement):** logical blocking and quarantine do not stop the VMM process. `PXMOTOR_MODE` now defaults to `kill` (in-kernel SIGKILL to the offender), and `hcma-px-watcher` redundantly runs `systemctl stop hcma-firecracker` on an ESCAPE_* alert. The kill stops the process and the incident remains auditable.

## Selector — lexicographic objective (2026-11-29)

- **Fix:** ten targets were outside the band (0.1 µF fine grid, 189.5–190.4 µF band) because of the "single adjustment component" rule.
- **Policy:** minimum components within band (Fable §7duodecies) plus deterministic decomposition. 90/357 reference-grid entries change their component lists; none corrects a tolerance failure on that grid.
- **Regeneration:** one golden updated (1f/190). Pipeline tests were not run because ngspice was absent; independence was verified by inspection.

---

## Pending operations and integration

1. `sudo systemctl enable --now hcma-audit-watcher.service` (the deployment fix is not retroactive).
2. `sudo sh hcma-setup.sh` to migrate the legacy pin to canonical form.
3. Install the root helper: `install ... deploy/hcma-ctl /usr/local/sbin/` plus sudoers, enabling service and VM control.
4. LLM retry (2×): **not implemented**; this belongs to the agent/governance layer, not the dashboard.
5. **Copilot security fixes:** present in `~/Documentos/HMC` (branch `develop`, e.g. `624ee3b` "block SSRF in URL ingestion") with uncommitted changes in `component_selector.py`/`test_selector.py`. They are **not** in `~/HMCA` (canonical); integration remains pending without overwriting this work.
