# Auditoría externa (Gemini) — 2026-12-16

**Fuente:** análisis adversarial generado por Gemini (web) sobre las fuentes del repo.
**Naturaleza:** revisión de **modelo** (IA), no auditoría humana independiente — igual que las
revisiones de Fable. No presentar como "auditoría externa" sin calificar su naturaleza.
**Estado:** verificado ítem por ítem contra el código por el agente de sesión. Cada hallazgo
lleva su veredicto y evidencia (archivo:línea). Los dos más graves **no cerrados** se convirtieron
en issues de GitHub (ver §Priorización).

> Alcance honesto: es una revisión **estática/documental** (como §8 del threat model). No es una
> auditoría de código ejecutada, ni valida runtime. Los hallazgos marcados "a verificar" requieren
> inspección profunda o E2E real.

## Sección 1 — Bugs / brechas de seguridad

### 1. Auto-atestación vulnerable en `hcma_attest.py` — ✅ CONFIRMADO (P0) — 🔒 CERRADO (#182)
- `hcma_attest.py` importaba `from hcma._core import asymmetric_signature as FA` dentro de
  `_import_signing()`, y `verify_signature()` usaba esa capa **del mismo árbol que verifica**
  (y `hcma/_core/asymmetric_signature.py` está dentro del manifest). Bootstrap circular: un atacante
  con escritura podía parchear `asymmetric_signature.verify()` / `signature_scheme.verify()` para
  que siempre validen.
- **Mitigación aplicada (issue #182):** `verify_signature()` ahora verifica **INLINE** con
  `cryptography` (dependencia externa instalada, no código del árbol), infiriendo el esquema por la
  longitud de la clave pública del `.sig` (32=ed25519, 1312=mldsa44, 1952=mldsa65, 2592=mldsa87). Ya
  NO importa `hcma._core.*` en el camino de verificación; `_import_signing()` queda solo para
  `--sign` (humano con la privada, fuera del runtime del agente). La superficie de bootstrap se
  reduce de "parchear 3 archivos" a "parchear solo `hcma_attest.py`", que es exactamente el punto
  cubierto por la regla de correr una copia FUERA del árbol. Tests de regresión en
  `architecture/scripts/test_attest.py` (`test_verify_does_not_trust_tree_shim`,
  `test_verify_inline_roundtrip`).

### 2. Aislamiento de firmas humanas + UID del dashboard — ⚠️ PARCIAL (a verificar)
- Confirmado: modo `direct` con `urllib` en `llm_gateway.py:557` (`HCMA_LLM_EGRESS_MODE=direct`),
  con SSRF + pinning.
- A verificar (no inspeccionado a fondo): claves privadas de validadores descifradas/firmadas dentro
  de `hcma-dashboard`; `SO_PEERCRED` autenticando toda la sesión bajo el UID de escritorio.
- Remediación propuesta: UID dedicado `hcma-dash` + regla nftables `skuid`; firma humana en
  proceso/TTY separado bajo `hcma-signer`.

### 3. Herramientas como subproceso en host — ⚠️ PARCIAL (impreciso en nombres)
- `kicad-cli`, `ngspice`, `blockMesh` **NO** corren como subprocess desnudo: van por
  `run_sandboxed` (bwrap) — `connectors.py`, `simulator.py`.
- `calculator.py:222` sí corre un worker desnudo `subprocess.run([sys.executable, "-c", ...])` en el
  host (mismo UID del monitor). `schematic_svg.py` (chrome → PDF) también usa `subprocess.run`.
- Matiz real: bwrap aísla el *proceso* pero el binario se ejecuta en el kernel del host bajo el UID
  del monitor — un bug de parser de esas tools compromete igual el plano de gobernanza.
- Remediación: microVM por tool (ya arrancado para Lean) + pin `.ext4` por SHA-256 en manifiesto
  firmado + paso por `vcs.execution_gate()`.

### 4. Pin criptográfico + flag de ablación `ARTIFACT_HASH` — ✅ CONFIRMADO (P0) — 🔒 CERRADO (#183)
- `architecture/setup/hcma-setup.sh:19` era `set -eu` (falta `pipefail`) → ahora `set -euo pipefail`.
- `architecture/setup/hcma-setup.sh:193` usaba `install ... /dev/stdin` (no atómico) → ahora escritura
  atómica con `mktemp` + `chown`/`chmod` + `mv -f`.
- **Mitigación aplicada (issue #183):** (a) `hcma-setup.sh` valida el formato y la longitud de la
  clave pública (hex, longitud según `HCMA_SIGNATURE_SCHEME`: 32/1312/1952/2592 bytes) ANTES de
  calcular el pin, evitando el pin silencioso sobre `sha256("")`; (b) `action_governance.py`
  `current_authorization` ahora exige el `hash_accion` **almacenado** incondicionalmente (política
  propia del monitor), independiente del flag ablatable `ARTIFACT_HASH` (que solo controla si la
  FIRMA cubre el contenido). Test de regresión en `test_ablation.py` (`[4]`).

### 5. Flujos críticos sin E2E real — ⚠️ PLAUSIBLE (a confirmar)
Firma→verificación→consumo contra monitor real, apply real de nftables, despliegue de unidades
systemd: no confirmado/negado sin correr los arneses. Propuesta: suite E2E en `hcma-vm-test.sh`.

### 6. Shingles históricos sin sal + cadena sin checkpoint obligatorio — ✅ CONFIRMADO
- `hcma/_core/sqlite_memory.py:173`: "Antes era SHA-256 sin sal; los shingles (4-gramas hasheados)
  se guardaban aparte" (legacy documentado).
- El checkpoint firmado **existe** (`public_anchor.py`, `sign_checkpoint.py`,
  `asymmetric_signature.py:250`, `sqlite_memory.py:2713-2728`). Falta confirmar si es **obligatorio**
  en el health-check de producción.

### 7. ttyS0 + canales laterales — ✅ CONFIRMADO
- `console=ttyS0` en `architecture/firecracker/tool_supervisor.py:124` y `config-lean.json:4`.
- `config-lean.json:9` apunta a `/var/lib/hcma-firecracker/rootfs-lean.ext4` (legacy).
- 395 ciclos bwrap↔host documentados en `docs/sidechannel_crossdomain_poc.md`.
- `HCMA_VCS_MODE=STRICT` **ya implementado** (gate VCS, esta sesión) — coincide con la recomendación.

### 8. Deuda de migración + configs legacy — ✅ CONFIRMADO (corroborado)
- "5 regresiones en el merge PR #180" = **exactamente** lo corregido esta sesión:
  `egress_metrics` ("no response"), `snapshot["recent"]`, `request_mcp` (`epoch`),
  `delete_incident` op real, alias gov en mirror Lean.
- Imprecisión: Gemini cita `_validar_ip_no_bloqueada` en `hcma_proxy.py`, pero ya fue renombrado a
  `_validate_unblocked_ip` (línea 82).

### 9. Ciegos en auth / Memory SOC / recall — ⚠️ PARCIALMENTE DESACTUALIZADO
- ❌ "lockout sin rate-limit global" es falso: `architecture/dashboard/auth.py:44-48` tiene
  `MAX_LOGIN_ATTEMPTS=5` (global soft rate-limit "H6") + `MAX_IP_FAILURES=30` (por IP).
- ⚠️ "incorporar NFKC" ya está: `memory_soc.py:120-122` (`unicodedata.normalize("NFKC", ...)` +
  detección de zero-width/bidi).
- ✅ CJK sin segmentación: confirmado — `test_recall_multilingue.py:10` ("CJK queda PENDIENTE").

## Sección 2 — Propuestas (premisas verificadas, no bugs)

1. **Daemon dedicado `hcma-llm-egress`** — premisa sólida (proxy GET/HEAD sin body; modo `direct`
   con urllib existe).
2. **Migración post-cuántica E2E** — `HCMA_SIGNATURE_SCHEME`/ML-DSA ya en Python
   (`asymmetric_signature.py`); brecha real en `px-motor` (Go).
3. **Cerrar brecha spec↔runtime** — el mirror manual (`test_lean_differential.py`) efectivamente se
   desincronizó (alias gov corregido).
4. **GPU mode + registro inmutable de imágenes** — premisas correctas (hoy solo
   `gpu_passthrough_check.py`; `.ext4` locales/gitignored).
5. **Reducir fricción NO_HIT** — premisa correcta (recall estrictamente léxico para RECALL_PURO).

## Priorización (accionable)

| # | Ítem | Severidad | Estado | Issue |
|---|---|---|---|---|
| 1 | Auto-atestación (`hcma_attest.py`) | P0 | cerrado | #182 |
| 4 | Flag `ARTIFACT_HASH` (firma humana autoriza artefacto arbitrario) | P0 | cerrado | #183 |
| 7 | ttyS0 sin monitoreo (exfiltración/log-injection) | P1 | cerrado | #189 |
| 6 | Checkpoint firmado no obligatorio en health-check | P1 | cerrado | #188 |
| 3 | calculator/chrome como subprocess desnudo en host | P1 | cerrado | #190 |
| 5 | E2E real (firma/nftables/systemd) sin arnés | P1 | validado (E2E en VM, pendiente merge) | #187 |
| 2 | Aislamiento de firmas + UID dashboard | P1 | cerrado | #186 |

## Sección 3 — Segunda pasada (revisión de notas de diseño + tests de regresión)

Revisión adicional sobre notas de diseño, tests y limitaciones documentadas. Columna de estado:
`confirmado` / `ya-cerrado` / `forward-looking` / `a-verificar`.

| Hallazgo | Estado | Issue | Nota |
|---|---|---|---|
| Época fail-open (falta `/var/lib/hcma-monitor/epoca`) | ya-cerrado | — | `epoch.py` fail-closed (`EpochError`), `action_governance.py` sentinel `_EPOCH_UNSET`; issue #105/H-001 |
| Firecracker `MemoryMax=512M` sin margen | ya-cerrado | — | `hcma-firecracker.service` `768M`, `deploy.sh` `+256`, `hcma-ctl` `+64` |
| `SO_PEERCRED` + UID dashboard (firmas dentro del dashboard) | confirmado | #186 | dashboard como `charasky`; remediación `hcma-dash` + `skuid` |
| Wire protocol IPC español/inglés | confirmado | #184 | `clave`/`valor`/`bloqueado`/`detalle`/`hash_accion` en `hcma_proxy.py` |
| `_HEAVY_LOCK` O(n) full-table | confirmado | #185 | `app.py:347` serializa `_memory_stats`/`_memory_soc` (O(n)) |
| `launch.py` TOCTOU (GPU) | forward-looking | — | modo GPU *gate only, not integrated* |
| LLM local vsock→loopback + px-motor acoplado a VMM | forward-looking | — | `launch_vmm.py`/`test_llm_vsock_forward.py` ya existen (parcial) |
| Crypto-shredding vs borrado físico best-effort | a-verificar | — | limitación SSD/CoW; evaluar DEK por artefacto |

**Nota menor (no bug):** divergencia de margen de memoria — `hcma-ctl vm-set` usa `mem + 64M`,
mientras `deploy.sh` y `hcma-firecracker.service` usan `+ 256M`. Unificar la fórmula para evitar
confusión (el bug de "cero overhead" ya está cerrado).
