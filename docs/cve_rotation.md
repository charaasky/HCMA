# Rotación por CVE de versiones pineadas (proceso manual)

**Objetivo:** detectar cuándo una de las versiones/hashes pineados de las herramientas tiene una
CVE nueva, y actualizar el pin **deliberadamente** (no silencioso). Es el complemento del pinning:
el pin evita el *drift* accidental; la rotación evita quedarse con un pin vulnerable.

**Principio:** el proyecto es chico (una persona + un agente). NO hay pipeline automatizado de CVE.
La revisión la dispara el **operador** (humano) y queda **registrada aunque no haya cambios**: el
valor del proceso es el rastro, no solo la actualización.

---

## 1. Qué está pineado hoy (fuente de verdad)

| Tool | Pin | Dónde vive |
|---|---|---|
| lean | `4.36.0` (toolchain) + `LEAN_IMAGE_SHA256` `sha256:dfaa9876…` (imagen microVM) | `capabilities.TOOLS` + `lean_verifier.py` |
| kicad | `10.0.6` | `capabilities.TOOLS` |
| openfoam | `v1912` + hash de árbol `sha256:b9a4ba62…` | `capabilities.TOOLS` |
| ngspice | `47` + tarball `sha256:894e6496…` (build_ngspice.sh); binario vendoreado en `.deps/ngspice` | `architecture/gvisor/build_ngspice.sh` |

**Fuente de verdad operativa:** el inventario de Gap 1 (`inventario:binario:*`), registrado por
`inventory.py::register` con `{disponible, version, binario}`. Está **redactado del agente** (Gap 1)
pero **visible para el operador/auditor** (`current_raw`, auditoría). Es lo que el operador cruza
contra las fuentes de CVE, y lo que se vuelve a registrar tras rotar un pin.

## 2. Disparador (manual, no automatizado)

- **Periódico** (p. ej. semanal o por demanda), o **ante señal externa** (advisory de la distro,
  lista de seguridad, release upstream).
- El operador cruza cada versión pineada contra:
  - NVD / OSV / GHSA (por CPE o paquete).
  - Trackers de seguridad de la distro (Debian/Ubuntu — gobiernan el rootfs base).
  - Release notes upstream (Lean, KiCad, OpenFOAM, ngspice).

## 3. Registro (aunque no haya cambios)

Cada revisión se anota con fecha y resultado, **incluso si "sin CVEs nuevas"**. Lugar: la sección
"Registro de revisiones" al final de este archivo (una línea por revisión). Si la revisión deriva en
un cambio de pin, además va al `CHANGELOG` (commit deliberado y versionado).

Formato mínimo por revisión:

```
<fecha> · lean 4.36.0 / kicad 10.0.6 / openfoam b9a4ba62 / ngspice .deps
  fuentes: NVD + Debian + upstream
  resultado: sin CVEs nuevas | CVE-XXXX (severidad, ¿afecta?, acción)
```

## 4. Flujo de actualización (cuando aparece una CVE real)

Repetir **el mismo flujo que el pin inicial**, de forma deliberada (no *drift* silencioso):

1. Identificar la tool afectada y el pin.
2. Determinar la versión/hash corregido (upstream).
3. Actualizar el pin explícitamente:
   - `capabilities.TOOLS` (`version` / `hash`).
   - Para Lean: re-build determinista **por red** (camino autoritativo, ver `tool_isolation.md`) +
     re-pin de `LEAN_IMAGE_SHA256`.
4. Re-firmar el manifest (`hcma_attest.py --sign`).
5. Validar por ejecución (tests + boot microVM para Lean).
6. Re-registrar el inventario (`inventory.py::register`) con la versión nueva.
7. Registrar el cambio en `CHANGELOG` (commit deliberado y versionado).

## 5. No hacer

- Actualizar a `latest`, o dejar que `elan update`/`apt upgrade` mueva la versión sin pasar por este
  flujo — eso reintroduce el *drift* silencioso que el pin evita.
- Rotar el pin y re-firmar el manifest en el mismo commit sin validar por ejecución primero (misma
  disciplina que el pin inicial).

---

## Registro de revisiones

- `2026-12-15` · baseline: proceso documentado; pins de esta sesión (tabla §1). **Primera revisión
  de CVE pendiente del operador.**

- `2026-12-18` · lean 4.36.0 / kicad 10.0.6 / openfoam v1912 (b9a4ba62) / ngspice 47 · fuentes: Debian
  security tracker + NVD (TALOS) + pins de `requirements.txt`/`requirements.lock`
  - **kicad 10.0.6**: sin CVEs nuevas (CVE-2022-23803/23804/23946/23947 resueltas en 10.x; sid va por 10.0.8).
  - **ngspice 47**: sin CVEs conocidas (tracker Debian limpio). Pin: `VERSION=47` + tarball
    `sha256:894e6496…` en `architecture/gvisor/build_ngspice.sh`; el binario vendoreado reporta
    `ngspice-47`. Falta: `capabilities.TOOLS["ngspice"]` no tiene versión/hash explícitos.
  - **cryptography 51.0.1**: sin CVEs nuevas (las open de Debian quedan `fixed` en 49.0.0; 51.0.1 es posterior).
    Runtime verificado: `hcma-install.sh` instala `requirements.lock` (`pip --break-system-packages
    --require-hashes`), corregido en #187/#193 (antes dejaba el apt 41.0.7).
  - **sympy 1.14.0 / defusedxml 0.7.1 / pint 0.26.2 / psutil 7.2.2 / jsonschema 4.25.1**: sin CVEs en el tracker.
  - **openfoam v1912**: CVE-2025-61982 (CWE-94, CVSS 7.8 HIGH — ejecución de código vía directiva Code
    Stream). NVD marca OpenFOAM **2506** como afectado; v1912 expone la misma feature (Code Stream
    compila/ejecuta C++ del case por diseño). **Mitigado en HCMA**: openfoam corre en bwrap
    (`run_sandboxed`, sin red/capabilities, rootfs read-only). Salvedad: bwrap comparte kernel + libc
    con el host (canal lateral Flush+Reload bwrap↔host verificado, 395 ciclos); pendiente verificar que
    `#codeStream` se rechace antes de ejecutar.
  - **pymupdf 2.2 (MuPDF 1.28.6)**: CVEs MuPDF 2025-2026 — CVE-2026-7233 (marcada "vulnerable" en todas
    las versiones de Debian; **sigue abierta upstream en MuPDF 1.28.6**), resto fixed en 1.27-1.28.
    **Mitigado por bwrap (2026-12-18)**: TODAS las rutas de
    fitz corren en bwrap vía `fitz_worker.py` (`run_sandboxed`, fail-closed, RLIMIT_CPU/AS): text-layer
    (`parse_pdf`, `_text_from_pdf`, `_fallback_pdf`, `extract_lines`) y render (`detect_pages`,
    `render_pages`/`render_math` en `_vision`/`extract_pdf_formulas.extract_ecuaciones`) + `render_svg`
    (`glyph_atlas`, SVG interno). Salvedad: bwrap comparte kernel + libc con el host (canal lateral
    Flush+Reload bwrap↔host verificado, 395 ciclos). Salvedad menor: `schematic_svg.svg_to_pdf()` sigue
    in-process pero con input acotado (SVG mínimo, no PDF externo).
  - **lean 4.36.0**: no empaquetado en Debian (instalado vía elan); sin CVEs conocidas en esta pasada.
    Revisión upstream (release notes Lean 4) pendiente.
  **resultado**: sin CVEs nuevas que obliguen a rotar pin; 2 hallazgos a vigilar (openfoam Code Stream,
  MuPDF). openfoam mitigado por bwrap (con salvedad de canal lateral); MuPDF **mitigado por bwrap**
  (text-layer + render aislados en bwrap; `schematic_svg.svg_to_pdf` in-process con input acotado);
  `pdftotext` (poppler-utils) ahora también corre bajo bwrap.

  **Resuelto en esta pasada (2026-12-18):** `pdftotext` (poppler-utils) — el binario real de
  `dashboard/app.py` (`_extract_pdf_text`) sobre PDFs adjuntos del chat ahora también corre en bwrap
  (`run_sandboxed`, fail-closed), cerrando el residual pendiente de la pasada anterior.

  **Pendiente próxima revisión (fuera de este barrido):** infra
  microVM (`firecracker 1.18.0` en `deploy.sh`, kernel guest `6.6.62` en `build_vmlinux.sh`); imágenes
  base de rootfs (`trixie` en Firecracker, `forky` en gVisor — `HCMA_DEBIAN_SUITE`); tabla de
  `requirements.txt`/`requirements.lock` en §1 (más `architecture/benchmark/reproduce/requirements.txt`,
  `cryptography==51.0.1`, verificado alineado hoy); revisión upstream de Lean 4.36.0.
