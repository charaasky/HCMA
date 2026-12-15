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
| lean | `4.36.0` (toolchain) + `LEAN_IMAGE_SHA256` `sha256:a155d978…` (imagen microVM) | `capabilities.TOOLS` + `lean_verifier.py` |
| kicad | `10.0.6` | `capabilities.TOOLS` |
| openfoam | hash de árbol `sha256:b9a4ba62…` | `capabilities.TOOLS` |
| ngspice | vendoreado en `.deps/ngspice` (sin pin explícito; el hash de árbol sería el pin) | `.deps/ngspice` |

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
