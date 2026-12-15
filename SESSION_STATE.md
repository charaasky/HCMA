# SESSION_STATE — estado compartido entre sesiones

> **Regla de uso (obligatoria, vive acá — no depende de que la sesión se acuerde):**
> toda sesión **lee este archivo antes de tocar git** (commit/push/rebase/reset/force-push) y lo
> **actualiza antes de cada push** (cambia los campos y agrega una línea al historial).
> Un solo agente con permiso de push por rama a la vez.

## no-tocar  ←  si no está vacío, FRENÁ: no operes esa rama/acción hasta que se libere

_(vacío)_

## Estado

- **branch:** `feature/security-hardening`
- **HEAD:** `119667c`
- **en-vuelo:** _(nada)_
- **pendiente:**
  1. reproducibilidad del build de Lean
  2. ngspice sin aislamiento de proceso (baja prioridad: allowlist + simulador Python, no binario host directo)
  3. auditar "documentado pero no implementado" en el repo (aprendizaje transversal: 3 casos hoy)
- **reserva futura (no pendiente):** microVM/gVisor para kicad solo si aparece una operación real que
  necesite GL/hardware (hoy `sch export pdf`, cubierto por bwrap).

## Historial de ediciones

- `2026-12-14` · agente · pin de versión/hash de tools (fail-closed) (`119667c`). Aprendizaje transversal: 3 veces hoy "documentado pero no implementado" (tool_isolation.md opt-in, version_minima en capabilities, /etc en _bwrap).
- `2026-12-14` · agente · ítem 3 hecho: unificación `_bwrap` → `run_sandboxed()` (`9e4fc9d`).
- `2026-12-14` · agente · ítem 2 hecho: kicad en bwrap (`sch export pdf` verificado; microVM/gVisor a reserva futura).
- `2026-12-14` · agente · ítem 1 hecho: `run_sandboxed()` genérico + `connector_openfoam` en bwrap (`a66722c`).
- `2026-12-14` · agente (sesión de cierre) · creado. Tanda cerrada: gap 1, Lean (tiempos KVM), benchmark canary, kicad parcheado, 2 incidentes resueltos (force-push + drift de versión Lean).
