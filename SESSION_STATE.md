# SESSION_STATE — estado compartido entre sesiones

> **Regla de uso (obligatoria, vive acá — no depende de que la sesión se acuerde):**
> toda sesión **lee este archivo antes de tocar git** (commit/push/rebase/reset/force-push) y lo
> **actualiza antes de cada push** (cambia los campos y agrega una línea al historial).
> Un solo agente con permiso de push por rama a la vez.

## no-tocar  ←  si no está vacío, FRENÁ: no operes esa rama/acción hasta que se libere

_(vacío)_

## Estado

- **branch:** `feature/security-hardening`
- **HEAD:** `a66722c`
- **en-vuelo:** _(nada)_
- **pendiente:** decisión microVM/gVisor para kicad · reproducibilidad del build de Lean · chequeo de versión fail-closed (nota en `docs/tool_isolation.md` §5)

## Historial de ediciones

- `2026-12-14` · agente · ítem 1 hecho: `run_sandboxed()` genérico + `connector_openfoam` en bwrap (`a66722c`).
- `2026-12-14` · agente (sesión de cierre) · creado. Tanda cerrada: gap 1, Lean (tiempos KVM), benchmark canary, kicad parcheado, 2 incidentes resueltos (force-push + drift de versión Lean).
