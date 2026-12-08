# Archivo: AIMIP (retirado del producto — no integrado)

Código y documentación del subsistema experimental **AIMIP** (optimización exacta + atribución),
retirado del árbol activo el 2026-12-08 porque **no aporta** sobre `lineage.grade_reason`. Se
conserva aquí como referencia, separado del producto (`architecture/`, `hcma/`, `spec/`) para que
no se mezcle con el código que sí se usa.

## Por qué se archivó

La medición `experiment_lineage_aimip.py` (incluida abajo) cableó `lineage` → `aimip` sobre la
frontera de decisión del `ok` (`lineage.grade` = min sobre los `test:*`) y encontró:

1. El óptimo AIMIP reproduce `lineage.grade` (8/8, verificado solver==referencia), pero es
   **redundante**: `lineage` ya lo computa en O(n) determinista.
2. La primitiva nativa `necessity` (por transición) **no mapea** a "quitar una dependencia":
   abla pares (edge, estado) y marca artefactos.
3. La enumeración exacta `3^n` **corta en 11 deps** (`SEARCH_CAP = 2^20`).
4. El único extra real ("verificar dos veces", solver==referencia) no agrega información a un
   min determinista trivial.

Conclusión: **no hay valor agregado → no se integra ni se mantiene** en el producto.

## Contenido

- `aimip_rp.py` — core verificado (solver `enumerate_exact` + referencia independiente).
- `aimip_cli.py` — CLI (`solve`, `necessity`, `mobius`, `mincut`).
- `test_aimip_cli.py` — test de la interfaz.
- `experiment_mobius_candidate2.py` — experimento Möbius (resultado negativo).
- `aimip.md` / `nota_mobius_thread.md` — documentación original.
- `experiment_lineage_aimip.py` — la medición que justificó el archivado.

## Estado

- **No importado** por el write-path (`sqlite_memory.py` / `monitor_facade.py`).
- **Fuera de `MANIFEST.sha256`** (no está bajo `architecture/`, `hcma/` ni `spec/`).
- Los `.py` de esta carpeta se referencian entre sí. Para correr la medición hace falta poner
  `architecture/scripts` en `PYTHONPATH` (usa `sqlite_memory` y `lineage`):
  `PYTHONPATH=architecture/scripts python3 archive/aimip/experiment_lineage_aimip.py`.

## Recuperación

Restaurado del commit `bbefff8` (padre de `b7b9edd`, que lo eliminó). Para reincorporarlo, mover
los archivos de vuelta a `architecture/scripts/` + `docs/` y regenerar `MANIFEST.sha256`.
