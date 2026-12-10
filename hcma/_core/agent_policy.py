# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_policy.py — política de namespaces reservados para el AGENTE (fuente única de verdad).

La comparten la librería `hcma` (GovernedMemory) y el monitor (MonitorFacade) para que research y
full apliquen EXACTAMENTE la misma regla de namespaces reservados. Antes la lista vivía en
`monitor_facade.py`; extraerla acá (sin dependencias) cierra la deriva entre las dos vistas y evita
que la librería arrastre el resto de la fachada del monitor.

`_norm_key_guard` normaliza NFKC+casefold antes de comparar el prefijo, de modo que variantes
Unicode/homoglifos (`Ｕ:alice:`, `Chunk:`, `Revocado:`) no evadan el guard por case/width.
"""
import unicodedata


# (revisión Fable fresca, H1) namespaces de ESTADO reservados que el agente NO puede escribir por
# `propuesta_write`. Si pudiera, forjaría estado de gobernanza (incidente:<id>=rehabilitado para
# auto-desbloquearse, herramienta:<id>:estado=cableada para auto-cablear, tarea:<id> para robar un
# claim) o procedencia humana (fuente=chat:usuario). Además la fuente se fija en "base".
RESERVADOS_AGENTE = (
    "incidente:", "herramienta:", "tarea:", "sesion:",
    "pubkey:", "accion_gobernada:", "autorizacion:", "necesidad:",
    "revocacion_pendiente:", "revocado:", "intento:", "resp:", "quorum_cambio_pendiente", "alias:",
    "u:",
    # (H1 re-verificado) namespaces DERIVADOS/gobernanza que el agente NO debe escribir: chunks
    # (documentos/código), forecast (señal observada), skills/tests, documentos ingeridos, cotas
    # físicas y fuentes. Sin esto el agente inyecta chunk:* con fuente='base' o ensucia
    # forecast:drift:* (el trigger impide promover, pero no ensuciar la señal).
    "chunk:", "forecast:", "skill:", "test:", "skill_test:", "skill_uso:",
    "doc:", "cota:", "fuente:",
    # (fidelidad, denylist incompleta por la migración ES→EN) namespaces de infraestructura/
    # gobernanza que el agente tampoco debe escribir: tool (inglés de "herramienta"),
    # entregable, verificacion, manifiesto y chat.
    "tool:", "entregable:", "verificacion:", "manifiesto:", "chat:",
    # (artifacts) el agente no escribe artefactos descargables: solo el plano confiable los
    # registra (artifact.register_artifact), con content-addressing + lineage.
    "artefacto:",
    # (ratificacion del spec Lean) el humano firma la intencion NL<->formal de cada teorema como
    # spec_ratificacion:<teorema>. Gobernanza exclusiva: el agente no puede forjar una ratificacion.
    "spec_ratificacion:",
)


def _norm_key_guard(key):
    """NFKC + casefold del key para el guard de namespaces reservados.

    `key.startswith(RESERVADOS_AGENTE)` distingue mayúsculas y variantes Unicode (full-width/
    homoglifos): `Chunk:x` o `Ｃｈｕｎｋ:x` evadirían el guard y el agente inyectaría estado
    reservado (chunks/privados/revocados/...). NFKC+casefold los normaliza antes de comparar. El
    key almacenado queda como vino; lo que importa es que no empiece por un namespace reservado en
    su forma canónica."""
    return unicodedata.normalize("NFKC", key).casefold()
