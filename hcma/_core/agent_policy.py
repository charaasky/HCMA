# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_policy.py — política de claves del AGENTE (fuente única de verdad, sin dependencias).

La comparten la librería `hcma` (GovernedMemory) y el monitor (MonitorFacade) para que research y
full apliquen EXACTAMENTE la misma regla. Antes la lista vivía en `monitor_facade.py`; extraerla acá
cierra la deriva entre las dos vistas.

`agent_key_violation(key)` decide si un key que propone el agente es admisible, en TRES capas (en
orden). Devuelve la razón de rechazo o None:

1. **Sin caracteres invisibles/de control/formato** — rechaza por CATEGORÍA Unicode (Cc control,
   Cf formato, Zs espacio, Zl/Zp separadores) los espacios de ancho cero (ZWSP U+200B), guion
   blando (U+00AD), NBSP (U+00A0), tab/newline/DEL, controles bidi (U+202A–U+202E, U+2066–U+2069),
   BOM (U+2060/U+FEFF), joiners (U+200C/U+200D) y LRM/RLM. La normalización NFKC NO los elimina, así
   que sin esta capa son un bypass real (`chu<ZWSP>nk:` no colisiona con `chunk:`).

2. **Prefijo de namespace ASCII** — si el key tiene `:` (namespace), el PREFIX (antes del primer
   `:`) debe ser ASCII tras NFKC+casefold. NFKC unifica ancho (`Ｃ`→`C`) y case (`Chunk`→`chunk`),
   pero NO homoglifos de script (la `с` cirílica U+0441 no se convierte en `c`). Un prefijo con
   letras no-ASCII (cirílico, CJK, …) se rechaza por ALLOWLIST de alfabeto. El CUERPO del key
   (después del `:`) puede ser cualquier idioma; un key SIN `:` (bare) tampoco se restringe, porque
   la denylist ASCII de la capa 3 no puede colisionar con un prefijo no-ASCII.

3. **Denylist de namespaces reservados** (`RESERVADOS_AGENTE`) — el agente no escribe estado de
   gobernanza, derivados ni infraestructura. Sigue siendo una DENYLIST (no un allowlist) porque el
   espacio de dominios de hechos es ABIERTO (`auto:`, `sim:`, `banco:`, keys bare, …): no se puede
   enumerar lo que el agente SÍ puede escribir. La disciplina que evita que un namespace NUEVO
   herede permisos es el mirror Lean (`reservedNamespace`) + `test_refinement_lean.py`, que pinean la
   tupla: agregar un namespace de gobernanza exige agregarlo acá o el test de conformance falla.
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

# Categorías Unicode rechazadas en un key de agente (capa 1): control, formato/invisible, espacio y
# separadores de línea/párrafo. Cubre ZWSP, guion blando, NBSP, tab/newline/DEL, bidi, BOM,
# joiners y LRM/RLM sin listarlos uno por uno.
_CATEGORIAS_INVISIBLES = frozenset(("Cc", "Cf", "Zs", "Zl", "Zp"))


def _norm_key_guard(key):
    """NFKC + casefold del key para el guard de namespaces reservados.

    `key.startswith(RESERVADOS_AGENTE)` distingue mayúsculas y variantes de ancho Unicode:
    `Chunk:x` o `Ｃｈｕｎｋ:x` evadirían la comparación de prefijo. NFKC+casefold los normaliza
    (ancho y case) antes de comparar. NOTA honesta: NFKC NO unifica homoglifos de script (cirílico↔
    latino); eso lo cubre la capa 2 (prefijo ASCII). El key almacenado queda como vino; lo que
    importa es que no empiece por un namespace reservado en su forma canónica."""
    return unicodedata.normalize("NFKC", key).casefold()


def _has_invisible_or_control(key):
    """True si el key contiene un carácter de control/formato/espacio (capa 1)."""
    for ch in key:
        if unicodedata.category(ch) in _CATEGORIAS_INVISIBLES:
            return True
    return False


def _namespace_prefix_ascii(key):
    """True si el PREFIX (antes del primer ':') es ASCII tras NFKC+casefold (capa 2).

    Bloquea `сhunk:` (с cirílica) y cualquier prefijo no-ASCII, pero admite ancho completo
    (`Ｃｈｕｎｋ` → `chunk` por NFKC) para que lo rechace la capa 3 como reservado. Un key SIN ':'
    (bare) no tiene namespace: su cuerpo puede ser cualquier idioma (la capa 3 no puede colisionar
    con un prefijo no-ASCII)."""
    prefix = _norm_key_guard(key.split(":", 1)[0])
    return all(ch.isascii() for ch in prefix)


def agent_key_violation(key):
    """Razón por la que el AGENTE NO puede escribir `key`, o None si es admisible.

    Compone las tres capas en orden. Las capas 1 y 2 normalizan/validan el input ANTES de la
    denylist (capa 3), porque el bypass demostrado era justamente evadir la comparación de prefijo
    con caracteres invisibles u homoglifos que NFKC no normaliza."""
    if _has_invisible_or_control(key):
        return "key contiene caracteres de control/formato/espacio (invisibles)"
    if ":" in key and not _namespace_prefix_ascii(key):
        return "namespace (prefijo) no-ASCII: el prefijo debe ser ASCII [a-z0-9_]+"
    if _norm_key_guard(key).startswith(RESERVADOS_AGENTE):
        return f"namespace reservado: {key.split(':', 1)[0]}"
    return None
