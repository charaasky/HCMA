# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""agent_policy.py — política de claves del AGENTE (fuente única de verdad, sin dependencias).

La comparten la librería `hcma` (GovernedMemory) y el monitor (MonitorFacade) para que research y
full apliquen EXACTAMENTE la misma regla. `agent_key_violation(key)` devuelve None (admisible) o
`(tipo, detalle)`:

  ("reserved", ...)  -> el agente intenta alcanzar un namespace reservado (escalada) -> PermissionError
  ("malformed", ...) -> clave mal formada (higiene) -> ValueError

Dos mecanismos:

A) **Denylist de namespaces** (`RESERVADOS_AGENTE` + `RESERVADOS_AGENTE_EXTRA`), con detección de
   OFUSCACIÓN: el prefijo se normaliza (NFKC+casefold), se le quitan invisibles/espacios y se mapea
   un conjunto de confusables (cirílico/griego → latín, UTS #39) antes de comparar. Así
   `chunk:`, `Ｃｈｕｎｋ:`, `сhunk:` (с cirílica), `chunk<ZWSP>:` y `pr<ZWSP>op:` caen todos como
   reservados.

B) **Higiene de claves** (`key_hygiene_violation`): rechaza espacios al inicio/fin, control/formato/
   sustitutos/privados/sin-asignar (Cc/Cf/Cs/Co/Cn/Zl/Zp), espacios no-ASCII (Zs≠espacio),
   caracteres de compatibilidad (NFKC≠NFC: full-width/ligaduras) y mezcla latín+cirílico en una
   palabra. Permite acentos, CJK, árabe/persa (ZWNJ/ZWJ entre letras no latinas), cirílico/griego
   puros y griego+latín científico (Δp, σ_max).

`RESERVADOS_AGENTE` y `_norm_key_guard` están espejados 1:1 en `spec/lean/HCMA.lean`
(`reservedNamespace`) y pineados por `test_refinement_lean.py` / `test_lean_differential.py`: NO se
tocan. `RESERVADOS_AGENTE_EXTRA` (prop:/uso:) vive aparte hasta fundirse en el mirror Lean en un
commit separado (disciplina de goldens); el modelo Lean aún no modela esta capa ni la higiene.
"""
import unicodedata

# (revisión Fable fresca, H1) namespaces de ESTADO reservados que el agente NO puede escribir por
# `propuesta_write`. Si pudiera, forjaría estado de gobernanza (incidente:<id>=rehabilitado para
# auto-desbloquearse, herramienta:<id>:estado=cableada para auto-cablear, tarea:<id> para robar un
# claim) o procedencia humana (fuente=chat:usuario). Además la fuente se fija en "base".
AGENT_RESERVED_NAMESPACES = (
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
    # (MCP gobernado) namespaces del catálogo MCP (servers/tools/recetas/snapshots): solo el monitor
    # los escribe (mcp_catalog/mcp_ingestor). El agente NO debe sembrar hechos en mcp:*.
    "mcp:", "mcp_receta:", "mcp_obs:",
)

# (auditoría externa) namespaces que escribe CÓDIGO DE CONFIANZA y que el agente no debe sembrar,
# pero que NO están en RESERVADOS_AGENTE (ese tuple está espejado 1:1 en Lean y pineado por el test
# de conformance). Se mantienen aparte para no romper el espejo; la fusión en RESERVADOS_AGENTE +
# actualización de `reservedNamespace` (Lean) y `expected_reserved` (test) queda como commit aparte.
AGENT_RESERVED_NAMESPACES_EXTRA = (
    "prop:",  # alias de propiedad (create_property); prop_targets() lee SIN filtrar verified
    "uso:",   # contador de uso de skills (skill_lib.record_usage); skills.py lee SIN filtrar verified
    "inventario:",  # SBOM (inventory.register, source=calculadora); el agente no debe sembrar ni leer versiones
    # (#230) namespaces que escribe el código de confianza de architecture/scripts, revelados al
    # ampliar el barrido anti-deriva: provenance (evento:), task_pool (resultado:), generate_domain
    # (dominio:), evaluation_protocol (eval:) y orchestrator (plan:). El agente no debe sembrarlos.
    "evento:", "resultado:", "dominio:", "eval:", "plan:",
    # (#230 round 2) namespaces construidos vía CONSTANTES/f-strings que el regex inline no veía:
    # objective (evidencia:), deontics (obligacion:), physical_verifier (sim:) y self_ratification
    # (registro_fuentes:). mcp:/mcp_receta:/mcp_obs: ya están en AGENT_RESERVED_NAMESPACES (línea 60).
    "evidencia:", "obligacion:", "sim:", "registro_fuentes:",
)
ALL_AGENT_RESERVED_NAMESPACES = AGENT_RESERVED_NAMESPACES + AGENT_RESERVED_NAMESPACES_EXTRA

# Previous public names remain available for existing integrations.
RESERVADOS_AGENTE = AGENT_RESERVED_NAMESPACES
LEGACY_RESERVADOS_AGENTE = RESERVADOS_AGENTE
RESERVADOS_AGENTE_EXTRA = AGENT_RESERVED_NAMESPACES_EXTRA
LEGACY_RESERVADOS_AGENTE_EXTRA = RESERVADOS_AGENTE_EXTRA
RESERVADOS_AGENTE_TODOS = ALL_AGENT_RESERVED_NAMESPACES
LEGACY_RESERVADOS_AGENTE_TODOS = RESERVADOS_AGENTE_TODOS

# Categorías Unicode que no tienen lugar en una clave de agente: control, formato (ancho cero,
# soft hyphen, bidi), sustitutos, uso privado, sin asignar, separadores de línea/párrafo.
_CATS_PROHIBIDAS = frozenset({"Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"})
# ZWNJ/ZWJ son ortografía legítima en persa/árabe/indias: se permiten SOLO entre dos letras no latinas.
_ZW_JOINERS = frozenset({"\u200c", "\u200d"})

# Confusables visuales (UTS #39, cobertura cirílico/griego completos para latín) -> latín, para
# detectar un namespace reservado escrito TODO en cirílico/griego. La mezcla latín+cirílico en una
# palabra ya se rechaza por higiene. No cubre todos los scripts de UTS #39 (armenio/cherokee/etc.),
# pero cubre los dos alfabetos principales usados para homoglifos de latín.
_CONFUSABLES = {
    # cirílico
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ф": "f", "г": "r", "һ": "h",
    "і": "i", "ј": "j", "к": "k", "ӏ": "l", "м": "m", "п": "n", "н": "h", "о": "o",
    "р": "p", "ԛ": "q", "ѕ": "s", "т": "t", "и": "u", "у": "y", "х": "x", "ԝ": "w",
    "ш": "w", "ь": "b",
    # griego
    "α": "a", "β": "b", "γ": "y", "δ": "d", "ε": "e", "η": "n", "ι": "i", "κ": "k",
    "ο": "o", "ρ": "p", "ν": "v", "υ": "u", "μ": "u", "τ": "t", "χ": "x", "φ": "f",
    "ω": "w", "ς": "s", "σ": "s",
}


def _norm_key_guard(key):
    """NFKC + casefold del key para el guard de namespaces reservados.

    `key.startswith(RESERVADOS_AGENTE)` distingue mayúsculas y variantes de ancho Unicode:
    `Chunk:x` o `Ｃｈｕｎｋ:x` evadirían la comparación de prefijo. NFKC+casefold los normaliza
    (ancho y case) antes de comparar. NOTA honesta: NFKC NO unifica homoglifos de script (cirílico↔
    latino); eso lo cubre el mapeo de confusables en `agent_key_violation`. El key almacenado queda
    como vino; lo que importa es que no empiece por un namespace reservado en su forma canónica."""
    return unicodedata.normalize("NFKC", key).casefold()


def _script(ch):
    try:
        return unicodedata.name(ch).split(" ", 1)[0]
    except ValueError:
        return "UNKNOWN"


def _is_letter_or_mark(ch):
    return unicodedata.category(ch)[0] in ("L", "M")


def _remove_invisibles(s):
    """Quita espacios, control y formato: `chunk<ZWSP> :x` -> `chunk:x` (solo para DETECTAR)."""
    return "".join(c for c in s
                   if not (c.isspace() or unicodedata.category(c) in _CATS_PROHIBIDAS))


def _esqueleto(s):
    """Mapea confusables cirílicos/griegos a latín (solo para comparar contra la denylist)."""
    return "".join(_CONFUSABLES.get(c, c) for c in s)


def key_hygiene_violation(key):
    """Motivo (str) si `key` es una clave mal formada para un escritor NO confiable; None si ok.

    No reescribe la clave: la rechaza. Reglas:
      - sin espacios al inicio/fin;
      - sin control/formato/privados/sin asignar ni espacios no-ASCII (ZWNJ/ZWJ solo entre dos
        letras no latinas);
      - sin caracteres de compatibilidad (full-width, ligaduras: NFKC != NFC);
      - sin mezclar latín y cirílico dentro de una misma palabra (homoglifos).
    Se permiten: acentos, CJK, árabe/persa, cirílico o griego solos, griego+latín (Δp, σ_max).
    """
    if key != key.strip():
        return "espacios al inicio o al final"
    n = len(key)
    for i, ch in enumerate(key):
        cat = unicodedata.category(ch)
        if ch in _ZW_JOINERS:
            ok = (0 < i < n - 1 and _is_letter_or_mark(key[i - 1]) and _is_letter_or_mark(key[i + 1])
                  and _script(key[i - 1]) != "LATIN" and _script(key[i + 1]) != "LATIN")
            if not ok:
                return f"carácter de formato no permitido U+{ord(ch):04X}"
            continue
        if cat in _CATS_PROHIBIDAS:
            return f"carácter de control/formato no permitido U+{ord(ch):04X}"
        if cat == "Zs" and ch != " ":
            return f"espacio no ASCII no permitido U+{ord(ch):04X}"
    if unicodedata.normalize("NFKC", key) != unicodedata.normalize("NFC", key):
        return "caracteres de compatibilidad Unicode (full-width/ligaduras)"
    word = set()
    for ch in key + " ":
        if ch.isalnum() or _is_letter_or_mark(ch):
            if unicodedata.category(ch)[0] == "L":
                word.add(_script(ch))
        else:
            if "LATIN" in word and "CYRILLIC" in word:
                return "mezcla latín y cirílico en una palabra (homoglifos)"
            word = set()
    return None


def agent_key_violation(key):
    """Chequeo completo de clave para el AGENTE. None si ok; si no, (tipo, detalle):
         ("reserved", ...)  -> intento de alcanzar un namespace reservado (PermissionError)
         ("malformed", ...) -> clave mal formada (ValueError)
    Va ADEMÁS de `_norm_key_guard(key).startswith(RESERVADOS_AGENTE)`, no en lugar de él.
    """
    base = _norm_key_guard(key)
    if base.startswith(ALL_AGENT_RESERVED_NAMESPACES):
        return ("reserved", f"namespace reservado: {key.split(':', 1)[0]}")
    # Intento OFUSCADO de alcanzar un reservado (invisibles / confusables): es un intento de
    # escalada, se clasifica como "reserved" aunque la clave guardada no empezara por el prefijo.
    sonda = _esqueleto(_remove_invisibles(base))
    if sonda.startswith(ALL_AGENT_RESERVED_NAMESPACES):
        return ("reserved", "namespace reservado (ofuscado con caracteres invisibles/confusables)")
    reason = key_hygiene_violation(key)
    if reason:
        return ("malformed", f"clave inválida: {reason}")
    return None


# Historical function names remain available.
_es_letra_o_marca = _is_letter_or_mark
_legacy_es_letra_o_marca = _es_letra_o_marca


# Historical function names remain available.
_quitar_invisibles = _remove_invisibles
_legacy_quitar_invisibles = _quitar_invisibles
