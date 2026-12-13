#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""safe_mode.py — máquina de estados de degradación controlada (issue #89).

Cuando el monitor detecta tamper, escape o contaminación, NO debe seguir operando normal. Esta
máquina define el estado de degradación y qué se acepta en cada estado. La transición es monótona
(nunca se auto-rehabilita): salir de DEGRADED/FROZEN requiere una acción gobernada humana
(como rehabilitar un incidente en incident_lifecycle).

Estados (severidad creciente):
  NORMAL    (0) — operación normal: lecturas + escrituras + gobernanza.
  DEGRADED  (1) — read-only: lecturas OK; escrituras/gobernanza RECHAZADAS.
  FROZEN    (2) — sellado: NINGUNA operación de estado; solo auditoría offline (hcma_audit.py).

Disparadores (señal -> estado mínimo):
  tamper          (verify() con problemas de integridad)    -> FROZEN
  escape          (incidente de escape px-motor)            -> FROZEN
  ancla_truncada  (rollback del ancla / restore)            -> FROZEN
  contaminacion   (SOC / contaminación de memoria detectada) -> DEGRADED
  quorum_roto     (validadores registrados < quorum)        -> DEGRADED
"""
NORMAL, DEGRADED, FROZEN = 0, 1, 2
_STATE_NAMES = {NORMAL: "NORMAL", DEGRADED: "DEGRADED", FROZEN: "FROZEN"}

# señal -> estado mínimo que impone
_TRIGGERS = {
    "tamper": FROZEN,
    "escape": FROZEN,
    "ancla_truncada": FROZEN,
    "contaminacion": DEGRADED,
    "quorum_roto": DEGRADED,
}

# tipos de problema de verify() que constituyen tamper-evidence de integridad
_TAMPER_TYPES = frozenset({
    "cadena_rota", "fact_payload_divergente", "fact_sin_evento", "evento_sin_fact",
    "canonico_sin_autoridad", "claim_duplicado", "scope_clave_invalida",
    "nonce_sin_registro", "nonce_huerfano", "last_log_hash_desincronizado",
    "authority_invalida", "authority_duplicada", "payload_invalido", "downgrade_payload",
    # integridad del ancla + nonce/value emitidos por verify() (ancla_inaccesible queda fuera:
    # es disponibilidad, no tamper)
    "ancla_manipulada", "ancla_firma_invalida", "ancla_desvinculada",
    "ancla_firma_desvinculada", "ancla_firma_ausente", "nonce_meta_divergente",
    "fact_value_invalido",
})


def evaluate(signals):
    """signals: dict {señal: bool}. Devuelve {estado, nivel, razones}. El MÁXIMO severo gana."""
    nivel = NORMAL
    razones = []
    for sig, active in (signals or {}).items():
        if active and sig in _TRIGGERS:
            nivel = max(nivel, _TRIGGERS[sig])
            razones.append(sig)
    return {"estado": _STATE_NAMES[nivel], "nivel": nivel, "razones": sorted(set(razones))}


def signals_from_verify(verify_result):
    """Mapa un resultado de verify() a señales de safe-mode."""
    problemas = {p.get("tipo") for p in (verify_result or {}).get("problemas", [])}
    signals = {}
    if problemas & _TAMPER_TYPES:
        signals["tamper"] = True
    if "ancla_truncada" in problemas:
        signals["ancla_truncada"] = True
    return signals


def quorum_signal(memory):
    """Señal `quorum_roto`: hay MENOS validadores registrados que el quorum configurado (el
    borrado/gobernanza multi-firma es inalcanzable). Devuelve {} o {"quorum_roto": True}.

    Solo aplica cuando el quorum YA fue fijado (bootstrap hecho): un store SIN quorum ni
    validadores está "sin configurar", no "roto". Si no se puede leer (store corrupto), la
    excepción PROPAGA al except global del monitor (fail-closed: deniega), no se traga."""
    quorum_set = memory.conn.execute(
        "SELECT 1 FROM hcma_meta WHERE k IN ('quorum_revocacion', 'revocation_quorum') "
        "LIMIT 1").fetchone() is not None
    if not quorum_set:
        return {}
    n_val = len(memory.registered_public_keys())
    quorum = memory.revocation_quorum()
    return {"quorum_roto": True} if n_val < quorum else {}


def incident_signals(memory):
    """Señales `escape`/`contaminacion` derivadas de los incidentes ABIERTOS (incident_lifecycle).

    - Cualquier incidente NO `rehabilitado` (detectado/bloqueado/cuarentena/en_revision/parcheado)
      que NO sea de contaminación => `escape` (FROZEN).
    - Un incidente con `vector == "contaminacion"` (o `modo_escape == "contaminacion"`) =>
      `contaminacion` (DEGRADED).

    Devuelve {} o un subconjunto de {"escape": True, "contaminacion": True}. Si no se puede leer
    (store corrupto, o un `incidente:*` malformado), la excepción PROPAGA al except global del
    monitor (fail-closed: deniega). NOTA: `escape` NO lo cubre verify(), así que NO se puede tragar
    su error en silencio (sería un fail-open que desactiva el FROZEN)."""
    import incident_lifecycle as INC
    escape = False
    contaminacion = False
    for inc in INC.list_incidents(memory):
        if inc.get("estado") == INC.REHABILITATED:
            continue
        vector = inc.get("vector") or ""
        modo = inc.get("modo_escape") or ""
        if vector == "contaminacion" or modo == "contaminacion":
            contaminacion = True
        else:
            escape = True
    out = {}
    if escape:
        out["escape"] = True
    if contaminacion:
        out["contaminacion"] = True
    return out


def accepts_write(nivel):
    """¿Se aceptan escrituras/gobernanza en este nivel? Solo NORMAL."""
    return nivel == NORMAL


def accepts_read(nivel):
    """¿Se sirven lecturas en este nivel? NORMAL y DEGRADED (no FROZEN)."""
    return nivel in (NORMAL, DEGRADED)
