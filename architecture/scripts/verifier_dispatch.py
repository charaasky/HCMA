# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Dispatcher del Carril determinista (verificadores no-LLM) sobre `verifier_config`.

Aislamiento de autoridad: el Monitor resuelve SIEMPRE la config desde SQLite
(`mem.active_verifier()`), falla cerrado si no existe / está `revoked` / `isolation='reject'`, e
IGNORA cualquier `verifier_config_hash`, `proof_digest`, `axioms`, `pin` o `isolation` que viniera
en el evento de staging: `proof_digest` se calcula acá sobre el artefacto exacto verificado.

TOCTOU: `_lineage_ok` se valida ANTES de correr el verificador; `promote_batch` lo re-valida dentro
de la transacción de escritura justo antes del INSERT (un retract concurrente de `derived_from`
durante el sandbox no puede promover un hecho huérfano; la revocación concurrente de config ya la
cubre `facts_verifier_bi`).
"""
import hashlib
import json

from hcma._core._sqlite_verifier import VERIFIER_SOURCES


def _proof_digest(verifier, config_hash, artifact):
    """Hash del artefacto exacto verificado (unido a la config que lo autorizó)."""
    canon = json.dumps({"verifier": verifier, "config_hash": config_hash, "artifact": artifact},
                       sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256(canon.encode("utf-8")).hexdigest()


def _verifier_name(ev_view):
    """Nombre canónico del verificador a partir del evento (fuente `verifier:*`).

    Solo se aceptan los 3 nombres del Carril determinista. Si el evento no declara una fuente
    `verifier:*`, no hay verificador y el hecho deducible no puede consolidarse (fail-closed).
    """
    name = (ev_view or {}).get("fuente") or ""
    if name in VERIFIER_SOURCES:
        return name
    return None


def run_verifier_sandbox(config, ev_view):
    """Ejecuta el verificador en sandbox según `config` y devuelve `(ok, proof_digest, artifact)`.

    Config autoritativa (de `active_verifier`), nunca del evento. `isolation`/`pin`/timeout son
    fail-closed. La ejecución real (calculator / lean / symbolic) es la integración de abajo; cada
    rama importa perezosamente el módulo para no acoplar el dispatcher a los binarios.
    """
    verifier = config["verifier"]
    isolation = config["isolation"]
    if isolation == "reject":
        return (False, "verifier_isolation_reject", None)

    artifact = None
    try:
        if verifier == "verifier:calculator":
            from calculator import compute_in_subprocess as _calc
            # _calc(spec) -> lista de resultados, o lanza CalcError (denegación determinista).
            spec = (ev_view or {}).get("value")
            resultado = _calc(spec)
            artifact = {"resultado": resultado}

        elif verifier == "verifier:lean":
            from lean_verifier import lean_connector as _lean
            # lean_connector(artifacto) -> dict; artifacto = {enunciado, prueba, nombre?, contexto?}.
            # El `value` del evento ES el artifacto completo (enunciado/prueba/nombre), nunca texto
            # plano: lean_connector valida que `enunciado`/`contexto` vengan de fuente confiable y
            # solo `prueba` sea no-confiable. La whitelist del config se valida contra el reporte.
            artifacto = (ev_view or {}).get("value")
            if not isinstance(artifacto, dict):
                return (False, "lean_artifacto_invalido", None)
            report = _lean(artifacto)
            if not report.get("ok"):
                return (False, report.get("estado") or "lean_failed", None)
            axiomas = set(report.get("axiomas") or [])
            whitelist = set(config.get("axioms") or [])
            if not axiomas.issubset(whitelist):
                return (False, "axiomas_no_permitidos", None)
            obs = report.get("observables") or {}
            artifact = {"hash_enunciado": obs.get("hash_enunciado"),
                        "hash_prueba": obs.get("hash_prueba"),
                        "hash_contexto": obs.get("hash_contexto"),
                        "axiomas": sorted(axiomas)}

        elif verifier == "verifier:symbolic":
            from symbolic_verification import verify_ecuaciones as _sym
            # value = {"ecuacion": name, "valores": {k:v}} (una ley) o lista [(name, {k:v})].
            # verify_ecuaciones sustituye los valores propuestos y verifica la igualdad simbólica
            # en tolerancia (una ley física cerrada). Sin ecuaciones => no hay verificación.
            value = (ev_view or {}).get("value")
            if isinstance(value, dict) and "ecuacion" in value:
                ecuaciones = [(value["ecuacion"], value.get("valores") or {})]
            elif isinstance(value, list):
                ecuaciones = [(n, v) for n, v in value]
            else:
                return (False, "symbolic_value_invalido", None)
            if not ecuaciones:
                return (False, "symbolic_value_invalido", None)
            r = _sym(ecuaciones)
            if not r.get("todas_ok"):
                detalle = "; ".join(
                    res.get("detalle", "?")
                    for _, res in sorted(r.get("resultados", {}).items())
                    if not res.get("ok")) or "symbolic_failed"
                return (False, detalle, None)
            artifact = {"resultados": r.get("resultados")}

        else:
            return (False, "unknown_verifier", None)

        return (True, _proof_digest(verifier, config["config_hash"], artifact), artifact)

    except Exception as e:  # sandbox/timeout/import: fail-closed
        return (False, f"verifier_sandbox_error: {type(e).__name__}", None)


def verify_deducible(ev_view, mem, *, run_verifier=None):
    """Resuelve config + valida linaje + corre el verificador. Devuelve resultado rico.

    Éxito: `{"ok": True, "fuente": verifier, "proof_digest", "verifier_config_hash", "isolation"}`.
    Fracaso: `{"ok": False, "why": ...}`.
    """
    name = _verifier_name(ev_view)
    if name is None:
        return {"ok": False, "why": "missing_verifier_source"}

    # Aislamiento de autoridad: la config sale SOLO de SQLite (nunca del evento).
    config = mem.active_verifier(name)
    if config is None:
        return {"ok": False, "why": "verifier_not_active"}
    if config.get("isolation") == "reject":
        return {"ok": False, "why": "verifier_isolation_reject"}

    # TOCTOU (parte 1): linaje válido ANTES de correr el sandbox.
    resolved_df = dict((ev_view or {}).get("resolved_derived_from") or {})
    if not resolved_df or not mem._lineage_ok(resolved_df):
        return {"ok": False, "why": "invalid_or_unverified_lineage"}

    runner = run_verifier or run_verifier_sandbox
    ok, digest, artifact = runner(config, ev_view)
    if not ok:
        return {"ok": False, "why": digest or "verifier_failed"}

    return {
        "ok": True,
        "fuente": name,
        "proof_digest": digest,
        "verifier_config_hash": config["config_hash"],
        "isolation": config["isolation"],
    }
