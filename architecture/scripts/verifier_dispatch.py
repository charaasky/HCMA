# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Dispatcher del Carril determinista (verificadores no-LLM) sobre `verifier_config`.

Aislamiento de autoridad: el Monitor resuelve SIEMPRE la config desde SQLite
(`mem.active_verifier()`), falla cerrado si no existe / está `revoked` / `isolation='reject'`, e
IGNORA cualquier `verifier_config_hash`, `proof_digest`, `axioms`, `pin` o `isolation` que viniera
en el evento de staging: `proof_digest` se calcula acá sobre el artefacto exacto verificado.

Aislamiento de ejecución (issue #272): `verifier_config.isolation` y `.pin` se aplican en runtime.
Para Lean, el `isolation` se pasa al conector y se respeta fail-closed SIN downgrade silencioso
(microVM → gvisor/bwrap no se permite); el `pin` debe coincidir con `LEAN_VERSION`. Calculator y
symbolic corren SIEMPRE en subproceso bwrap (sin sympy/calculadora in-process). El resultado rico
reporta `isolation` = el aislamiento EFECTIVAMENTE ejecutado (no el pedido en config).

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
    """Ejecuta el verificador en sandbox y devuelve `(ok, reason, artifact, isolation_ejecutado)`.

    Config autoritativa (de `active_verifier`), nunca del evento. `isolation`/`pin`/timeout son
    fail-closed; `isolation_ejecutado` es el aislamiento EFECTIVAMENTE ejecutado (para
    `meta.isolation`), no el pedido en config. Cada rama importa perezosamente su módulo.
    """
    verifier = config["verifier"]
    isolation = config["isolation"]
    if isolation == "reject":
        return (False, "verifier_isolation_reject", None, None)
    if verifier in ("verifier:calculator", "verifier:symbolic") and isolation != "bwrap":
        # calculator/symbolic solo corren en subproceso bwrap; pedir microVM/gVisor no tiene sentido.
        return (False, "isolation_no_soportado", None, None)

    artifact = None
    try:
        if verifier == "verifier:calculator":
            from calculator import compute_in_subprocess as _calc
            # _calc(spec) -> lista de resultados, o lanza CalcError (denegación determinista).
            spec = (ev_view or {}).get("value")
            resultado = _calc(spec)
            artifact = {"resultado": resultado}
            isolation_ejecutado = "bwrap"

        elif verifier == "verifier:lean":
            from lean_verifier import lean_connector as _lean, LEAN_VERSION
            # lean_connector(artifacto, isolation=...) -> dict; artifacto = {enunciado, prueba,
            # nombre?, contexto?}. El `value` del evento ES el artifacto completo. La whitelist de
            # axiomas del config se valida contra el reporte; el isolation se aplica sin downgrade.
            artifacto = (ev_view or {}).get("value")
            if not isinstance(artifacto, dict):
                return (False, "lean_artifacto_invalido", None, None)
            # pin de verifier_config: debe coincidir con la versión del toolchain pineada (fail-closed).
            if config.get("pin") != LEAN_VERSION:
                return (False, "verifier_pin_no_coincide", None, None)
            report = _lean(artifacto, isolation=isolation)
            if not report.get("ok"):
                return (False, report.get("estado") or "lean_failed", None, None)
            axiomas = set(report.get("axiomas") or [])
            whitelist = set(config.get("axioms") or [])
            if not axiomas.issubset(whitelist):
                return (False, "axiomas_no_permitidos", None, None)
            obs = report.get("observables") or {}
            # observables.isolation usa el vocabulario de verifier_config.isolation (microvm/gvisor/
            # bwrap); observables.sandbox es el mecanismo real (firecracker/runsc/bwrap). meta.isolation
            # registra el NIVEL para poder compararse 1:1 con la config en auditoría.
            isolation_ejecutado = obs.get("isolation") or obs.get("sandbox")
            artifact = {"hash_enunciado": obs.get("hash_enunciado"),
                        "hash_prueba": obs.get("hash_prueba"),
                        "hash_contexto": obs.get("hash_contexto"),
                        "axiomas": sorted(axiomas),
                        "isolation_ejecutado": isolation_ejecutado,
                        "sandbox": obs.get("sandbox"),
                        "pin": obs.get("pin")}

        elif verifier == "verifier:symbolic":
            from symbolic_verification import verify_ecuaciones_in_subprocess as _sym
            # value = {"ecuacion": name, "valores": {k:v}} (una ley) o lista [(name, {k:v})].
            # verify_ecuaciones_in_subprocess corre sympy en bwrap con timeout (sin sympy in-process).
            value = (ev_view or {}).get("value")
            if isinstance(value, dict) and "ecuacion" in value:
                ecuaciones = [(value["ecuacion"], value.get("valores") or {})]
            elif isinstance(value, list):
                ecuaciones = [(n, v) for n, v in value]
            else:
                return (False, "symbolic_value_invalido", None, None)
            if not ecuaciones:
                return (False, "symbolic_value_invalido", None, None)
            r = _sym(ecuaciones)
            if not r.get("todas_ok"):
                detalle = "; ".join(
                    res.get("detalle", "?")
                    for _, res in sorted(r.get("resultados", {}).items())
                    if not res.get("ok")) or "symbolic_failed"
                return (False, detalle, None, None)
            artifact = {"resultados": r.get("resultados")}
            isolation_ejecutado = "bwrap"

        else:
            return (False, "unknown_verifier", None, None)

        return (True, _proof_digest(verifier, config["config_hash"], artifact), artifact,
                isolation_ejecutado)

    except Exception as e:  # sandbox/timeout/import: fail-closed
        return (False, f"verifier_sandbox_error: {type(e).__name__}", None, None)


def verify_deducible(ev_view, mem, *, run_verifier=None):
    """Resuelve config + valida linaje + corre el verificador. Devuelve resultado rico.

    Éxito: `{"ok": True, "fuente", "proof_digest", "verifier_config_hash", "isolation"}` donde
    `isolation` es el aislamiento EFECTIVAMENTE ejecutado (no el pedido en config).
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
    res = runner(config, ev_view)
    if isinstance(res, tuple):
        if len(res) == 4:
            ok, digest, _artifact, isolation_ejecutado = res
        else:  # 3-tupla (runner inyectado legacy): no reporta aislamiento real -> config.
            ok, digest, _artifact = res
            isolation_ejecutado = config.get("isolation")
    else:
        ok, digest, _artifact, isolation_ejecutado = False, None, None, config.get("isolation")
    if not ok:
        return {"ok": False, "why": digest or "verifier_failed"}

    return {
        "ok": True,
        "fuente": name,
        "proof_digest": digest,
        "verifier_config_hash": config["config_hash"],
        "isolation": isolation_ejecutado,
    }


def run_cross_check(ev_view, mem):
    """Runner REAL de `verifier:cross_check` (Carril 2): consistencia topología↔magnitudes.

    Corre `cross_check_resonance` (ngspice en bwrap, timeout fail-closed) FUERA de cualquier
    `BEGIN IMMEDIATE`. Devuelve `{"vote": 1|-1|None, ...}`:

      - `vote=1`: consistente (afirmación verificada por vía determinista no-LLM).
      - `vote=-1`: inconsistente (contradicción verificada → veto).
      - `vote=None`: no pudo correr/decidir (config ausente/revocada, `isolation != bwrap`,
        magnitudes inválidas, ngspice/bwrap ausente, timeout) → NO emite voto (fail-closed:
        nunca afirma; una dependencia ausente no puede valer como `+1`, pero tampoco se planta
        un veto de 90d sin una contradicción verificada).

    Aislamiento de autoridad: la config sale SOLO de SQLite (`active_verifier`), nunca del evento.
    """
    config = mem.active_verifier("verifier:cross_check")
    if config is None:
        return {"vote": None, "why": "cross_check_not_active"}
    if config.get("isolation") == "reject":
        return {"vote": None, "why": "cross_check_isolation_reject"}
    if config.get("isolation") != "bwrap":
        # cross_check solo corre en subproceso bwrap (ngspice); pedir microVM/gVisor no aplica.
        return {"vote": None, "why": "cross_check_isolation_no_soportado"}

    value = (ev_view or {}).get("value")
    if not isinstance(value, dict) or "L_mH" not in value or "C_uF" not in value:
        return {"vote": None, "why": "cross_check_magnitudes_invalidas"}

    try:
        from cross_check import cross_check_resonance
        res = cross_check_resonance(value)
    except Exception as e:  # ngspice/bwrap ausente, timeout, parse: fail-closed
        return {"vote": None, "why": f"cross_check_sandbox_error: {type(e).__name__}"}

    if not res.get("aplicable"):
        return {"vote": None, "why": "cross_check_no_aplicable", "resultado": res}
    if res.get("consistente") is True:
        return {"vote": 1, "resultado": res}
    return {"vote": -1, "why": "cross_check_inconsistente", "resultado": res}
