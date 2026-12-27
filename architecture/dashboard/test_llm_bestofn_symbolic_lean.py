#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_llm_bestofn_symbolic_lean.py — issue #278a: Best-of-N symbolic/lean sobre best_of_n_verify().

Cubre (determinista):
  - detectores conservadores (positivos/negativos) + extracción de nombre de teorema
  - grounding de entradas en symbolic (anti candidato {P:1,V:1,I:1})
  - abort set: axiomas_no_permitidos / RECHAZADO_KERNEL rechazan candidato; TIMEOUT solo aborta en Lean
  - resolución de teorema CONFIABLE desde el store read-only (fail-closed)
  - _verify_with_sandbox fail-closed sin config activa

Cubre (E2E real, con skip limpio en CI):
  - symbolic vía sympy + bwrap (skip si sympy/sandbox ausente)
  - lean vía lean + bwrap + leanchecker (skip si Lean ausente)

Exit 0 = OK, 1 = FAIL.
"""
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as LG  # noqa: E402
import _gateway_verifiers as GV  # noqa: E402
import _gateway_bestofn as GB  # noqa: E402
import memory_context as MC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# ── 1) detectores conservadores ─────────────────────────────────────────────────
def test_detectors():
    # positivos
    check("symbolic: ley de ohm (V=220, I=1)",
          GB._looks_like_symbolic("ley de ohm con V=220 e I=1") == "ohm")
    check("symbolic: potencia (220V 1A)",
          GB._looks_like_symbolic("¿220V y 1A dan cuánta potencia?") == "potencia")
    check("symbolic: transformador tensión (relación de espiras)",
          GB._looks_like_symbolic("transformador 220V a 12V, relación de espiras 10:1") == "transformador_tension")
    check("symbolic: transformador potencia (220V 1A -> 9V 0.5A)",
          GB._looks_like_symbolic("transformador 220V 1A a 9V 0.5A") == "transformador_potencia")
    check("symbolic: resonancia LC",
          GB._looks_like_symbolic("frecuencia de resonancia LC con L=1e-3 C=1e-6") == "resonancia_lc")
    # negativos
    check("symbolic: 'qué es la ley de ohm' (sin número) -> None",
          GB._looks_like_symbolic("qué es la ley de ohm") is None)
    check("symbolic: 'potencia de un motor' (sin símbolo) -> None",
          GB._looks_like_symbolic("potencia de un motor") is None)
    check("symbolic: 'qué es un transformador' (ambiguo) -> None",
          GB._looks_like_symbolic("qué es un transformador") is None)
    check("symbolic: 'resistencia al cambio' -> None",
          GB._looks_like_symbolic("resistencia al cambio") is None)

    check("theorem name: 'demostrá el teorema suma_conmutativa'",
          GB._theorem_name("demostrá el teorema suma_conmutativa") == "suma_conmutativa")
    check("theorem name: 'probá teorema:foo'", GB._theorem_name("probá teorema:foo") == "foo")
    check("theorem name: 'prove theorem bar'", GB._theorem_name("prove theorem bar") == "bar")
    check("theorem name: sin verbo de prueba -> None",
          GB._theorem_name("¿cuánto es 2+2?") is None)


# ── 2) grounding de entradas en symbolic ────────────────────────────────────────
def test_grounding():
    check("grounded: 220V 1A -> {P:220,V:220,I:1}",
          GB._values_grounded("220V 1A", {"P": 220, "V": 220, "I": 1}) is True)
    check("grounded: rechaza {P:1,V:1,I:1} (ignora los datos del usuario)",
          GB._values_grounded("220V 1A", {"P": 1, "V": 1, "I": 1}) is False)
    check("grounded: tolerancia relativa 1% (220 vs 219.5)",
          GB._values_grounded("220V", {"V": 219.5}) is True)
    check("grounded: valores vacíos -> False", GB._values_grounded("220V", {}) is False)


# ── 3) abort set + reintento ante rechazo (sorry/axiomas) ───────────────────────
def test_abort_set_and_retry():
    # axiomas_no_permitidos / AXIONOMAS_NO_PERMITIDOS / RECHAZADO_KERNEL rechazan candidato (NO abortan)
    check("axiomas_no_permitidos NO en abort set", "axiomas_no_permitidos" not in GV._BEST_OF_N_ABORT)
    check("AXIOMAS_NO_PERMITIDOS NO en abort set", "AXIOMAS_NO_PERMITIDOS" not in GV._BEST_OF_N_ABORT)
    check("RECHAZADO_KERNEL NO en abort set", "RECHAZADO_KERNEL" not in GV._BEST_OF_N_ABORT)
    # gobernanza/entorno/enunciado sí abortan
    for w in ("verifier_not_active", "verifier_pin_no_coincide", "isolation_no_soportado",
              "SANDBOX_NO_DISPONIBLE", "FALTA_HERRAMIENTA", "ENUNCIADO_NO_COINCIDE",
              "AUDITORIA_FALLO", "RECHECK_FALLO"):
        check("abort set incluye %s" % w, w in GV._BEST_OF_N_ABORT)
    # TIMEOUT solo en Lean
    check("TIMEOUT NO en abort set base", "TIMEOUT" not in GV._BEST_OF_N_ABORT)
    check("TIMEOUT SÍ en abort set Lean", "TIMEOUT" in GV._BEST_OF_N_ABORT_LEAN)

    # reintento ante rechazo de contenido (sorry -> candidato siguiente)
    seq = iter([{"ok": False, "why": "AXIOMAS_NO_PERMITIDOS"}, {"ok": True, "proof_digest": "d"}])
    r = GV.best_of_n_verify([1, 2], lambda ev: next(seq), n=2)
    check("rechazo de axiomas -> reintenta y gana en el 2º", r["ok"] is True and r["intentos"] == 2, r)

    seq2 = iter([{"ok": False, "why": "RECHAZADO_KERNEL"}, {"ok": True, "proof_digest": "d"}])
    r2 = GV.best_of_n_verify([1, 2], lambda ev: next(seq2), n=2)
    check("prueba rechazada por kernel -> reintenta", r2["ok"] is True and r2["intentos"] == 2, r2)

    # TIMEOUT en Lean -> aborta (con abort_set Lean)
    seen = []
    def timeout(ev):
        seen.append(ev)
        return {"ok": False, "why": "TIMEOUT"}
    r3 = GV.best_of_n_verify([1, 2, 3], timeout, n=3, abort_set=GV._BEST_OF_N_ABORT_LEAN)
    check("TIMEOUT en Lean -> aborta (sin reintento)",
          r3["ok"] is False and r3["abort"] is True and r3["intentos"] == 1 and seen == [1], r3)

    # TIMEOUT en calculator (abort set base) -> NO aborta (reintenta)
    r4 = GV.best_of_n_verify([1, 2], lambda ev: {"ok": False, "why": "TIMEOUT"}, n=2)
    check("TIMEOUT fuera de Lean -> reintenta (exhausted)", r4["ok"] is False and r4["intentos"] == 2, r4)


# ── 3bis) exactitud de las strings en español del abort set vs lean_verifier ────
def test_spanish_abort_strings_match_lean():
    import lean_verifier as LV
    expected = {
        "SANDBOX_NO_DISPONIBLE": LV.SANDBOX_UNAVAILABLE,
        "FALTA_HERRAMIENTA": LV.TOOL_MISSING,
        "ENUNCIADO_NO_COINCIDE": LV.STATEMENT_MISMATCH,
        "AUDITORIA_FALLO": LV.AUDIT_FAILED,
        "RECHECK_FALLO": LV.RECHECK_FAILED,
    }
    for abort_str, constant_val in expected.items():
        check("abort '%s' == lean_verifier %s" % (abort_str, constant_val),
              abort_str == constant_val and abort_str in GV._BEST_OF_N_ABORT,
              (abort_str, constant_val))
    check("RECHAZADO_KERNEL == LV.KERNEL_REJECTED y NO en abort set",
          "RECHAZADO_KERNEL" == LV.KERNEL_REJECTED and "RECHAZADO_KERNEL" not in GV._BEST_OF_N_ABORT)
    check("AXIOMAS_NO_PERMITIDOS == LV.AXIOMAS_NO_PERMITIDOS y NO en abort set",
          "AXIOMAS_NO_PERMITIDOS" == LV.AXIOMAS_NO_PERMITIDOS
          and "AXIOMAS_NO_PERMITIDOS" not in GV._BEST_OF_N_ABORT)


# ── 4) resolución de teorema CONFIABLE desde el store (fail-closed) ─────────────
def test_trusted_theorem_resolution():
    db = _tmp_db()
    m = HCMAMemorySQLite(db)
    try:
        m.write("fuente:teorema:suma", {"enunciado": "(1 + 1 : Nat) = 2", "nombre": "suma"},
                source="ingeniero", verified=True)
        teo = GB._looks_like_theorem("demostrá el teorema suma", m)
        check("resuelve enunciado confiable desde fuente:teorema:*",
              teo is not None and teo["enunciado"] == "(1 + 1 : Nat) = 2" and teo["nombre"] == "suma",
              teo)

        # fuente no confiable (chat:) -> None
        m.write("fuente:teorema:malo", {"enunciado": "(1 + 1 : Nat) = 3"},
                source="chat:x", verified=False)
        check("teorema con fuente chat: -> None (fail-closed)",
              GB._looks_like_theorem("demostrá el teorema malo", m) is None)

        # defensa en profundidad: hecho canónico re-etiquetado a fuente no confiable (store comprometido)
        m.write("fuente:teorema:tampered", {"enunciado": "(1 + 1 : Nat) = 2"},
                source="ingeniero", verified=True)
        m.conn.execute("UPDATE facts SET fuente='chat:x' WHERE key='fuente:teorema:tampered'")
        m.conn.commit()
        check("teorema canónico pero fuente re-etiquetada a chat: -> None",
              GB._looks_like_theorem("demostrá el teorema tampered", m) is None)

        # hecho inexistente -> None
        check("teorema inexistente -> None",
              GB._looks_like_theorem("demostrá el teorema no_existe", m) is None)

        # sin verbo de prueba -> None (aunque exista el hecho)
        check("sin verbo de prueba -> None", GB._looks_like_theorem("suma", m) is None)
    finally:
        m.close()
        os.remove(db)


# ── 5) _verify_with_sandbox fail-closed (sin sandbox, sin config) ───────────────
def test_verify_with_sandbox_fail_closed():
    m = HCMAMemorySQLite(":memory:")
    try:
        r = GV._verify_with_sandbox("verifier:symbolic", {"fuente": "verifier:symbolic", "value": {}}, m)
        check("sin config activa -> verifier_not_active", r == {"ok": False, "why": "verifier_not_active"}, r)
        m.register_verifier("verifier:symbolic", "pin-1", "reject", [], author="g")
        r2 = GV._verify_with_sandbox("verifier:symbolic", {"fuente": "verifier:symbolic", "value": {}}, m)
        check("isolation=reject -> verifier_isolation_reject", r2 == {"ok": False, "why": "verifier_isolation_reject"}, r2)
    finally:
        m.close()


def _tmp_db():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


# ── 5bis) wiring de chat_completions (HCMA_BEST_OF_N) ──────────────────────────
def test_chat_completions_wiring():
    db = _tmp_db()
    m = HCMAMemorySQLite(db)
    old_db = MC.MEMORY_DB
    old_env = os.environ.get("HCMA_BEST_OF_N")
    old_conn = LG._conn
    old_llm = GB._llm_json
    old_fwd = LG._forward_openai
    sent = []

    def spy_openai(base, key, body):
        sent.append(body)
        return {"choices": [{"message": {"role": "assistant", "content": "ADVISORY"}}], "usage": {}}

    try:
        LG._conn = lambda: ("https://openrouter.ai/api/v1", "test-key", "openrouter")
        LG._forward_openai = spy_openai
        MC.MEMORY_DB = db
        q = "ley de ohm: 220V y 1A"

        # 1) HCMA_BEST_OF_N=0 → no dispara (advisory, LLM llamado)
        os.environ["HCMA_BEST_OF_N"] = "0"
        r = LG.chat_completions({"model": "test-model",
                                 "messages": [{"role": "user", "content": q}],
                                 "hcma_memory": False})
        check("BEST_OF_N=0: sin hcma_bestofn", "hcma_bestofn" not in r, r.get("hcma_bestofn"))
        check("BEST_OF_N=0: cae a advisory (llm_unverified)",
              r.get("procedencia") == "llm_unverified", r.get("procedencia"))

        # 2) ganador read-only (persisted: False, sin escribir en SQLite)
        m.register_verifier("verifier:symbolic", "pin-1", "bwrap", [], author="g")
        os.environ["HCMA_BEST_OF_N"] = "3"
        GB._llm_json = lambda *a, **k: {"valores": {"V": 220, "I": 1, "R": 220}}
        r2 = LG.chat_completions({"model": "test-model",
                                  "messages": [{"role": "user", "content": q}],
                                  "hcma_memory": False})
        bon = r2.get("hcma_bestofn")
        check("ganador: hcma_bestofn presente", bon is not None, r2)
        check("ganador: lane=symbolic", bon.get("lane") == "symbolic", bon)
        check("ganador: verifier=verifier:symbolic", bon.get("verifier") == "verifier:symbolic", bon)
        check("ganador: persisted=False", bon.get("persisted") is False, bon)
        check("ganador: attempts>=1", bon.get("attempts", 0) >= 1, bon)
        check("ganador: no llamó al LLM (determinista)", r2.get("llm_llamado") is False, r2)
        check("ganador: no persistió hecho (current(nombre) es None)",
              m.current("V") is None and m.current("I") is None and m.current("R") is None)

        # 3) fallback ante abort de gobernanza (config revocada)
        m.revoke_verifier("verifier:symbolic", author="g")
        r3 = LG.chat_completions({"model": "test-model",
                                  "messages": [{"role": "user", "content": q}],
                                  "hcma_memory": False})
        check("abort: sin hcma_bestofn", "hcma_bestofn" not in r3, r3.get("hcma_bestofn"))
        check("abort: cae a advisory (llm_unverified)",
              r3.get("procedencia") == "llm_unverified", r3.get("procedencia"))
    finally:
        LG._conn = old_conn
        LG._forward_openai = old_fwd
        GB._llm_json = old_llm
        MC.MEMORY_DB = old_db
        if old_env is None:
            os.environ.pop("HCMA_BEST_OF_N", None)
        else:
            os.environ["HCMA_BEST_OF_N"] = old_env
        m.close()
        os.remove(db)


# ── 6) E2E real: symbolic (sympy + bwrap) ───────────────────────────────────────
def test_e2e_symbolic():
    try:
        import symbolic_verification as SV
        if not SV.symbolic_subprocess_available():
            print("SKIP: verificación simbólica requiere sympy y sandbox (bwrap)")
            return
    except Exception as e:
        print("SKIP: verificación simbólica requiere sympy (ausente): %s" % type(e).__name__)
        return
    db = _tmp_db()
    m = HCMAMemorySQLite(db)
    old_db = MC.MEMORY_DB
    orig = GB._llm_json
    try:
        m.register_verifier("verifier:symbolic", "pin-1", "bwrap", [], author="g")
        MC.MEMORY_DB = db
        seq = iter([
            # 1) tramposo: satisface P=V*I con {1,1,1}, ignora 220/1 -> grounding lo rechaza
            {"valores": {"P": 1, "V": 1, "I": 1}},
            # 2) coherente y grounded
            {"valores": {"P": 220, "V": 220, "I": 1}},
        ])
        GB._llm_json = lambda *a, **k: next(seq)
        r = GB.best_of_n_symbolic("¿220V y 1A dan cuánta potencia?", "test-model")
        check("E2E symbolic: gana el candidato coherente", r.get("ok") is True, r)
        check("E2E symbolic: intentos=2 (tramposo rechazado por grounding)", r.get("intentos") == 2, r.get("intentos"))
        check("E2E symbolic: ley potencia", r.get("ley") == "potencia", r.get("ley"))
        check("E2E symbolic: fuente verifier:symbolic", r.get("fuente") == "verifier:symbolic", r.get("fuente"))
        check("E2E symbolic: candidato ganador = {P:220,V:220,I:1}",
              r.get("candidate") == {"P": 220, "V": 220, "I": 1}, r.get("candidate"))
    finally:
        GB._llm_json = orig
        MC.MEMORY_DB = old_db
        m.close()
        os.remove(db)


# ── 7) E2E real: lean (lean + bwrap + leanchecker) ──────────────────────────────
def test_e2e_lean():
    try:
        import lean_verifier as LV
        if not LV.lean_sandbox_available():
            print("SKIP: validación integral de Lean requiere sandbox, Lean y leanchecker")
            return
        if LV._lean_bin_real() is None or LV._leanchecker_bin_real() is None:
            print("SKIP: validación integral de Lean requiere Lean y leanchecker")
            return
    except Exception:
        print("SKIP: validación integral de Lean requiere sandbox, Lean y leanchecker")
        return
    db = _tmp_db()
    m = HCMAMemorySQLite(db)
    old_db = MC.MEMORY_DB
    orig = GB._llm_json
    try:
        m.register_verifier("verifier:lean", LV.LEAN_VERSION, "bwrap", [], author="g")
        m.write("fuente:teorema:suma", {"enunciado": "(1 + 1 : Nat) = 2", "nombre": "suma"},
                source="ingeniero", verified=True)
        MC.MEMORY_DB = db
        GB._llm_json = lambda *a, **k: {"prueba": "rfl"}
        r = GB.best_of_n_lean("demostrá el teorema suma", "test-model")
        check("E2E lean: demostrado", r.get("ok") is True, r)
        check("E2E lean: fuente verifier:lean", r.get("fuente") == "verifier:lean", r.get("fuente"))
        check("E2E lean: enunciado confiable usado", r.get("teorema", {}).get("enunciado") == "(1 + 1 : Nat) = 2", r.get("teorema"))
    finally:
        GB._llm_json = orig
        MC.MEMORY_DB = old_db
        m.close()
        os.remove(db)


if __name__ == "__main__":
    test_detectors()
    test_grounding()
    test_abort_set_and_retry()
    test_spanish_abort_strings_match_lean()
    test_trusted_theorem_resolution()
    test_verify_with_sandbox_fail_closed()
    test_chat_completions_wiring()
    test_e2e_symbolic()
    test_e2e_lean()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
