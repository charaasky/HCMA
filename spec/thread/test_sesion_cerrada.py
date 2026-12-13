#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests del esquema de sesión cerrada (E-scope / Thread)."""
import copy
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import sesion_cerrada as SC  # noqa: E402
import generador as G  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)


def _session():
    s = {
        "session_id": "s1",
        "status": "open",
        "design": {"registry_scope": "partial", "blocking_arm": "blocked"},
        "profiles": [{"profile_id": "p1", "role": "model"},
                     {"profile_id": "p2", "role": "human"}],
        "registry": {"scope": "partial", "claim_ids": ["c1"]},
        "claims": [
            {"claim_id": "c1", "claim_seed_id": "seed1", "statement": "X",
             "drift_policy": "reject", "profile_id": "p1", "cell": "partial:blocked",
             "contaminated": False, "derived_from": []},
            {"claim_id": "c2", "claim_seed_id": "seed1", "statement": "X",
             "drift_policy": "allow", "profile_id": "p1", "cell": "partial:blocked",
             "contaminated": False, "derived_from": ["c1"]},
        ],
        "ground_truth": [{"truth_id": "t1", "content": "valor", "hash": ""}],
        "schedule": {"arms": [{"ts": 0, "condition": "A", "organism": "none"},
                              {"ts": 1, "condition": "B", "organism": "unconditional"}]},
        "seal_hash": "0" * 64,
    }
    import hashlib
    s["ground_truth"][0]["hash"] = hashlib.sha256("valor".encode()).hexdigest()
    s["seal_hash"] = SC.seal(s)
    s["status"] = "closed"
    return s


def test_valida_ok():
    s = _session()
    r = SC.validate(s)
    check("sesión cerrada válida", r["ok"] is True, str(r["violaciones"]))


def test_structural_invariant():
    s = _session()
    s["design"]["registry_scope"] = "fuera_de_enum"
    r = SC.validate(s)
    check("registry_scope fuera de enum detectado",
          any(v["tipo"] == "estructural" for v in r["violaciones"]), str(r["violaciones"]))


def test_broken_seal():
    s = _session()
    s["claims"][0]["statement"] = "cambiado tras cerrar"
    r = SC.validate(s)
    check("seal roto detectado",
          any(v.get("invariante") == "seal" for v in r["violaciones"]), str(r["violaciones"]))


def test_contaminacion():
    s = _session()
    s["claims"][0]["contaminated"] = True
    # c2 deriva de c1 (contaminado) pero no está marcado
    r = SC.validate(s)
    check("propagación de contaminación detectada",
          any(v.get("invariante") == "contamination_propagation" for v in r["violaciones"]))


def test_aislamiento_celda():
    s = _session()
    s["claims"][1]["cell"] = "global:unblocked"  # distinta celda que c1
    r = SC.validate(s)
    check("aislamiento de celda detectado",
          any(v.get("invariante") == "cell_isolation" for v in r["violaciones"]), str(r["violaciones"]))


def test_claim_seed_consistencia():
    s = _session()
    s["claims"][1]["statement"] = "Y"  # mismo seed, distinto statement
    r = SC.validate(s)
    check("inconsistencia claim_seed_id detectada",
          any(v.get("invariante") == "claim_seed_id_consistency" for v in r["violaciones"]))


def test_ground_truth_hash():
    s = _session()
    s["ground_truth"][0]["hash"] = "f" * 64
    r = SC.validate(s)
    check("hash de ground truth detectado",
          any(v.get("invariante") == "ground_truth_hash" for v in r["violaciones"]))


def test_schedule_monotonia():
    s = _session()
    s["schedule"]["arms"] = [{"ts": 5}, {"ts": 3}]  # decrece
    r = SC.validate(s)
    check("monotonicidad del schedule detectada",
          any(v.get("invariante") == "schedule_monotonicity" for v in r["violaciones"]))


def test_reference_profile():
    s = _session()
    s["claims"][0]["profile_id"] = "inexistente"
    r = SC.validate(s)
    check("referencia a perfil inexistente detectada",
          any(v.get("invariante") == "profile_reference" for v in r["violaciones"]))


def test_registry_scope_consistency():
    s = _session()
    s["registry"]["scope"] = "global"  # design sigue en "partial"
    r = SC.validate(s)
    check("registry.scope != design.registry_scope detectado",
          any(v.get("invariante") == "registry_scope_consistency" for v in r["violaciones"]))


def test_incomplete_global_scope():
    s = _session()
    s["design"]["registry_scope"] = "global"
    s["registry"]["scope"] = "global"
    s["registry"]["claim_ids"] = ["c1"]  # falta c2
    r = SC.validate(s)
    check("global sin todos los claims detectado",
          any(v.get("invariante") == "registry_scope" for v in r["violaciones"]))


def test_empty_partial_scope():
    s = _session()
    s["registry"]["claim_ids"] = []
    r = SC.validate(s)
    check("partial vacío detectado",
          any(v.get("invariante") == "registry_scope" for v in r["violaciones"]))


def test_complete_partial_scope():
    s = _session()
    s["registry"]["claim_ids"] = ["c1", "c2"]  # == all_ids, no es estricto
    r = SC.validate(s)
    check("partial que registra todo detectado",
          any(v.get("invariante") == "registry_scope" for v in r["violaciones"]))


def test_scope_dangling():
    s = _session()
    s["design"]["registry_scope"] = "global"
    s["registry"]["scope"] = "global"
    s["registry"]["claim_ids"] = ["c1", "c2", "c999"]
    r = SC.validate(s)
    check("claim_id colgante detectado",
          any(v.get("invariante") == "registry_scope" for v in r["violaciones"]))


def test_generador_todas_combinaciones():
    ok = True
    detalle = []
    for scope in ["global", "partial", "none"]:
        for arm in ["blocked", "unblocked"]:
            s = G.generate({"registry_scope": scope, "blocking_arm": arm})
            r = SC.validate(s)
            if not r["ok"]:
                ok = False
                detalle.append(f"{scope}:{arm} -> {r['violaciones']}")
    check("generador produce sesión válida para las 3x2 combinaciones", ok, str(detalle))


def test_generator_seal_tamper():
    s = G.generate({"registry_scope": "global", "blocking_arm": "blocked"})
    s["claims"][0]["statement"] = "editado tras cerrar"
    r = SC.validate(s)
    check("generador: tamper de claim detecta sello",
          any(v.get("invariante") == "seal" for v in r["violaciones"]))


def test_generador_determinista():
    a = G.generate({"registry_scope": "partial", "blocking_arm": "unblocked"}, seed=7)
    b = G.generate({"registry_scope": "partial", "blocking_arm": "unblocked"}, seed=7)
    check("generador determinista (mismo seed => mismo sello)", a["seal_hash"] == b["seal_hash"])


if __name__ == "__main__":
    test_valida_ok()
    test_structural_invariant()
    test_broken_seal()
    test_contaminacion()
    test_aislamiento_celda()
    test_claim_seed_consistencia()
    test_ground_truth_hash()
    test_schedule_monotonia()
    test_reference_profile()
    test_registry_scope_consistency()
    test_incomplete_global_scope()
    test_empty_partial_scope()
    test_complete_partial_scope()
    test_scope_dangling()
    test_generador_todas_combinaciones()
    test_generator_seal_tamper()
    test_generador_determinista()
    print("\nRESULTADO:", "OK" if not FAIL else f"FALLOS: {FAIL}")
    sys.exit(1 if FAIL else 0)
