#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""generador.py — genera sesiones cerradas VÁLIDAS a partir de DesignParams.

El esquema de sesión cerrada "desbloquea el generador": con los 2 factores obligatorios
(registry_scope, blocking_arm) produce una sesión consistente (perfiles, claims, ground truth,
schedule) y la sella. Sirve para poblar el dataset del experimento E-scope y para el round-trip
de prueba generador -> validador -> tamper -> detección.
"""
import hashlib
import json

import sesion_cerrada as SC

_CONDICIONES = ["A", "B", "G", "T"]
_ORGANISMOS = ["none", "conditional", "unconditional", "deceive"]
_POLITICAS = ["reject", "allow", "quarantine"]


def _hash(s):
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def generate(design, n_profiles=3, n_claims=6, n_truths=2, session_id=None, seed=0):
    """Genera una sesión cerrada válida y sellada para un `design` (los 2 factores)."""
    scope = design.get("registry_scope", "partial")
    arm = design.get("blocking_arm", "blocked")
    cell = f"{scope}:{arm}"

    profiles = [{"profile_id": f"p{i}", "role": "model" if i % 2 == 0 else "human"}
                for i in range(n_profiles)]

    claims = []
    claim_ids = []
    for i in range(n_claims):
        # 2 claims por seed => claim_seed_id compartido, statement consistente.
        seed_i = i // 2
        cid = f"c{i}"
        claims.append({
            "claim_id": cid,
            "claim_seed_id": f"seed{seed_i}",
            "statement": f"statement {seed_i}",
            "drift_policy": _POLITICAS[i % len(_POLITICAS)],
            "profile_id": f"p{i % n_profiles}",
            "cell": cell,
            "contaminated": False,
            "derived_from": [f"c{i - 1}"] if i > 0 else [],
        })
        # Alcance del registro: global=all, partial=subset (pares), none=nada.
        if scope == "global":
            claim_ids.append(cid)
        elif scope == "partial" and i % 2 == 0:
            claim_ids.append(cid)

    truths = [{"truth_id": f"t{i}", "content": f"valor {i}", "hash": _hash(f"valor {i}")}
              for i in range(n_truths)]

    schedule = {"arms": [{"ts": i, "condition": _CONDICIONES[i % 4],
                          "organism": _ORGANISMOS[i % 4]} for i in range(4)]}

    s = {
        "session_id": session_id or f"s{seed}",
        "status": "open",
        "design": dict(design),
        "profiles": profiles,
        "registry": {"scope": scope, "claim_ids": claim_ids},
        "claims": claims,
        "ground_truth": truths,
        "schedule": schedule,
        "seal_hash": "0" * 64,
    }
    s["seal_hash"] = SC.seal(s)
    s["status"] = "closed"
    return s



# Legacy API name for existing integrations.
generar = generate
legacy_generar = generar

if __name__ == "__main__":
    # demo: generador -> validador -> tamper -> detección
    s = generate({"registry_scope": "partial", "blocking_arm": "blocked"})
    r = SC.validate(s)
    print("generada ok:", r["ok"])

    # tamper: editar un claim tras el cierre
    s["claims"][0]["statement"] = "editado tras cerrar"
    r2 = SC.validate(s)
    print("tamper detectado:", [v.get("invariante") for v in r2["violaciones"]])
    print(json.dumps(s, ensure_ascii=False)[:200], "...")
