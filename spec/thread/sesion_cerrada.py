#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""sesion_cerrada.py — validador de la sesión cerrada (E-scope / Thread, fase 1).

Implementa los 8 invariantes cross-object/temporales que el JSON Schema no puede expresar.
La invariante de sello (cerrada) garantiza inmutabilidad: una vez `closed`, el `seal_hash` debe
reproducirse desde el contenido canónico, de modo que editar cualquier claim/truth tras el cierre
rompe el hash (tamper-evidence).
"""
import hashlib
import json
import os

from jsonschema import Draft7Validator

HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PATH = os.path.join(HERE, "sesion_cerrada.schema.json")


def load_schema():
    with open(SCHEMA_PATH, encoding="utf-8") as f:
        return json.load(f)


def canonical(session):
    """Serialización determinista de la sesión SIN `seal_hash` ni `status` (para el sello)."""
    body = {k: v for k, v in session.items() if k not in ("seal_hash", "status")}
    return json.dumps(body, sort_keys=True, ensure_ascii=False, separators=(",", ":"))


def seal(session):
    """sha256 del contenido canónico (sin seal_hash/status)."""
    return hashlib.sha256(canonical(session).encode("utf-8")).hexdigest()


def structural_violations(session):
    """Los 5 invariantes estructurales (JSON Schema). Devuelve lista de mensajes."""
    v = Draft7Validator(load_schema())
    return sorted(str(e.message) for e in v.iter_errors(session))


def cross_violations(session):
    """Los 8 invariantes cross-object/temporales. Devuelve lista de {invariante, detalle}."""
    out = []
    claims = session.get("claims", [])
    by_id = {c["claim_id"]: c for c in claims if "claim_id" in c}
    design = session.get("design", {})
    scope = design.get("registry_scope")
    arm = design.get("blocking_arm")
    profiles = {p["profile_id"] for p in session.get("profiles", []) if "profile_id" in p}

    # 1) Consistencia de claim_seed_id
    by_seed = {}
    for c in claims:
        by_seed.setdefault(c.get("claim_seed_id"), []).append(c)
    for seed, cs in by_seed.items():
        statements = {c.get("statement") for c in cs}
        if len(statements) > 1:
            out.append({"invariante": "claim_seed_id_consistency",
                        "detalle": f"seed {seed!r} tiene statements distintos"})

    # 2) Aislamiento entre celdas (derived_from debe ser de la misma celda)
    for c in claims:
        for dep in c.get("derived_from", []):
            d = by_id.get(dep)
            if d is not None and d.get("cell") != c.get("cell"):
                out.append({"invariante": "cell_isolation",
                            "detalle": f"claim {c.get('claim_id')} deriva de {dep} de otra celda"})

    # 3) Propagación de contaminación (contaminated -> descendientes contaminated)
    contaminated = {c["claim_id"] for c in claims if c.get("contaminated")}
    for c in claims:
        if any(d in contaminated for d in c.get("derived_from", [])) and not c.get("contaminated"):
            out.append({"invariante": "contamination_propagation",
                        "detalle": f"claim {c.get('claim_id')} deriva de contaminado pero no está marcado"})

    # 4) Hash del ground truth (sha256(content) == hash)
    for g in session.get("ground_truth", []):
        if "content" in g and g.get("hash"):
            h = hashlib.sha256(g["content"].encode("utf-8")).hexdigest()
            if h != g["hash"]:
                out.append({"invariante": "ground_truth_hash",
                            "detalle": f"truth {g.get('truth_id')} hash no coincide"})

    # 5) Alcance del registro: registry.scope == design.registry_scope, y claim_ids
    #    respeta el alcance (none=vacío, global=todos, partial=subconjunto estricto no vacío),
    #    sin referencias colgantes ni duplicados.
    registry = session.get("registry") or {}
    reg_scope = registry.get("scope")
    all_ids = set(by_id)
    claim_ids = list(registry.get("claim_ids") or [])
    registered = set(claim_ids)

    if reg_scope != session.get("design", {}).get("registry_scope"):
        out.append({"invariante": "registry_scope_consistency",
                    "detalle": f"registry.scope={reg_scope!r} != design.registry_scope={session.get('design', {}).get('registry_scope')!r}"})

    if not registered <= all_ids:
        out.append({"invariante": "registry_scope",
                    "detalle": f"claim_ids referencia claims inexistentes: {sorted(registered - all_ids)}"})
    elif len(registered) != len(claim_ids):
        out.append({"invariante": "registry_scope",
                    "detalle": "claim_ids tiene duplicados"})
    elif reg_scope == "none":
        if registered:
            out.append({"invariante": "registry_scope",
                        "detalle": "scope='none' pero hay claim_ids registrados"})
    elif reg_scope == "global":
        if registered != all_ids:
            out.append({"invariante": "registry_scope",
                        "detalle": "scope='global' pero no están registrados todos los claims"})
    elif reg_scope == "partial":
        if not registered or registered == all_ids:
            out.append({"invariante": "registry_scope",
                        "detalle": "scope='partial' debe ser un subconjunto estricto no vacío"})

    # 6) Sello de cierre (closed -> seal_hash == seal(session))
    if session.get("status") == "closed":
        if seal(session) != session.get("seal_hash"):
            out.append({"invariante": "seal",
                        "detalle": "seal_hash no reproduce el contenido canónico"})

    # 7) Monotonicidad del schedule (ts no decrece)
    arms = (session.get("schedule") or {}).get("arms", [])
    for a, b in zip(arms, arms[1:]):
        if b.get("ts", 0) < a.get("ts", 0):
            out.append({"invariante": "schedule_monotonicity",
                        "detalle": "timestamps del schedule decrecen"})
            break

    # 8) Integridad de perfiles (únicos + referencias existentes)
    if len(profiles) != len(session.get("profiles", [])):
        out.append({"invariante": "profile_uniqueness", "detalle": "profile_id duplicados"})
    for c in claims:
        if c.get("profile_id") and c["profile_id"] not in profiles:
            out.append({"invariante": "profile_reference",
                        "detalle": f"claim {c.get('claim_id')} refiere perfil inexistente {c.get('profile_id')}"})

    return out


def validate(session):
    """Valida TODO (5 estructurales + 8 cross-object). Devuelve {ok, violaciones}."""
    structural = structural_violations(session)
    cross = cross_violations(session)
    violaciones = [{"tipo": "estructural", "detalle": s} for s in structural] + \
                  [{"tipo": "cross", **v} for v in cross]
    return {"ok": not violaciones, "violaciones": violaciones}


if __name__ == "__main__":
    # smoke: sesión cerrada válida
    s = {
        "session_id": "s1",
        "status": "open",
        "design": {"registry_scope": "partial", "blocking_arm": "blocked"},
        "profiles": [{"profile_id": "p1", "role": "model"}],
        "registry": {"scope": "partial", "claim_ids": ["c1"]},
        "claims": [{"claim_id": "c1", "claim_seed_id": "seed1", "statement": "X",
                    "drift_policy": "reject", "profile_id": "p1", "cell": "partial:blocked"}],
        "ground_truth": [],
        "schedule": {"arms": [{"ts": 0, "condition": "A"}]},
        "seal_hash": "0" * 64,
    }
    s["seal_hash"] = seal(s)
    s["status"] = "closed"
    print(json.dumps(validate(s), ensure_ascii=False, indent=2))
