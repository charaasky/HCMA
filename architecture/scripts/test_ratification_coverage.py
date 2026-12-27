#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_ratification_coverage.py — el gate de presencia detecta falta y stale.

Verifica `ratification_coverage.check_coverage`: (1) sin ratificar → todo falta; (2) todas
ratificadas y vigentes → OK; (3) una con hash viejo → stale. Usa un store temporal (no el real).
"""
import json
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LSA  # noqa: E402
import ratification_coverage as RC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def main():
    manifest = LSA.load_manifest()
    mando = RC.mandatory(manifest)
    # 76 = 66 previas + 5 del Carril determinista (VerifierSource, verifiedByVerifier,
    # deriveVerifier, LineageValid, Vetoed) + 5 del Carril 2 (QuarantineVote, independenceWeight,
    # positiveClasses, vetoedClaim, consolidateQuarantine).
    check("set mandatorio = 76 con significado", len(mando) == 76, str(len(mando)))

    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    try:
        # 1) sin ratificar => todo falta
        r0 = RC.check_coverage(manifest, m)
        check("sin ratificar: gate FALLA (missing)",
              r0["ok"] is False and len(r0["missing"]) == len(mando),
              f"missing={len(r0['missing'])} total={r0['total']}")

        # 2) ratificar todas => OK
        for d in mando:
            m.ratify_spec(d["nombre"], "ratificado", hash_lean=d["hash"], idioma="es")
        r1 = RC.check_coverage(manifest, m)
        check("todas ratificadas y vigentes: gate OK",
              r1["ok"] is True, f"missing={r1['missing']} stale={r1['stale']}")

        # 3) una con hash viejo => stale
        d0 = mando[0]
        m.ratify_spec(d0["nombre"], "ratificado", hash_lean="0" * 64, idioma="es")
        r2 = RC.check_coverage(manifest, m)
        check("hash viejo: gate FALLA (stale)",
              r2["ok"] is False and d0["nombre"] in r2["stale"], str(r2["stale"][:3]))

        # 4) estado distinto de 'ratificado' => falta
        d1 = mando[1]
        m.ratify_spec(d1["nombre"], "ambiguo", hash_lean=mando[1]["hash"], idioma="es")
        r3 = RC.check_coverage(manifest, m)
        check("estado 'ambiguo' no satisface el gate (missing)",
              r3["ok"] is False and any(x.startswith(d1["nombre"]) for x in r3["missing"]))
    finally:
        m.close()
        os.remove(db)

    # 5) export + check-snapshot (2B): snapshot firmado re-verificable
    import multisignatures as FM
    import signature_scheme as SS
    db2 = _tmp()
    m2 = HCMAMemorySQLite(db2, create_schema=True)
    try:
        priv_pem, pub_hex = FM.generate_key_pair()
        esquema = SS.get()["name"]
        for d in mando:
            firma = FM.sign_ratification(d["nombre"], d["hash"], "ratificado", "es", "",
                                         "mauro", priv_pem)
            m2.ratify_spec(d["nombre"], "ratificado", hash_lean=d["hash"], idioma="es",
                           author="mauro", firma=firma, pub_hex=pub_hex, esquema=esquema)
        snap = os.path.join(tempfile.mkdtemp(), "HCMA.ratifications.json")
        RC.export_snapshot(m2, manifest, snap)
        with open(snap) as f:
            sdata = json.load(f)
        first = sdata["ratificaciones"][mando[0]["nombre"]]
        check("export: 76 ratificaciones con payload completo (firma + pub_hex + esquema)",
              len(sdata["ratificaciones"]) == 76 and first["firma"]
              and first["pub_hex"] == pub_hex and first["esquema"] == esquema,
              f"n={len(sdata['ratificaciones'])}")
        r_ok = RC.check_snapshot(snap, manifest, {pub_hex})
        check("check-snapshot con pubkey autorizada => OK", r_ok["ok"] is True, str(r_ok))
        _, other_pub = FM.generate_key_pair()
        r_bad = RC.check_snapshot(snap, manifest, {other_pub})
        check("check-snapshot con pubkey no autorizada => FALLA",
              r_bad["ok"] is False and len(r_bad["badsig"]) == 76, str(r_bad)[:120])
        r_empty = RC.check_snapshot(snap, manifest, set())
        check("check-snapshot sin pubkeys => fail-closed (badsig en todas)",
              r_empty["ok"] is False and len(r_empty["badsig"]) == 76, str(r_empty)[:120])
        r_info = RC.check_snapshot(snap, manifest, set(), verify_signature=False)
        check("check-snapshot --allow-unsigned => presencia+vigencia OK (informativo)",
              r_info["ok"] is True, str(r_info))
        with open(snap) as f:
            bad_scheme = json.load(f)
        bad_scheme["ratificaciones"][mando[0]["nombre"]]["esquema"] = "no-existe"
        snap3 = snap + ".badscheme"
        with open(snap3, "w") as f:
            json.dump(bad_scheme, f)
        r_sch = RC.check_snapshot(snap3, manifest, {pub_hex})
        check("esquema desconocido => FALLA (badsig)",
              r_sch["ok"] is False and any("esquema desconocido" in b for b in r_sch["badsig"]),
              str(r_sch["badsig"][:1]))
        with open(snap) as f:
            tampered = json.load(f)
        tampered["ratificaciones"][mando[0]["nombre"]]["hash_declaracion"] = "0" * 64
        snap2 = snap + ".tampered"
        with open(snap2, "w") as f:
            json.dump(tampered, f)
        r_tam = RC.check_snapshot(snap2, manifest, {pub_hex})
        check("snapshot editado a mano (hash viejo) => FALLA",
              r_tam["ok"] is False, str(r_tam))
    finally:
        m2.close()
        os.remove(db2)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
