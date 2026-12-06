#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Regresión #114 — los votos de quórum usan compare-and-swap (write_cas): sin lost-update.

Antes `vote_revocation` / `vote_governed_action` / `vote_quorum_change` hacían un read-modify-write
no atómico (leer `votos`, sumar, `write`). Bajo votos concurrentes el segundo write podía pisar el
primero (voto perdido). Ahora el append del voto es CAS sobre la versión del hecho pendiente: si
otro validador avanzó la versión, el perdedor relee y re-aplica.
"""
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)
DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps")
if DEP not in sys.path and os.path.isdir(DEP):
    sys.path.insert(0, DEP)

from sqlite_memory import HCMAMemorySQLite  # noqa: E402
import multisignatures as FM  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  {detail}" if not cond else ""))
    if not cond:
        FAIL.append(name)
    return cond


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def _register(m, user):
    priv, pub = FM.generate_key_pair()
    m.register_pubkey(user, pub, author="admin")
    return priv


def main():
    # 1) write_cas devuelve None ante una versión stale (mecanismo del fix)
    m = HCMAMemorySQLite(_tmp())
    v1 = m.write_cas("k", "a", 0, source="usuario", verified=True)
    v2 = m.write_cas("k", "b", 0, source="usuario", verified=True)  # versión esperada ya avanzó
    check("write_cas rechaza versión stale (return None)", v1 == 1 and v2 is None,
          f"v1={v1} v2={v2}")
    m.close()

    # 2) voto concurrente no se pierde: un voto inyectado vía CAS se preserva al votar después
    m2 = HCMAMemorySQLite(_tmp())
    m2.write("doc", "v1", source="usuario", verified=True)
    priv_a = _register(m2, "alice")
    _register(m2, "bob")
    _register(m2, "dave")  # 3 validadores para que el quorum 3 sea alcanzable
    m2.set_revocation_quorum(3, author="admin")
    m2.propose_revocation("doc", author="admin", reason="m")

    pend = m2._pending_revocation("doc")
    value = dict(pend["value"])
    hp = value["hash_propuesta"]
    # simular un validador concurrente ("carol") que ya votó y avanzó la versión vía CAS
    votes = dict(value.get("votos") or {})
    votes["carol"] = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                      "firma": "firma_carol_fake",  # no se re-verifica en vote_revocation
                      "ts_exp": int(time.time()) + FM.EXPIRATION_VOTE_SEG,
                      "hash_propuesta": hp}
    new_value = dict(value)
    new_value["votos"] = votes
    m2.write_cas("revocacion_pendiente:doc", new_value, pend["version"],
                 unit="", source="usuario", verified=False, meta={"tipo": "revocacion_pendiente"})

    # alice vota con firma válida: debe releer y SUMAR su voto (no pisar el de carol)
    ts_exp = int(time.time()) + FM.EXPIRATION_VOTE_SEG
    sig = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "alice", ts_exp, priv_a)
    r = m2.vote_revocation("doc", author="alice", signature_hex=sig, ts_exp=ts_exp)
    votos = (m2._pending_revocation("doc") or {}).get("value", {}).get("votos", {})
    check("voto concurrente de carol preservado (sin lost-update)",
          r.get("n_votos") == 2 and "carol" in votos and "alice" in votos,
          f"r={r} votos={sorted(votos)}")
    m2.close()

    print("\nRESULTADO:", "OK" if not FAIL else f"{len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
