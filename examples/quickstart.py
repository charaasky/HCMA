#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HCMA 3-minute quickstart — governed memory in RESEARCH MODE (NO hardware isolation).

Runs end to end with zero KVM/systemd/nft/UIDs. Shows the data invariants that matter for AI
safety; the hardware containment (Firecracker + eBPF + default-deny) is NOT present here — that
is the only thing this mode drops.

  1. write a canonical fact (authority is DERIVED, never declared by the writer)
  2. the agent cannot invent authority (its write stays a claim; the canonical fact is intact)
  3. version the fact (supersede: old fact loses authority, new one is canonical)
  4. governed deletion: with quorum=2 and only 1 vote, nothing is deleted
  5. a second DISTINCT validator reaches quorum => tombstone
  6. re-inserting the revoked fact is blocked (denylist)
  7. the hash-chain is tamper-evident

Usage:  python3 examples/quickstart.py
"""
import os
import sys
import tempfile
import time

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
sys.path.insert(0, os.path.join(REPO, "architecture", "scripts"))

from hcma import GovernedMemory  # noqa: E402
import multisignatures as FM   # noqa: E402  (Ed25519 per-validator, from architecture/scripts)


def p(t):
    print(f"\n{'=' * 64}\n{t}\n{'=' * 64}")


db = os.path.join(tempfile.mkdtemp(), "hcma.db")
mem = GovernedMemory(db, mode="research")

# 1 ── write a canonical fact ────────────────────────────────────────────────
p("1. Escribir un hecho canónico (authority DERIVADA, no declarada)")
v1 = mem.write("color_perro", "gris", source="usuario", verified=True)
c = mem.current("color_perro")
print(f"   version={v1}  value={c['value']!r}  verified={c['verified']}  authority={c['authority']}")

# 2 ── the agent cannot invent authority ─────────────────────────────────────
p("2. El agente intenta reescribir / inventar autoridad (source no confiable)")
v_ag = mem.write("color_perro", "negro", source="base", verified=True)
c = mem.current("color_perro")
print(f"   agent write -> version={v_ag} (claim, verified=0); el canónico sigue {c['value']!r} "
      f"authority={c['authority']}")

# 3 ── version the fact ──────────────────────────────────────────────────────
p("3. Versionar el hecho (supersede)")
v3 = mem.write("color_perro", "marrón", source="usuario", verified=True)
c = mem.current("color_perro")
print(f"   version={v3}  value={c['value']!r}  authority={c['authority']}  (v1 quedó demoted)")

# 4 ── governed deletion: without quorum, nothing is deleted ─────────────────
p("4. Borrado gobernado: quorum=2, solo 1 validador vota => NO se borra")
priv1, pub1 = FM.generate_key_pair()
priv2, pub2 = FM.generate_key_pair()
mem.register_pubkey("alice", pub1, author="admin")   # bootstrap
mem.register_pubkey("bob", pub2, author="admin")
mem.set_revocation_quorum(2, author="admin")
mem.propose_revocation("color_perro", author="admin", reason="dato malo")
hp = mem._pending_revocation("color_perro")["value"]["hash_propuesta"]
ts = int(time.time()) + 60
sig1 = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "alice", ts, priv1)
r1 = mem.vote_revocation("color_perro", author="alice", signature_hex=sig1, ts_exp=ts)
print(f"   voto de alice -> n_votos={r1['n_votos']}  ejecutada={r1['ejecutada']}  "
      f"aún vigente={mem.current('color_perro') is not None}")

# 5 ── quorum reaches => tombstone ───────────────────────────────────────────
p("5. Segundo validador DISTINTO => quorum 2 => tombstone")
sig2 = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "bob", ts, priv2)
r2 = mem.vote_revocation("color_perro", author="bob", signature_hex=sig2, ts_exp=ts)
print(f"   voto de bob -> n_votos={r2['n_votos']}  ejecutada={r2['ejecutada']}  "
      f"vigente={mem.current('color_perro') is not None}")

# 6 ── re-inserting the revoked fact is blocked ──────────────────────────────
p("6. Reinsertar el MISMO hecho revocado => bloqueado (denylist, deny-by-(key,value))")
try:
    mem.write("color_perro", "marrón", source="usuario", verified=True)
    print("   ⚠️  NO fue bloqueado (BUG)")
except ValueError as e:
    print(f"   rechazado (mismo valor): {e}")
# supersede: un valor NUEVO se permite (el derecho al olvido bloquea el conocimiento EXACTO, no la key)
mem.write("color_perro", "otro", source="usuario", verified=True)
print(f"   supersede (valor nuevo) permitido => {mem.current('color_perro')['value']!r}")

# 7 ── the hash-chain is tamper-evident ──────────────────────────────────────
p("7. La cadena de hashes es tamper-evident")
print("   verify() sano =>", mem.verify()["ok"])
mem._drop_appendonly_triggers()  # simular atacante con escritura
mem.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
mem.conn.commit()
r = mem.verify()
print("   tras alterar un hash =>", [p['tipo'] for p in r['problemas']])

mem.close()
print(f"\n✅ quickstart OK (research mode). db: {db}")
