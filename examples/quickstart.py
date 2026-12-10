#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""HCMA 3-minute quickstart — governed memory in RESEARCH MODE (NO hardware isolation).

Runs end to end with zero KVM/systemd/nft/UIDs. Shows the data invariants that matter for AI
safety; the hardware containment (Firecracker + eBPF + default-deny) is NOT present here — that
is the only thing this mode drops.

Two views of the SAME store (audit: authority is DERIVED by the trusted plane, NEVER declared by
the writer):

- GovernedMemory — the AGENT's view. Its write() always lands as a claim (0/0); declaring
  source/verified/author is an escalation -> PermissionError.
- Operator       — the TRUSTED plane (host). Writes canonical facts and performs governance.

  1. write a canonical fact via Operator (authority DERIVED, never declared by the writer)
  2. the agent cannot invent authority (escalation is blocked; its write stays a 0/0 claim)
  3. version the fact (supersede: old fact loses authority, new one is canonical)
  4. governed deletion: with quorum=2 and only 1 vote, nothing is deleted
  5. a second DISTINCT validator reaches quorum => tombstone
  6. re-inserting the revoked fact is blocked (denylist, deny-by-(key, value exact))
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

from hcma import GovernedMemory, Operator  # noqa: E402
import multisignatures as FM   # noqa: E402  (Ed25519 per-validator, from architecture/scripts)


def p(t):
    print(f"\n{'=' * 64}\n{t}\n{'=' * 64}")


db = os.path.join(tempfile.mkdtemp(), "hcma.db")
mem = GovernedMemory(db, mode="research")   # vista del AGENTE
op = Operator(db, name="ingeniero")          # plano CONFIABLE (host)

# 1 ── write a canonical fact via Operator ────────────────────────────────────
p("1. Escribir un hecho canónico via Operator (authority DERIVADA, no declarada)")
v1 = op.write("color_perro", "gris")
c = mem.current("color_perro")
print(f"   version={v1}  value={c['value']!r}  verified={c['verified']}  authority={c['authority']}")

# 2 ── the agent cannot invent authority ──────────────────────────────────────
p("2. El agente intenta declarar autoridad => PermissionError; su write queda 0/0")
try:
    mem.write("color_perro", "verde", source="usuario", verified=True)
    print("   ⚠️  NO fue bloqueado (BUG)")
except PermissionError as e:
    print(f"   escalada bloqueada: {e}")
v_ag = mem.write("color_perro", "negro")   # claim base (0/0), no pisa el canónico
c = mem.current("color_perro")
print(f"   agent write -> version={v_ag} (claim, verified=0); el canónico sigue {c['value']!r} "
      f"authority={c['authority']}")

# 3 ── version the fact ───────────────────────────────────────────────────────
p("3. Versionar el hecho (supersede) via Operator")
v3 = op.write("color_perro", "marrón")
c = mem.current("color_perro")
print(f"   version={v3}  value={c['value']!r}  authority={c['authority']}  (v1 quedó demoted)")

# 4 ── governed deletion: without quorum, nothing is deleted ──────────────────
p("4. Borrado gobernado: quorum=2, solo 1 validador vota => NO se borra")
priv1, pub1 = FM.generate_key_pair()
priv2, pub2 = FM.generate_key_pair()
op.register_pubkey("alice", pub1, author="admin")   # bootstrap
op.register_pubkey("bob", pub2, author="admin")
op.set_revocation_quorum(2, author="admin")
op.propose_revocation("color_perro", author="admin", reason="dato malo")
hp = op._pending_revocation("color_perro")["value"]["hash_propuesta"]
ts = int(time.time()) + 60
sig1 = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "alice", ts, priv1)
r1 = op.vote_revocation("color_perro", author="alice", signature_hex=sig1, ts_exp=ts)
print(f"   voto de alice -> n_votos={r1['n_votos']}  ejecutada={r1['ejecutada']}  "
      f"aún vigente={mem.current('color_perro') is not None}")

# 5 ── quorum reaches => tombstone ────────────────────────────────────────────
p("5. Segundo validador DISTINTO => quorum 2 => tombstone")
sig2 = FM.sign_vote(FM.DOMAIN_VOTE_REVOCATION, hp, "bob", ts, priv2)
r2 = op.vote_revocation("color_perro", author="bob", signature_hex=sig2, ts_exp=ts)
print(f"   voto de bob -> n_votos={r2['n_votos']}  ejecutada={r2['ejecutada']}  "
      f"vigente={mem.current('color_perro') is not None}")

# 6 ── re-inserting the revoked fact is blocked ───────────────────────────────
p("6. Reinsertar el MISMO hecho revocado => bloqueado (denylist, deny-by-(key,value))")
try:
    op.write("color_perro", "marrón")
    print("   ⚠️  NO fue bloqueado (BUG)")
except ValueError as e:
    print(f"   rechazado (mismo valor): {e}")
# supersede: un valor NUEVO se permite (el derecho al olvido bloquea el conocimiento EXACTO, no la key)
op.write("color_perro", "otro")
print(f"   supersede (valor nuevo) permitido => {mem.current('color_perro')['value']!r}")

# 7 ── the hash-chain is tamper-evident ───────────────────────────────────────
p("7. La cadena de hashes es tamper-evident")
print("   verify() sano =>", op.verify()["ok"])
op._drop_appendonly_triggers()  # simular atacante con escritura
op.conn.execute("UPDATE facts_log SET hash='deadbeef' WHERE seq=1")
op.conn.commit()
r = op.verify()
print("   tras alterar un hash =>", [pr['tipo'] for pr in r['problemas']])

mem.close()
op.close()
print(f"\n✅ quickstart OK (research mode). db: {db}")
