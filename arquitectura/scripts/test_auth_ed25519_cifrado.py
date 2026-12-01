#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_auth_ed25519_cifrado.py — hallazgo 19: la privada del validador queda CIFRADA en reposo.

Verifica que auth.db NO guarda la privada en claro (un leak de auth.db solo no expone la clave),
que el round-trip firma/verifica sigue funcionando, y que auth.db queda 0600. La independencia
total del quórum (firmar en TTY/otro UID) NO la cubre este test: es un follow-up declarado.
"""
import os
import sqlite3
import sys
import tempfile
import time

_TMP = tempfile.mkdtemp(prefix="hcma_auth_enc_")
os.environ["HCMA_DASH_AUTH_DB"] = os.path.join(_TMP, "auth.db")
os.environ["HCMA_DASH_VALIDATORS_KEY"] = os.path.join(_TMP, "validators.key")

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
DASH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard")
if DASH not in sys.path:
    sys.path.insert(0, DASH)

import auth  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def test_privada_cifrada_en_reposo():
    auth.init()
    auth.create_user("val", "password123", role="usuario")
    pub = auth.ensure_ed25519("val")
    check("pública de 64 hex", len(pub) == 64)

    # leer la columna directamente (como un atacante que lee auth.db)
    c = sqlite3.connect(os.environ["HCMA_DASH_AUTH_DB"])
    row = c.execute("SELECT ed25519_priv_pem FROM users WHERE username=?", ("val",)).fetchone()
    c.close()
    stored = row[0]
    check("privada cifrada (prefijo enc:v1:, no PEM en claro)",
          stored.startswith("enc:v1:") and "PRIVATE KEY" not in stored, stored[:40])
    check("privada NO expone 'BEGIN PRIVATE KEY'", "BEGIN PRIVATE KEY" not in stored)

    # round-trip: sign_voto descifra y firma; la firma verifica contra la pública
    import firmas_multifirma as FM
    from memoria_sqlite import HCMAMemoriaSQLite
    m = HCMAMemoriaSQLite(":memory:")
    m.write("k", 1, fuente="usuario", verified=True)
    m.proponer_revocacion("k", autor="admin", motivo="m")
    m.registrar_pubkey("val", pub, autor="admin")
    hp = m._revocacion_pendiente("k")["value"]["hash_propuesta"]
    ts_exp = int(time.time()) + 300
    firma = auth.sign_voto("val", "voto_revocacion", hp, ts_exp)
    check("round-trip firma con privada cifrada ok",
          FM.verificar_voto("voto_revocacion", hp, "val", ts_exp, firma, pub))
    m.close()

    mode = os.stat(os.environ["HCMA_DASH_AUTH_DB"]).st_mode & 0o777
    check("auth.db queda 0600", mode == 0o600, oct(mode))


if __name__ == "__main__":
    test_privada_cifrada_en_reposo()
    print("\nRESULTADO: %d FAIL" % len(FAIL))
    sys.exit(1 if FAIL else 0)
