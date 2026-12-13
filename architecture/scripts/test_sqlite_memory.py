#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests de HCMAMemorySQLite: semántica HCMA (versiones, linaje, stale) + FTS + durabilidad."""
import os, sys, tempfile, json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sqlite_memory import HCMAMemorySQLite, canonical_owner_id, MAX_FACT_BYTES


def _tmp():
    return os.path.join(tempfile.mkdtemp(), "hcma.db")


def test_basico_y_search():
    m = HCMAMemorySQLite(_tmp())
    v = m.write("color_perro", "gris", source="usuario", verified=True)
    assert v == 1, v
    assert m.current("color_perro")["value"] == "gris"
    # FTS: la memoria recuerda semánticamente
    res = m.search("de qué color es mi can")
    assert res and res[0]["key"] == "color_perro" and res[0]["value"] == "gris", res
    res2 = m.search("what color is my dog")
    assert res2 and res2[0]["value"] == "gris", res2
    m.close()
    print("  ✔ básico + búsqueda FTS")


def test_versioning_and_stale():
    m = HCMAMemorySQLite(_tmp())
    # input verificado
    m.write("in_masa_kg", 100.0, unit="kg", source="usuario", verified=True)
    f = m.current("in_masa_kg")
    # resultado derivado (calculadora) con linaje
    v2 = m.write("peso_N", 981.0, unit="N", source="calculadora", verified=True,
                 derived_from={"in_masa_kg": f["version"]})
    assert m.current("peso_N")["value"] == 981.0
    assert m.current("peso_N")["derived_from"] == {"in_masa_kg": f["version"]}
    # corregir el input → el derivado debe quedar stale y perder authority
    m.write("in_masa_kg", 120.0, unit="kg", source="usuario", verified=True)
    cur = m.current("peso_N")
    assert cur is None, f"peso_N debería haber perdido autoridad, cur={cur}"
    # el derivado viejo sigue existiendo pero stale
    cands = m.candidates("peso_N")
    assert cands and cands[0]["stale"] is True, cands
    m.close()
    print("  ✔ versionado + invalidación transitiva (stale)")


def test_noop_and_unique_authority():
    m = HCMAMemorySQLite(_tmp())
    v1 = m.write("x", 5, source="usuario", verified=True)
    v2 = m.write("x", 5, source="usuario", verified=True)  # no-op
    assert v1 == v2, (v1, v2)
    # solo una authority por key (el índice único parcial lo garantiza)
    n = m.conn.execute("SELECT COUNT(*) FROM facts WHERE key='x' AND authority=1").fetchone()[0]
    assert n == 1, n
    m.close()
    print("  ✔ no-op + autoridad única")


def test_durabilidad():
    path = _tmp()
    m = HCMAMemorySQLite(path)
    m.write("clave_durable", "valor", source="usuario", verified=True)
    m.close()
    # reabrir: el hecho debe persistir
    m2 = HCMAMemorySQLite(path)
    assert m2.current("clave_durable")["value"] == "valor"
    assert m2.search("clave durable")[0]["value"] == "valor"
    m2.close()
    print("  ✔ durabilidad (reabrir archivo)")


def test_migration_from_ram():
    try:
        from prototype import HCMAMemory
    except ImportError as e:
        # prototype.py importa `pint` (dependencia .deps que no viene en el repo). Saltamos con
        # gracia en checkout limpio en lugar de crashear la suite.
        print(f"  ⚠️  omitido (falta dependencia .deps): {e}")
        return
    ram = HCMAMemory()
    ram.write("color", 1, source="usuario", verified=True)
    f = ram.current("color")
    ram.write("peso", 2, source="calculadora", verified=True, derived_from={"color": f["version"]})
    sql = HCMAMemorySQLite(_tmp())
    sql.migrate_from_ram(ram)
    assert sql.current("color")["value"] == 1
    assert sql.current("peso")["value"] == 2
    assert sql.search("color")[0]["value"] == 1
    sql.close()
    print("  ✔ migración desde RAM")




def test_owner_id_without_collision():
    """(issue #121) 'bob ' (con espacio) NO debe colapsar al namespace privado de 'bob'."""
    assert canonical_owner_id("bob") == "bob"
    assert canonical_owner_id("bob ") != "bob"          # va a ~sha256, no colisiona
    assert canonical_owner_id("bob ") == canonical_owner_id("bob ")  # determinista
    assert canonical_owner_id("Bob") != "bob"            # mayúsculas => ~sha256
    for malo in ("", "   "):
        try:
            canonical_owner_id(malo)
            assert False, "dueño vacío no debería permitirse"
        except ValueError:
            pass
    print("  ✔ dueno_id no colisiona por strip (issue #121)")


def test_write_rejects_oversized_value():
    """(issue #122) write() rechaza un value que excede MAX_FACT_BYTES, sin importar el llamador."""
    m = HCMAMemorySQLite(_tmp())
    big = "x" * (MAX_FACT_BYTES + 16)
    try:
        m.write("grande", big, source="usuario", verified=True)
        assert False, "value gigante no debería escribirse"
    except ValueError as e:
        assert "exceeds" in str(e), e
    m.close()
    print("  ✔ write() rechaza value que excede MAX_FACT_BYTES (issue #122)")


def test_verify_nonce_huerfano():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    # A2: fila en nonces_consumidos SIN evento en facts_log = tampering (negaría una autorización legítima)
    m.conn.execute(
        "INSERT INTO nonces_consumidos(nonce, seq, ts, tool_id, hash_accion) VALUES(?,?,?,?,?)",
        ("spurious-nonce", 999, "2026-01-01T00:00:00Z", "x", "h"))
    m.conn.commit()
    diag = m.verify()
    tipos = {p["tipo"] for p in diag["problemas"]}
    assert "nonce_huerfano" in tipos, diag
    m.close()
    print("  ✔ verify detecta nonce huérfano (fila sin evento)")


def test_verify_nonce_consistente():
    m = HCMAMemorySQLite(_tmp())
    m.write("x", 1, source="usuario", verified=True)
    m.consume_nonce("n1", "t", "h")
    diag = m.verify()
    tipos = {p["tipo"] for p in diag["problemas"]}
    assert "nonce_sin_registro" not in tipos, diag
    assert "nonce_huerfano" not in tipos, diag
    m.close()
    print("  ✔ verify no marca un nonce consistente (evento + fila)")

if __name__ == "__main__":
    test_basico_y_search()
    test_versioning_and_stale()
    test_noop_and_unique_authority()
    test_durabilidad()
    test_migration_from_ram()
    test_verify_nonce_huerfano()
    test_verify_nonce_consistente()
    test_owner_id_without_collision()
    test_write_rejects_oversized_value()
    print("\nTODOS LOS TESTS PASARON")
