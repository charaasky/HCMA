#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_signed_manifest.py — test del manifiesto firmado (firma cubre TODO el contenido).

P0 de Fable (fable_revision_integral): la firma debe cubrir spec+grafo+mecanismos+bom, no solo
el grafo. Invariantes:
  [1] firma válida sobre el manifiesto completo -> recorre escalones (hasta nivel_max).
  [2] editar el BOM (que el humano firmó) invalida la firma -> degrada.
  [3] nivel_max limita el grado (si solo autoriza 'conectado', no sube a funcional/realizable).
  [4] firma inválida/ausente -> derivado_bajo_supuesto (con grafo) o formula_suelta.
"""
import os
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import signed_manifest as MT  # noqa: E402
import general_grade as GG  # noqa: E402

import asymmetric_signature as FA  # noqa: E402
_PRIV = FA.install_test_key()

PASS = 0
FAIL = 0


def check(name, cond, detail=""):
    global PASS, FAIL
    if cond:
        PASS += 1
        print(f"  ✅ {name}")
    else:
        FAIL += 1
        print(f"  ❌ {name}  {detail}")
    return cond


def _graph():
    return {
        "bloques": [
            {"id": "bat", "tipo": "fuente", "puertos": [{"id": "p", "dominio": "potencia"}, {"id": "n", "dominio": "tierra"}]},
            {"id": "reg", "tipo": "reg", "puertos": [{"id": "in", "dominio": "potencia"}, {"id": "gnd", "dominio": "tierra"}]},
        ],
        "nets": [
            {"id": "v", "conexiones": [{"bloque": "bat", "puerto": "p"}, {"bloque": "reg", "puerto": "in"}]},
            {"id": "g", "conexiones": [{"bloque": "bat", "puerto": "n"}, {"bloque": "reg", "puerto": "gnd"}]},
        ],
        "bindings": [],
    }


_MODELS = {"reg": {"funcion": "regula", "clase_modelo": "lineal"}}
_PUNTOS = {"reg": {"tension": 9.0}}
_BOM = {"reg": {"part_no": "x", "ratings": {"tension": 20.0}}}


print("[1] manifiesto firmado completo -> recorre hasta realizable")
man = MT.build_manifest("dom", "pedido", {"formulas": ["x"]}, graph=_graph(),
                              mecanismos=_MODELS, bom=_BOM,
                              operating_points=_PUNTOS, nivel_max="realizable")
signature = MT.sign_manifest(man, private_key_bytes=_PRIV)
r = GG.general_manifest_grade(man, signature)
check("1a. realizable", r["grado"] == "realizable", r["grado"])

print("\n[2] editar el BOM tras firmar invalida -> degrada")
man_edit = MT.build_manifest("dom", "pedido", {"formulas": ["x"]}, graph=_graph(),
                                   mecanismos=_MODELS, bom={"reg": {"part_no": "y", "ratings": {"tension": 5.0}}},
                                   operating_points=_PUNTOS, nivel_max="realizable")
r2 = GG.general_manifest_grade(man_edit, signature)
check("2a. firma inválida tras editar BOM", not MT.verify_manifest(man_edit, signature))
check("2b. degrada a derivado_bajo_supuesto o formula_suelta",
      r2["grado"] in ("derivado_bajo_supuesto", "formula_suelta"), r2["grado"])

print("\n[3] nivel_max limita el grado")
man_conectado = MT.build_manifest("dom", "pedido", {"formulas": ["x"]}, graph=_graph(),
                                        mecanismos=_MODELS, bom=_BOM,
                                        operating_points=_PUNTOS, nivel_max="conectado")
signature_c = MT.sign_manifest(man_conectado, private_key_bytes=_PRIV)
r3 = GG.general_manifest_grade(man_conectado, signature_c)
check("3a. nivel_max 'conectado' -> conectado (no sube)", r3["grado"] == "conectado", r3["grado"])

print("\n[4] firma inválida -> degrada")
man_without = MT.build_manifest("dom", "pedido", {"formulas": ["x"]}, graph=_graph(), nivel_max="conectado")
r4 = GG.general_manifest_grade(man_without, "0" * 64)
check("4a. derivado_bajo_supuesto (grafo válido)", r4["grado"] == "derivado_bajo_supuesto", r4["grado"])

print("\n[5] ANTI-ROLLBACK: un manifiesto VIEJO (versión menor) no desplaza al vigente")
from sqlite_memory import HCMAMemorySQLite  # noqa: E402
m = HCMAMemorySQLite(":memory:")
# instalar versión 2
man_v2 = MT.build_manifest("dom2", "p", {"f": ["x"]}, graph=_graph(),
                                  nivel_max="conectado", version=2)
fr_v2 = MT.sign_manifest(man_v2, private_key_bytes=_PRIV)
ok2, reason2, _ = MT.install_manifest(m, man_v2, fr_v2)
check("5a. instalar version 2 => ok", ok2 is True, reason2)
# intentar re-instalar un manifiesto VIEJO (version 1), firmado y más permisivo
old_manifest = MT.build_manifest("dom2", "p", {"f": ["x"]}, graph=_graph(),
                                    mecanismos=_MODELS, bom=_BOM,
                                    operating_points=_PUNTOS, nivel_max="realizable", version=1)
old_signature = MT.sign_manifest(old_manifest, private_key_bytes=_PRIV)
old_ok, reason_old, _ = MT.install_manifest(m, old_manifest, old_signature)
check("5b. re-instalar version 1 (más permisivo) => RECHazado (rollback)",
      old_ok is False and "rollback" in reason_old.lower(), reason_old)
# instalar una versión MAYOR sí pasa
man_v3 = MT.build_manifest("dom2", "p", {"f": ["x"]}, graph=_graph(),
                                  nivel_max="conectado", version=3)
fr_v3 = MT.sign_manifest(man_v3, private_key_bytes=_PRIV)
ok3, reason3, _ = MT.install_manifest(m, man_v3, fr_v3)
check("5c. instalar version 3 (> vigente) => ok", ok3 is True, reason3)

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
