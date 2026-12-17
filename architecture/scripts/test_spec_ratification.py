#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_spec_ratification.py — ratificación humana del spec Lean como hecho gobernado y FIRMADO.

Verifica el skill `explicar_lean` cableado al store gobernado: la op HUMANA
`ratificar_teorema` escribe `spec_ratificacion:<teorema>` como atestación canónica
(source ratificacion:humano, verified=1, authority=1) y la valida contra el manifiesto por
declaración + una FIRMA del esquema activo de un validador registrado. Cubre:

  1) ratificación OK (firmada) => hecho canónico con payload {estado, nota, idioma, hash_lean}.
  2) fail-closed: estado inválido, hash inválido, hash que no coincide, teorema inexistente,
     'ratificado' sin hash, idioma inválido.
  3) firma: inválida rechazada, autor no registrado rechazado, sin firma rechazada.
  4) gating por canal: el AGENTE (vsock) no puede invocar ratificar_teorema.
  5) namespace reservado: propuesta_write rechaza spec_ratificacion:*.
  6) bypass E7 cerrado: escribir_hecho y promover_claim no acuñan spec_ratificacion:*.
  7) re-ratificación => nueva versión canónica (la anterior pierde authority).
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_facade as MF  # noqa: E402
import monitor_channels as MC  # noqa: E402
import lean_spec_audit as LSA  # noqa: E402
import multisignatures as FM  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


_MANIFEST = LSA.load_manifest()
HASH = LSA.explain_theorem(_MANIFEST, "T6_recall_puro_iff")["hash"]
NAMES = {it["nombre"] for it in _MANIFEST["declaraciones"]}
TEST_AUTHOR = "mauro"
_PRIV_PEM, _PUB_HEX = FM.generate_key_pair()


def _signature(theorem, state, hash_lean, language="es", note="", test_author=TEST_AUTHOR):
    return FM.sign_ratification(theorem, hash_lean, state, language, note, test_author, _PRIV_PEM)


def _op(theorem, state, hash_lean=HASH, language="es", note="", test_author=TEST_AUTHOR, signature=None):
    if signature is None:
        signature = _signature(theorem, state, hash_lean, language, note, test_author)
    return {"tipo": "ratificar_teorema", "teorema": theorem, "estado": state,
            "hash_lean": hash_lean, "idioma": language, "nota": note,
            "autor": test_author, "firma": signature}


def main():
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    check("legacy ratification API aliases",
          FM.message_ratificacion is FM.message_ratification
          and FM.sign_ratificacion is FM.sign_ratification
          and FM.verify_ratificacion is FM.verify_ratification)

    legacy = {"teorema": "T6_recall_puro_iff", "hash_declaracion": HASH,
              "estado": "ratificado", "idioma": "es", "nota": "", "autor": TEST_AUTHOR}
    modern = {"theorem": legacy["teorema"], "declaration_hash": HASH,
              "state": "ratificado", "language": "es", "note": "", "author": TEST_AUTHOR}
    check("ratification keyword compatibility",
          FM.message_ratificacion(**legacy) == FM.message_ratification(**modern))
    sig = FM.sign_ratificacion(**legacy, priv_pem=_PRIV_PEM)
    check("legacy signature verifies with modern keywords",
          FM.verify_ratification(**modern, signature_hex=sig, pub_hex=_PUB_HEX))
    try:
        FM.message_ratification(**legacy, state="ratificado")
    except TypeError:
        check("duplicate legacy and modern keyword rejected", True)
    else:
        check("duplicate legacy and modern keyword rejected", False)

    # gating por canal (política, sin DB)
    check("ratificar_teorema es op de gobernanza", "ratificar_teorema" in MC.GOVERNANCE_OPS)
    check("ratificar_teorema NO es op del agente", "ratificar_teorema" not in MC.AGENT_OPS)
    check("allowlist: gobernanza permite ratificar_teorema",
          MC.allowed_for_channel("gobernanza", "ratificar_teorema"))
    check("allowlist: vsock rechaza ratificar_teorema (fail-closed)",
          not MC.allowed_for_channel("vsock", "ratificar_teorema"))
    check("T6 en el manifiesto", "T6_recall_puro_iff" in NAMES)
    check("firma válida con la propia pubkey",
          FM.verify_ratification("T6_recall_puro_iff", HASH, "ratificado", "es", "", TEST_AUTHOR,
                                 _signature("T6_recall_puro_iff", "ratificado", HASH), _PUB_HEX))

    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    m.register_pubkey(TEST_AUTHOR, _PUB_HEX, author="admin")
    facade = MF.MonitorFacade(m)
    try:
        # 1) ratificación canónica firmada
        r = facade.request(_op("T6_recall_puro_iff", "ratificado", note="es lo que quise decir"),
                           canal="gobernanza")
        check("ratificar_teorema OK", r.get("ok") is True, str(r))
        f = m.current("spec_ratificacion:T6_recall_puro_iff")
        check("hecho canónico (verified=1, authority=1, fuente dedicada)",
              f is not None and f["verified"] == 1 and f["authority"] == 1
              and f["fuente"] == "ratificacion:humano",
              f"{f and {k: f[k] for k in ('verified','authority','fuente')}}")
        val = f["value"] if f else {}
        check("payload conserva estado/idioma/hash",
              val.get("estado") == "ratificado" and val.get("idioma") == "es"
              and val.get("hash_lean") == HASH and val.get("nota") == "es lo que quise decir",
              str(val))

        # 2) fail-closed en entradas inválidas
        r_est = facade.request(_op("T6_recall_puro_iff", "quizas"), canal="gobernanza")
        check("rechaza estado inválido", r_est.get("ok") is False, str(r_est))
        r_hash = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                 "estado": "ratificado", "hash_lean": "abc",
                                 "autor": TEST_AUTHOR, "firma": "0" * 128}, canal="gobernanza")
        check("rechaza hash inválido", r_hash.get("ok") is False, str(r_hash))
        r_stale = facade.request(_op("T6_recall_puro_iff", "ratificado", hash_lean="0" * 64),
                                 canal="gobernanza")
        check("rechaza hash que no coincide con el spec actual", r_stale.get("ok") is False,
              str(r_stale))
        r_missing = facade.request(_op("no_existe_xyz", "ratificado"), canal="gobernanza")
        check("rechaza teorema inexistente", r_missing.get("ok") is False, str(r_missing))
        r_nohash = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                   "estado": "ratificado", "autor": TEST_AUTHOR, "firma": "0" * 128},
                                  canal="gobernanza")
        check("rechaza 'ratificado' sin hash_lean", r_nohash.get("ok") is False, str(r_nohash))
        r_idioma = facade.request(_op("T6_recall_puro_iff", "ambiguo", language="123"),
                                  canal="gobernanza")
        check("rechaza idioma inválido", r_idioma.get("ok") is False, str(r_idioma))

        # 3) firma
        r_badfirma = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                     "estado": "ratificado", "hash_lean": HASH, "idioma": "es",
                                     "nota": "", "autor": TEST_AUTHOR, "firma": "0" * 128},
                                    canal="gobernanza")
        check("rechaza firma inválida", r_badfirma.get("ok") is False
              and "firma" in r_badfirma.get("detalle", ""), str(r_badfirma))
        r_noauth = facade.request(_op("T6_recall_puro_iff", "ratificado", test_author="noexiste"),
                                  canal="gobernanza")
        check("rechaza autor no registrado", r_noauth.get("ok") is False
              and "validador" in r_noauth.get("detalle", ""), str(r_noauth))
        r_nofirma = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                    "estado": "ratificado", "hash_lean": HASH, "autor": TEST_AUTHOR},
                                   canal="gobernanza")
        check("rechaza sin firma", r_nofirma.get("ok") is False, str(r_nofirma))

        # 4) el agente no puede invocar la op
        r_agent = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                  "estado": "ratificado"}, canal="vsock")
        check("vsock: ratificar_teorema denegado", r_agent.get("ok") is False
              and r_agent.get("denegado") is True, str(r_agent))

        # 5) namespace reservado
        r_pw = facade.request({"tipo": "propuesta_write", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "value": "forjado"}, canal="vsock")
        check("propuesta_write rechaza spec_ratificacion:*", r_pw.get("ok") is False, str(r_pw))

        # 6) bypass E7 cerrado
        r_wh = facade.request({"tipo": "escribir_hecho", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "value": "todo bien, ratificado"}, canal="gobernanza")
        check("escribir_hecho NO escribe spec_ratificacion:*", r_wh.get("ok") is False, str(r_wh))
        r_pm = facade.request({"tipo": "promover_claim", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "version": 1}, canal="gobernanza")
        check("promover_claim NO promueve spec_ratificacion:*", r_pm.get("ok") is False, str(r_pm))

        # 7) re-ratificación => nueva versión canónica
        r2 = facade.request(_op("T6_recall_puro_iff", "ambiguo", note="lo releí y no me cierra"),
                            canal="gobernanza")
        f2 = m.current("spec_ratificacion:T6_recall_puro_iff")
        check("re-ratificación crea versión nueva y gana",
              r2.get("ok") is True and f2 is not None
              and f2["version"] != f["version"] and f2["value"]["estado"] == "ambiguo",
              f"v_old={f and f['version']} v_new={f2 and f2['version']}")
        check("la versión anterior pierde authority",
              m.get_version("spec_ratificacion:T6_recall_puro_iff", f["version"])["authority"] == 0)
    finally:
        m.close()
        os.remove(db)

    print("\nRESULT:", "✔ spec_ratification OK" if ok else "✘ there are failures")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
