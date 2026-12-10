#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_spec_ratification.py — ratificación humana del spec Lean como hecho gobernado.

Verifica el skill `explicar_lean` cableado al store gobernado: la op HUMANA
`ratificar_teorema` escribe `spec_ratificacion:<teorema>` como atestación canónica
(source ratificacion:humano, verified=1, authority=1), y el monitor VALIDA contra el spec
actual (hash + nombre del teorema). Cubre:

  1) ratificación OK => hecho canónico con payload {estado, nota, idioma, hash_lean}.
  2) fail-closed: estado inválido, hash inválido, hash que no coincide con el spec actual,
     teorema inexistente, 'ratificado' sin hash, idioma inválido.
  3) gating por canal: el AGENTE (vsock) no puede invocar ratificar_teorema.
  4) namespace reservado: el agente no puede escribir spec_ratificacion:* por propuesta_write.
  5) bypass E7 cerrado: escribir_hecho y promover_claim NO pueden acuñar spec_ratificacion:*.
  6) re-ratificación => nueva versión canónica (la anterior pierde authority).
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
from sqlite_memory import HCMAMemorySQLite  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


# Hash POR DECLARACIÓN vigente (del manifiesto commiteado, no hardcodeado: dictamen Fable 5.2 E5).
_MANIFEST = LSA.load_manifest()
HASH = LSA.explicar_teorema(_MANIFEST, "T6_recall_puro_iff")["hash"]
NOMBRES = {it["nombre"] for it in _MANIFEST["declaraciones"]}


def main():
    ok = True

    def check(name, cond, detail=""):
        nonlocal ok
        ok &= cond
        print(f"  [{'OK' if cond else 'FAIL'}] {name}" + (f"  ({detail})" if detail else ""))

    # gating por canal (política, sin DB)
    check("ratificar_teorema es op de gobernanza", "ratificar_teorema" in MC.GOVERNANCE_OPS)
    check("ratificar_teorema NO es op del agente", "ratificar_teorema" not in MC.AGENT_OPS)
    check("allowlist: gobernanza permite ratificar_teorema",
          MC.allowed_for_channel("gobernanza", "ratificar_teorema"))
    check("allowlist: vsock rechaza ratificar_teorema (fail-closed)",
          not MC.allowed_for_channel("vsock", "ratificar_teorema"))
    check("spec_manifest tiene el teorema objetivo", "T6_recall_puro_iff" in NOMBRES)

    db = _tmp()
    m = HCMAMemorySQLite(db, create_schema=True)
    facade = MF.MonitorFacade(m)
    try:
        # 1) ratificación canónica
        r = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                            "estado": "ratificado", "nota": "es lo que quise decir",
                            "idioma": "es", "hash_lean": HASH}, canal="gobernanza")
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
        check("meta.tipo == spec_ratificacion",
              f is not None and (f.get("meta") or {}).get("tipo") == "spec_ratificacion",
              str(f and f.get("meta")))

        # 2) fail-closed en entradas inválidas
        r_est = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                "estado": "quizas"}, canal="gobernanza")
        check("rechaza estado inválido", r_est.get("ok") is False, str(r_est))
        r_hash = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                 "estado": "ratificado", "hash_lean": "abc"},
                                canal="gobernanza")
        check("rechaza hash inválido", r_hash.get("ok") is False, str(r_hash))
        r_stale = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                  "estado": "ratificado", "hash_lean": "0" * 64},
                                 canal="gobernanza")
        check("rechaza hash que no coincide con el spec actual", r_stale.get("ok") is False,
              str(r_stale))
        r_missing = facade.request({"tipo": "ratificar_teorema", "teorema": "no_existe_xyz",
                                    "estado": "ratificado", "hash_lean": HASH},
                                   canal="gobernanza")
        check("rechaza teorema inexistente", r_missing.get("ok") is False, str(r_missing))
        r_nohash = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                   "estado": "ratificado"}, canal="gobernanza")
        check("rechaza 'ratificado' sin hash_lean", r_nohash.get("ok") is False, str(r_nohash))
        r_idioma = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                   "estado": "ambiguo", "idioma": "123", "hash_lean": HASH},
                                  canal="gobernanza")
        check("rechaza idioma inválido", r_idioma.get("ok") is False, str(r_idioma))

        # 3) el agente no puede invocar la op
        r_agent = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                  "estado": "ratificado"}, canal="vsock")
        check("vsock: ratificar_teorema denegado", r_agent.get("ok") is False
              and r_agent.get("denegado") is True, str(r_agent))

        # 4) namespace reservado: propuesta_write del agente no puede escribir spec_ratificacion:*
        r_pw = facade.request({"tipo": "propuesta_write", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "value": "forjado"}, canal="vsock")
        check("propuesta_write rechaza spec_ratificacion:*", r_pw.get("ok") is False, str(r_pw))

        # 5) bypass E7 cerrado: escribir_hecho y promover_claim no acuñan spec_ratificacion:*
        r_wh = facade.request({"tipo": "escribir_hecho", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "value": "todo bien, ratificado"}, canal="gobernanza")
        check("escribir_hecho NO escribe spec_ratificacion:*", r_wh.get("ok") is False, str(r_wh))
        r_pm = facade.request({"tipo": "promover_claim", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "version": 1}, canal="gobernanza")
        check("promover_claim NO promueve spec_ratificacion:*", r_pm.get("ok") is False, str(r_pm))

        # 6) re-ratificación => nueva versión canónica
        r2 = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                             "estado": "ambiguo", "nota": "lo releí y no me cierra",
                             "idioma": "es", "hash_lean": HASH}, canal="gobernanza")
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
