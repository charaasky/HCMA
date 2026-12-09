#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_spec_ratification.py — ratificación humana del spec Lean como hecho gobernado.

Verifica el skill `explicar_lean` cableado al store gobernado: la op HUMANA
`ratificar_teorema` escribe `spec_ratificacion:<teorema>` como atestación canónica
(source promocion:humano, verified=1, authority=1), con estado, idioma y hash del spec.

Cubre:
  1) ratificación OK => hecho canónico con payload {estado, nota, idioma, hash_lean}.
  2) rechazo de estado inválido / hash inválido / teorema inválido (fail-closed).
  3) gating por canal: el AGENTE (vsock) no puede invocar ratificar_teorema.
  4) namespace reservado: el agente no puede escribir spec_ratificacion:* por propuesta_write.
  5) re-ratificación => nueva versión canónica (la anterior pierde authority).
"""
import os
import sys
import tempfile

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import monitor_facade as MF  # noqa: E402
import monitor_channels as MC  # noqa: E402
from sqlite_memory import HCMAMemorySQLite  # noqa: E402


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


HASH = "58f961f9e9e75e7d3d6b41386845f72973bf57032c41cccc6a40baa2bb5cc553"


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
        check("hecho canónico (verified=1, authority=1, fuente humana)",
              f is not None and f["verified"] == 1 and f["authority"] == 1
              and f["fuente"] == "promocion:humano",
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
        r_teo = facade.request({"tipo": "ratificar_teorema", "teorema": "a:b:c",
                                "estado": "ratificado"}, canal="gobernanza")
        check("rechaza teorema inválido (con ':')", r_teo.get("ok") is False, str(r_teo))

        # 3) el agente no puede invocar la op
        r_agent = facade.request({"tipo": "ratificar_teorema", "teorema": "T6_recall_puro_iff",
                                  "estado": "ratificado"}, canal="vsock")
        check("vsock: ratificar_teorema denegado", r_agent.get("ok") is False
              and r_agent.get("denegado") is True, str(r_agent))

        # 4) namespace reservado: propuesta_write del agente no puede escribir spec_ratificacion:*
        r_pw = facade.request({"tipo": "propuesta_write", "key": "spec_ratificacion:T6_recall_puro_iff",
                               "value": "forjado"}, canal="vsock")
        check("propuesta_write rechaza spec_ratificacion:*", r_pw.get("ok") is False, str(r_pw))

        # 5) re-ratificación => nueva versión canónica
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
