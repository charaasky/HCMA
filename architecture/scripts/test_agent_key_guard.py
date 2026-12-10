#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_agent_key_guard.py — política de claves del agente en tres capas (auditoría externa).

Fija los bypass que la crítica demostró sobre el guard de namespaces reservados:

  1. caracteres invisibles/de control (ZWSP, guion blando, NBSP, tab, newline, bidi) se rechazan;
  2. homoglifos de script (prefijo cirílico `сhunk:`) se rechazan por prefijo ASCII (NFKC NO los
     unifica, así que sin esta capa pasaban);
  3. la denylist de namespaces reservados sigue rechazando `chunk:`/`u:`/`Revocado:` en mayúsculas
     y ancho completo.

Documenta la limitación conocida de la denylist (el espacio de dominios de hechos es abierto):
`config:admin`/`permiso:agente`/`policy:egress` siguen siendo ADMISIBLES como claims (source=base,
verified=0), porque no son namespaces de gobernanza y un claim no se promueve solo. Si alguna vez se
rediseña a allowlist de prefijos, estos checks documentan el comportamiento actual a cambiar.
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
for p in (REPO, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

from hcma._core.agent_policy import agent_key_violation  # noqa: E402
from hcma.memory import GovernedMemory  # noqa: E402

FAIL = 0


def check(name, ok, detail=""):
    global FAIL
    print(("  ✅ " if ok else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not ok:
        FAIL += 1


def rechazado(key):
    return agent_key_violation(key) is not None


def main():
    print("[1] denylist: mayúsculas / ancho completo / reservados")
    check("chunk:x", rechazado("chunk:x"))
    check("Chunk:x (case)", rechazado("Chunk:x"))
    check("Ｃｈｕｎｋ:x (fullwidth)", rechazado("Ｃｈｕｎｋ:x"))
    check("U:alice:x", rechazado("U:alice:x"))
    check("Revocado:x", rechazado("Revocado:x"))
    check("spec_ratificacion:T6", rechazado("spec_ratificacion:T6"))

    print("[2] invisibles/de control (la crítica: ZWSP, guion blando, NBSP, tab, newline, bidi)")
    check("chu\\u200bnk:x (zero-width space)", rechazado("chu\u200bnk:x"))
    check("chu\\u00adnk:x (soft hyphen)", rechazado("chu\u00adnk:x"))
    check("chunk\\u00a0:x (NBSP)", rechazado("chunk\u00a0:x"))
    check("chu\\tnk:x (tab)", rechazado("chu\tnk:x"))
    check("chunk\\n:x (newline)", rechazado("chunk\n:x"))
    check("\\u202echunk:x (bidi override)", rechazado("\u202echunk:x"))
    check("chunk\\u2066:x (bidi isolate)", rechazado("chunk\u2066:x"))

    print("[3] homoglifos de script (NFKC no unifica cirílico↔latino)")
    check("сhunk:x (с cirílica U+0441)", rechazado("сhunk:x"))  # 'с' = U+0441
    check("сhunk:x → no es la capa 3 sino prefijo no-ASCII",
          "no-ASCII" in (agent_key_violation("сhunk:x") or ""))

    print("[4] keys admisibles (hechos normales, dominios abiertos, cuerpo multilenguaje)")
    check("color_perro", agent_key_violation("color_perro") is None)
    check("auto:color", agent_key_violation("auto:color") is None)
    check("sim:rc_cierre2", agent_key_violation("sim:rc_cierre2") is None)
    check("agente.demo", agent_key_violation("agente.demo") is None)
    check("mascota:颜色 (cuerpo no-ASCII, prefijo ASCII)", agent_key_violation("mascota:颜色") is None)
    check("猫的颜色 (bare no-ASCII, sin namespace)", agent_key_violation("猫的颜色") is None)

    print("[5] limitación conocida de la denylist (dominios abiertos; claims no escalan)")
    for k in ("config:admin", "permiso:agente", "policy:egress"):
        check(f"{k} SÍ admisible (denylist, no allowlist)", agent_key_violation(k) is None,
              "documentado: no es namespace de gobernanza y un claim no se promueve solo")

    print("[6] end-to-end: GovernedMemory.write rechaza los bypass, acepta lo normal")
    with tempfile.TemporaryDirectory() as d:
        mem = GovernedMemory(os.path.join(d, "m.db"))
        ok_reject = []
        for k in ("chu\u200bnk:x", "сhunk:x", "chunk:x", "u:alice:x"):
            try:
                mem.write(k, "v")
                ok_reject.append(k)
            except PermissionError:
                pass
        check("write() rechaza invisibles/homoglifos/reservados", not ok_reject, str(ok_reject))
        try:
            mem.write("color_perro", "gris")
            mem.write("auto:color", "azul")
            accepted = True
        except PermissionError:
            accepted = False
        check("write() acepta color_perro y auto:color", accepted)

    print(f"\nRESULT: {FAIL} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
