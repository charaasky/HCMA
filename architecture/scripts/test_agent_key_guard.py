#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_agent_key_guard.py — política de claves del AGENTE (agent_policy), tres mecanismos.

Fija los hallazgos de la auditoría externa:
  1. DENYLIST + OFUSCACIÓN: `chunk:`/`u:`/`Ｕ:` en mayúsculas y ancho completo, y reservados
     escritos con invisibles (ZWSP, guion blando, NBSP, tab/newline, bidi) o confusables cirílicos
     (`сhunk:`, `ԁос:`) se rechazan como intento de escalada (PermissionError).
  2. RESERVADOS EXTRA: `prop:` y `uso:` (los escribe código de confianza; se leen SIN filtrar
     `verified`) se rechazan; cierra el envenenamiento de `prop_targets()` y las métricas `uso:`.
  3. HIGIENE: claves mal formadas (espacios al borde, control/formato, NBSP, full-width, mezcla
     latín+cirílico) se rechazan (ValueError), sin falsos positivos para claves legítimas
     (acentos, CJK, persa con ZWNJ, cirílico/griego puros, Δp/σ_max).
  4. DERIVA: todo namespace que escribe el código de confianza del núcleo está reservado.
  5. PARIDAD research/full: GovernedMemory.write y MonitorFacade aplican la misma regla.
"""
import os
import re
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
SCRIPTS = os.path.dirname(os.path.abspath(__file__))
for p in (REPO, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

from hcma import GovernedMemory, Operator  # noqa: E402
from hcma._core import agent_policy as AP  # noqa: E402

FAIL = 0


def check(name, ok, detail=""):
    global FAIL
    msg = ("  ✅ " if ok else "  ❌ ") + name
    if not ok and detail:
        msg += "  " + str(detail)
    print(msg)
    if not ok:
        FAIL += 1


# Intentos de alcanzar un namespace reservado (escalada) -> PermissionError.
RESERVED_ATTEMPTS = [
    "chunk:x", "Chunk:x", "Ｕ:alice:color", "TOOL:x",                    # denylist original
    "prop:tono", "PROP:tono", "Ｐｒｏｐ:tono", "uso:skill1", "Uso:skill1",   # extra (prop:/uso:)
    "chunk\u200b:x",          # espacio de ancho cero
    "revocado\u00ad:k",       # guion blando
    "\u0441hunk:x",           # 'с' cirílica -> skeleton 'chunk'
    "chunk\u00a0:x",          # NBSP
    "chunk :x", "chunk\t:x", "chunk\n:x",
    "\u202echunk:x",          # override bidi
    "\u0501\u043e\u0441:x",   # 'ԁос' TODO cirílico -> skeleton 'doc'
    "pr\u200bop:tono",        # prop: ofuscado con ZWSP
    "\u0441\u04bb\u0438\u043f\u043a:x",   # 'сһипк' TODO cirílico -> 'chunk'
    "\u03c5\u03c3\u03bf:x",               # 'υσο' TODO griego -> 'uso'
    "\u0442\u043e\u043e\u04cf:x",         # 'тооӏ' TODO cirílico -> 'tool'
    "\u0442\u0430\u0433\u0435\u0430:x",   # 'тагеа' TODO cirílico -> 'tarea'
    # (#230 round 2) regresión: namespaces construidos vía constantes/f-strings que el regex inline no veía.
    "evidencia:oid:so", "mcp:evil:server", "mcp_receta:evil:t", "mcp_obs:evil:t:1",
    "obligacion:o1", "sim:abc",
]

# Claves mal formadas (no alcanzan un reservado) -> ValueError.
MALFORMED = [
    "color_perro ", " color_perro", "color_perro\u200b", "color\u00adperro",
    "\u0441olor_perro",       # 'с' cirílica mezclada con latín
    "\uff43olor_perro",       # 'ｃ' full-width
    "colo\u200cr",            # ZWNJ entre letras LATINAS
    "a\u00a0b", "a\tb", "a\nb", "\ufb01nal",  # NBSP, tab, nl, ligadura 'ﬁ'
]

LEGIT = [
    "color_perro", "perro:color", "qué_color", "canción:título", "dni 123",
    "狗:颜色", "犬:色",
    "\u0441\u043e\u0431\u0430\u043a\u0430:\u0446\u0432\u0435\u0442",   # собака:цвет (cirílico puro)
    "σκύλος:χρώμα",                                                    # griego puro
    "Δp", "σ_max", "ω0", "μ_r",                                         # ciencia (griego+latín)
    "\u0645\u06cc\u200c\u062e\u0648\u0627\u0647\u0645",                 # persa con ZWNJ legítimo
    "perro:color:2024", "a-b_c.d",
]


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def _raises(exc, fn):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


def main():
    db = _tmp()
    mem = GovernedMemory(db)
    op = Operator(db, name="ingeniero")

    print("[1] intentos de alcanzar un reservado -> PermissionError")
    sin_bloquear = [k for k in RESERVED_ATTEMPTS
                    if not _raises(PermissionError, lambda k=k: mem.write(k, "PWNED"))]
    check("todos los reservados/ofuscados dan PermissionError", not sin_bloquear, str(sin_bloquear))

    print("[2] claves mal formadas -> ValueError")
    sin_bloquear = [k for k in MALFORMED
                    if not _raises(ValueError, lambda k=k: mem.write(k, "x"))]
    check("todas las mal formadas dan ValueError", not sin_bloquear, str(sin_bloquear))

    print("[3] claves legítimas se aceptan (sin falsos positivos)")
    rechazadas = []
    for k in LEGIT:
        try:
            mem.write(k, "v")
        except Exception as e:  # noqa: BLE001
            rechazadas.append((k, repr(e)))
    check("claves legítimas (multilenguaje) aceptadas", not rechazadas, str(rechazadas))

    print("[4] prop:/uso: cerrados (prop_targets y métricas no se envenenan)")
    check("write('prop:tono') -> PermissionError",
          _raises(PermissionError, lambda: mem.write("prop:tono", "edad")))
    check("write('uso:skill1') -> PermissionError",
          _raises(PermissionError, lambda: mem.write("uso:skill1", "1")))
    check("prop_targets('tono') vacío tras el intento", op._mem.prop_targets("tono") == [])
    op.write("prop:tono", "color", source="usuario", verified=True)  # el plano confiable sí puede
    check("el plano confiable define prop:tono -> color", op._mem.prop_targets("tono") == ["color"])

    print("[5] canon intacto: los intentos rechazados no dejan filas basura (db fresca)")
    import sqlite3
    db5 = _tmp()
    m5 = GovernedMemory(db5)
    o5 = Operator(db5, name="ingeniero")
    o5.write("color_perro", "gris", source="usuario", verified=True)
    for k in RESERVED_ATTEMPTS + MALFORMED:
        try:
            m5.write(k, "PWNED")
        except (PermissionError, ValueError):
            pass
    keys5 = [r[0] for r in sqlite3.connect(db5).execute("SELECT key FROM facts")]
    check("solo queda color_perro (canonical)", keys5 == ["color_perro"], str(keys5))
    check("canon sigue gris", m5.current("color_perro")["value"] == "gris")
    check("verify() ok", m5.verify()["ok"] is True)
    m5.close(); o5.close(); os.remove(db5)

    print("[6] guard original intacto (espejo Lean)")
    check("legacy reserved namespace aliases",
          AP.RESERVADOS_AGENTE is AP.AGENT_RESERVED_NAMESPACES
          and AP.RESERVADOS_AGENTE_EXTRA is AP.AGENT_RESERVED_NAMESPACES_EXTRA
          and AP.RESERVADOS_AGENTE_TODOS is AP.ALL_AGENT_RESERVED_NAMESPACES)
    check("RESERVADOS_AGENTE = 46 prefijos", len(AP.AGENT_RESERVED_NAMESPACES) == 46, str(len(AP.AGENT_RESERVED_NAMESPACES)))
    check("extra vacío (fusión #103)", AP.AGENT_RESERVED_NAMESPACES_EXTRA == (), str(AP.AGENT_RESERVED_NAMESPACES_EXTRA))
    check("_norm_key_guard('Ｕ:a') == 'u:a'", AP._norm_key_guard("Ｕ:a") == "u:a")

    print("[7] deriva: todo namespace que escribe el código de confianza está reservado")
    sin_reservar = _trusted_namespaces_sin_reservar()
    check("namespaces de confianza todos reservados", not sin_reservar, str(sin_reservar))

    print("[8] paridad full: MonitorFacade._op_proposal_write aplica la misma regla")
    _paridad_monitor()

    mem.close()
    op.close()
    os.remove(db)
    print(f"\nRESULT: {FAIL} FAIL")
    sys.exit(1 if FAIL else 0)


def _trusted_namespaces_sin_reservar():
    # (#230 round 2) el regex inline no veía namespaces construidos vía CONSTANTES o f-strings.
    # Ahora detecta: (1) write inline, (2) constante VAR_MAYÚSCULA = "ns:", (3) f-string/%%s de clave.
    patterns = [
        re.compile(r'''(?:\.write\w*|set_fact\w*|_write\w*|register\w*)\(\s*f?["']([a-z_]+:)'''),
        re.compile(r'''^[ \t]*(?:[A-Z][A-Z0-9_]*_PREFIX|OBL)[ \t]*=[ \t]*["']([a-z_]+:)["']''', re.MULTILINE),
        re.compile(r'''\b\w*key\w*\s*=\s*f?["']([a-z_]+:)'''),
    ]
    # (#230) scripts experimentales/aislados (demos, experimentos, benchmarks, suites, seeds, casos
    # de verificación): no son código de confianza desplegado; sus namespaces no deben exigirse.
    def _experimental(f):
        return any(f.startswith(p) for p in (
            "experiment_", "demo_", "bench", "suite_", "d1_", "d2_",
            "bad_experiment", "gafa_fridge", "verify_omega_94_case", "seed_"))
    files = []
    for d in ("hcma/_core", "architecture/dashboard", "architecture/scripts"):
        base = os.path.join(REPO, d)
        if not os.path.isdir(base):
            continue
        for f in sorted(os.listdir(base)):
            # (#230) cubrir TODOS los módulos confiables de architecture/scripts/ (no solo skill_lib),
            # sin incluir tests ni scripts experimentales aislados.
            if f.endswith(".py") and not f.startswith("test_") and not _experimental(f):
                files.append(os.path.join(base, f))
    sin_reservar = {}
    for f in files:
        with open(f, encoding="utf-8", errors="ignore") as fh:
            text = fh.read()
        for pat in patterns:
            for m in pat.finditer(text):
                ns = m.group(1)
                if not ns.startswith(AP.ALL_AGENT_RESERVED_NAMESPACES):
                    sin_reservar.setdefault(ns, os.path.relpath(f, REPO))
    return sin_reservar


def _paridad_monitor():
    try:
        from sqlite_memory import HCMAMemorySQLite
        from monitor_facade import MonitorFacade, OpError
    except Exception as e:  # noqa: BLE001
        check("(skip) MonitorFacade importable", True, f"skip: {e!r}")
        return
    mf = MonitorFacade(HCMAMemorySQLite(":memory:"))
    malos = []
    for k in RESERVED_ATTEMPTS + MALFORMED:
        try:
            mf._op_proposal_write({"key": k, "value": "PWNED"}, session_id="s")
            malos.append(k)
        except OpError:
            pass
    check("MonitorFacade rechaza reservados y mal formadas", not malos, str(malos))
    r = mf._op_proposal_write({"key": "color_perro", "value": "negro"}, session_id="s")
    check("MonitorFacade acepta color_perro", r.get("ok") is True, r)


if __name__ == "__main__":
    main()
