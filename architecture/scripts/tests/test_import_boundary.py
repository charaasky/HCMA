#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Check architecture boundaries for domain-specific files.

There should be no new `caso_*.py`, `pedir_*.py`, or `dominio_*.py` cases,
except the allowlisted libraries and legacy modules. `deliverable.generate_pdf`
provides the type gate; `provenance.py` provides sealed registration.
"""
import os
import pathlib
import sys

DEP = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", ".deps")
sys.path.insert(0, DEP)
SCRIPTS = pathlib.Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if str(SCRIPTS) not in sys.path:
    sys.path.insert(0, str(SCRIPTS))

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


# Allowed libraries that may match domain-related filename patterns.
LIBRERIAS = {"generate_domain_candidate.py", "domain_pipeline.py"}
# Explicit legacy declarative domain modules.
DOMAIN_LEGADO = {"cvt_domain.py", "led_luminaire_domain.py"}
# Legacy request flow from before domainless.
REQUEST_LEGADO = {"ask_anything.py"}


def _rechaza_dict_crudo():
    import deliverable as E
    try:
        E.generate_pdf({"pedido": "crudo"}, "/tmp/x_crudo.tex")
        return False
    except E.InvalidDeliverable:
        return True

print("[1] no domain-specific case files (caso_/pedir_)")
casos = [p.name for p in SCRIPTS.rglob("*.py")
         if (p.name.startswith("caso_")
             or (p.name.startswith("pedir_") and p.name not in REQUEST_LEGADO))]
check("1a. no new caso_* or pedir_* files", casos == [], str(casos))

print("\n[2] domain modules are allowlisted libraries or declarative legacy modules")
dominios = [p.name for p in SCRIPTS.rglob("*.py")
            if p.name.startswith(("dominio_", "domain_")) or p.name.endswith("_domain.py")]
ok = all(d in LIBRERIAS or d in DOMAIN_LEGADO for d in dominios)
check("2a. domain files are allowlisted", ok, str(dominios))

print("\n[3] type gate is provided by deliverable.generate_pdf")
import deliverable as E
check("3a. deliverable.generate_pdf exists", callable(getattr(E, "generate_pdf", None)))
check("3b. raw dict is rejected by the type gate",
      _rechaza_dict_crudo())

print(f"\nRESULT: {PASS} PASS / {FAIL} FAIL")
sys.exit(1 if FAIL else 0)
