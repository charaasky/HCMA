#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_hcma_api_authority.py — el agente NO puede auto-otorgarse autoridad (auditoría Claude).

Reproduce los ataques de la auditoría y verifica que la separación GovernedMemory/Operator los
bloquea a nivel de API pública:

  1) write(source='usuario', verified=True)  -> PermissionError (escalada).
  2) write(author='atacante')                -> PermissionError (declara procedencia humana).
  3) write(meta=… / derived_from=…)          -> PermissionError.
  4) write a namespace reservado (u:, revocado:, y homoglifo Ｕ:) -> PermissionError.
  5) el agente NO expone gobernanza (promote_claim/delete/register_pubkey) -> AttributeError.
  6) el Operator (plano confiable) SÍ escribe canónico y promueve con SU nombre.

Límite honesto (research): es separación de API, no de proceso; `_mem` sigue siendo alcanzable.
La frontera real es el modo full (monitor + Firecracker).
"""
import os
import sys
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO not in sys.path:
    sys.path.insert(0, REPO)

from hcma import GovernedMemory, Operator  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + detail) if detail else ""))
    if not cond:
        FAIL.append(name)


def _tmp():
    fd, p = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    return p


def main():
    db = _tmp()
    mem = GovernedMemory(db)                 # vista del agente
    op = Operator(db, name="ingeniero")       # plano confiable

    try:
        # 1) el agente no declara source/verified
        try:
            mem.write("color_perro", "verde", source="usuario", verified=True)
            check("write(source, verified) bloqueado", False, "no levantó PermissionError")
        except PermissionError:
            check("write(source, verified) bloqueado", True)

        # 2) el agente no declara author (procedencia humana)
        try:
            mem.write("color_perro", "rojo", author="atacante")
            check("write(author) bloqueado", False, "no levantó PermissionError")
        except PermissionError:
            check("write(author) bloqueado", True)

        # 3) el agente no declara meta/derived_from
        for kw in ({"meta": {"usuario": "x"}}, {"derived_from": {"a": 1}}):
            try:
                mem.write("color_perro", "x", **kw)
                check(f"write({list(kw)[0]}) bloqueado", False, "no levantó PermissionError")
            except PermissionError:
                check(f"write({list(kw)[0]}) bloqueado", True)

        # 4) namespaces reservados (incl. homoglifo NFKC)
        for k in ("u:alice:color", "revocado:x", "chunk:abc", "Ｕ:alice:color"):
            try:
                mem.write(k, "x")
                check(f"namespace reservado {k!r} bloqueado", False, "no levantó PermissionError")
            except PermissionError:
                check(f"namespace reservado {k!r} bloqueado", True)

        # 5) el agente no expone gobernanza
        check("agente sin promote_claim", not hasattr(mem, "promote_claim"))
        check("agente sin delete", not hasattr(mem, "delete"))
        check("agente sin register_pubkey", not hasattr(mem, "register_pubkey"))

        # 6) el claim del agente entra 0/0 (sin autoridad). El agente propone con fuente 'base',
        #    que es un tier DISTINTO del claim humano 'chat:*': 'base' NO se promueve con
        #    promote_claim (esa vía es solo para declaraciones humanas).
        v = mem.write("color_perro", "negro")
        raw = mem._mem.get_version("color_perro", v)
        check("claim del agente entra verified=0/authority=0 (fuente=base)",
              raw is not None and raw["verified"] == 0 and raw["authority"] == 0
              and raw["fuente"] == "base",
              f"{raw and {k: raw[k] for k in ('verified','authority','fuente')}}")

        # 6b) la propuesta 'base' del agente NO es promovible: promote_claim exige chat:*.
        try:
            op.promote_claim("color_perro", v)
            check("promote_claim rechaza la propuesta 'base' del agente", False,
                  "no levantó ValueError")
        except ValueError as e:
            check("promote_claim rechaza la propuesta 'base' del agente",
                  "source chat:*" in str(e), str(e))

        # 7) el Operator escribe canónico y promueve un claim humano con SU nombre (no acepta autor).
        op.write("color_perro", "gris")
        f = op.current("color_perro")
        check("Operator escribe canónico (verified=1, authority=1, fuente=ingeniero)",
              f is not None and f["verified"] == 1 and f["authority"] == 1
              and f["fuente"] == "ingeniero",
              f"{f and {k: f[k] for k in ('verified','authority','fuente')}}")
        claim_v = op.write("auto:claim", "x", source="chat:usuario", verified=False,
                           meta={"usuario": "alice"})
        op.promote_claim("auto:claim", claim_v)
        fp = op.current("auto:claim")
        check("Operator promueve claim humano con su nombre (promocion:humano, autor=ingeniero)",
              fp is not None and fp["fuente"] == "promocion:humano"
              and (fp.get("meta") or {}).get("promovido_por") == "ingeniero",
              f"{fp and {k: fp[k] for k in ('fuente',)} } meta={fp and fp.get('meta')}")
        # 7b) el Operator NO acepta un author arbitrario en promote_claim (lo firma él mismo).
        try:
            op.promote_claim("auto:claim", claim_v, author="atacante")
            check("Operator.promote_claim no acepta author arbitrario", False,
                  "no levantó TypeError")
        except TypeError:
            check("Operator.promote_claim no acepta author arbitrario", True)

        # 8) I9/IFC: el agente NO lee privados de NINGÚN usuario (ni propios ni ajenos).
        op.write("u:alice:clave_banco", "hunter2", source="usuario", verified=True)
        try:
            mem.current("u:alice:clave_banco")
            check("current(u:*) bloqueado", False, "no levantó PermissionError")
        except PermissionError:
            check("current(u:*) bloqueado", True)
        # la vista del agente ya NO expone `usuario` en search (ni recall/search_claimed)
        try:
            mem.search("clave banco", usuario="alice")
            check("search(usuario=) rechazado (la vista del agente no tiene usuario)", False,
                  "no levantó TypeError")
        except TypeError:
            check("search(usuario=) rechazado (la vista del agente no tiene usuario)", True)
        hits = [f["key"] for f in (mem.search("clave banco") or [])]
        check("search sin usuario no ve privados", not any(k.startswith("u:") for k in hits), str(hits))
        # el Operator (plano confiable) SÍ ve el privado por usuario (el scope vive en Operator).
        op_hits = [f["key"] for f in (op.search("clave banco", usuario="alice") or [])]
        check("Operator ve el privado por usuario", "u:alice:clave_banco" in op_hits, str(op_hits))
    finally:
        mem.close()
        op.close()
        os.remove(db)

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
