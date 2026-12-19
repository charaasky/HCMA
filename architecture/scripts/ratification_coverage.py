#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""ratification_coverage.py — gate de PRESENCIA de ratificación del spec Lean.

Chequea que las declaraciones con significado (opaque/axiom/inductive/structure/def) tengan una
ratificación humana VIGENTE: un hecho `spec_ratificacion:<nombre>` con `estado=ratificado` y
`hash_lean` igual al hash de la declaración en el manifiesto (dictamen Fable 5.2, 3A).

Es un gate de COBERTURA (presencia + vigencia), NO de fidelidad: no prueba que el formal sea
correcto, prueba que un humano ratificó ESTA versión. Los corolarios `[derivado]` quedan exentos
(cubiertos por el hash-del-cuerpo de su `def`).

Es un chequeo HOST-side (lee el store vivo, no un ledger commiteado): el store es runtime y
gitignored, así que no corre en git-CI sin un store de respaldo.

Uso:
  python3 architecture/scripts/ratification_coverage.py --db /ruta/memoria.db
  python3 architecture/scripts/ratification_coverage.py --db <db> --include-sustantivos
"""
import argparse
import json
import os
import sys

SCRIPTS = os.path.dirname(os.path.abspath(__file__))
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import lean_spec_audit as LSA  # noqa: E402


def mandatory(manifest, include_sustantivos=False):
    """Declaraciones mandatorias: las con significado (opaque/axiom/inductive/structure/def) y,
    opcionalmente, los teoremas sustantivos (no `derivado`)."""
    out = []
    for d in manifest["declaraciones"]:
        if d["kind"] in ("opaque", "axiom", "inductive", "structure", "def"):
            out.append(d)
        elif include_sustantivos and d["kind"] == "theorem" and not d.get("derivado"):
            out.append(d)
    return out


def check_coverage(manifest, memory, include_sustantivos=False):
    """Devuelve {ok, total, missing, stale}. `memory` expone `.current(key)`."""
    missing, stale = [], []
    mando = mandatory(manifest, include_sustantivos)
    for d in mando:
        f = memory.current("spec_ratificacion:" + d["nombre"])
        if f is None:
            missing.append(d["nombre"])
            continue
        val = f.get("value") if isinstance(f.get("value"), dict) else {}
        if val.get("estado") != "ratificado":
            missing.append(f"{d['nombre']} (estado={val.get('estado')})")
            continue
        if val.get("hash_lean") != d["hash"]:
            stale.append(d["nombre"])
    return {"ok": not missing and not stale, "total": len(mando),
            "missing": missing, "stale": stale}


def export_snapshot(memory, manifest, out_path=None):
    """Dump the FULL signed payload per ratified declaration → HCMA.ratifications.json.

    Unlike check_coverage (which only reads estado/hash_lean from the live store), this captures
    the signature envelope (firma/pub_hex/esquema + autor) from meta so a committed snapshot can be
    RE-VERIFIED (--check-snapshot) without trusting editable text."""
    entries = {}
    for d in manifest["declaraciones"]:
        f = memory.current("spec_ratificacion:" + d["nombre"])
        if f is None:
            continue
        val = f.get("value") if isinstance(f.get("value"), dict) else {}
        meta = f.get("meta") if isinstance(f.get("meta"), dict) else {}
        entries[d["nombre"]] = {
            "teorema": d["nombre"],
            "hash_declaracion": val.get("hash_lean", ""),
            "estado": val.get("estado"),
            "idioma": val.get("idioma"),
            "nota": val.get("nota", ""),
            "autor": meta.get("ratificado_por", ""),
            "firma": meta.get("firma", ""),
            "pub_hex": meta.get("pub_hex", ""),
            "esquema": meta.get("esquema", ""),
        }
    payload = {"schema": 1, "ratificaciones": entries}
    if out_path:
        with open(out_path, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True, indent=1)
    return payload


def check_snapshot(snapshot_path, manifest, authorized_pubkeys, include_sustantivos=False,
                   verify_signature=True):
    """Re-verify a committed snapshot: presence + vigencia + signature against authorized pubkeys.

    Returns {ok, total, missing, badsig}. `authorized_pubkeys` = set of hex public keys (lowercase)
    allowed to ratify (anchored out-of-band, e.g. a CI secret/fingerprint). Re-runs
    verify_ratification so a hand-edited snapshot (sin clave privada) is rejected.
    `verify_signature=False` es el modo INFORMATIVO (solo presencia + vigencia) y debe pasarse
    EXPLÍCITAMENTE (--allow-unsigned), nunca como degradación silenciosa por falta de pubkeys."""
    import multisignatures as FM
    import signature_scheme as SS
    with open(snapshot_path, encoding="utf-8") as f:
        snap = json.load(f)
    entries = snap.get("ratificaciones", {}) if isinstance(snap, dict) else {}
    missing, badsig = [], []
    mando = mandatory(manifest, include_sustantivos)
    for d in mando:
        e = entries.get(d["nombre"])
        if e is None or not isinstance(e, dict):
            missing.append(d["nombre"])
            continue
        if e.get("estado") != "ratificado":
            missing.append(f"{d['nombre']} (estado={e.get('estado')})")
            continue
        if e.get("hash_declaracion") != d["hash"]:
            missing.append(f"{d['nombre']} (hash viejo)")
            continue
        if not verify_signature:
            continue
        pub = (e.get("pub_hex") or "").strip().lower()
        esquema = e.get("esquema", "")
        if pub not in authorized_pubkeys:
            badsig.append(f"{d['nombre']} (pubkey no autorizada)")
            continue
        if esquema not in SS.SCHEMES:
            badsig.append(f"{d['nombre']} (esquema desconocido: {esquema!r})")
            continue
        if not FM.verify_ratification(d["nombre"], d["hash"], e.get("estado"), e.get("idioma"),
                                      e.get("nota", ""), e.get("autor", ""), e.get("firma", ""),
                                      pub, scheme=esquema):
            badsig.append(d["nombre"])
    return {"ok": not missing and not badsig, "total": len(mando),
            "missing": missing, "badsig": badsig}


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--db", help="ruta del store (memoria.db) — para --check o --export")
    ap.add_argument("--manifest", default=LSA.default_manifest_path())
    ap.add_argument("--include-sustantivos", action="store_true",
                    help="incluir los teoremas sustantivos (no derivados) en el set mandatorio")
    ap.add_argument("--export", metavar="SNAPSHOT_JSON",
                    help="volcar el snapshot firmado (payload completo) a SNAPSHOT_JSON")
    ap.add_argument("--check-snapshot", metavar="SNAPSHOT_JSON",
                    help="re-verificar un snapshot commiteado (presencia + vigencia + firma)")
    ap.add_argument("--pubkeys", help="pubkeys autorizadas (hex, separadas por coma) para --check-snapshot")
    ap.add_argument("--allow-unsigned", action="store_true",
                    help="modo INFORMATIVO: --check-snapshot sin verificar firma (solo presencia + vigencia)")
    a = ap.parse_args(argv)

    manifest = LSA.load_manifest(a.manifest)

    if a.check_snapshot:
        pubkeys = {p.strip().lower() for p in (a.pubkeys or "").split(",") if p.strip()}
        if not a.allow_unsigned and not pubkeys:
            print("ERROR: --check-snapshot requiere --pubkeys (o --allow-unsigned para el modo "
                  "informativo). Fail-closed: no se verifica firma sin pubkeys autorizadas.",
                  file=sys.stderr)
            return 2
        r = check_snapshot(a.check_snapshot, manifest, pubkeys,
                           include_sustantivos=a.include_sustantivos,
                           verify_signature=not a.allow_unsigned)
        vigentes = r["total"] - len(r["missing"]) - len(r["badsig"])
        print(f"Snapshot: {vigentes}/{r['total']} ratificadas y firmadas "
              f"({len(r['missing'])} faltan, {len(r['badsig'])} firma inválida/no autorizada)")
        for n in r["missing"]:
            print(f"  FALTA: {n}")
        for n in r["badsig"]:
            print(f"  FIRMA: {n}")
        if r["ok"]:
            print(f"OK: {r['total']} declaraciones con significado ratificadas, vigentes y firmadas.")
            return 0
        print("FAIL: snapshot incompleto o con firmas inválidas.", file=sys.stderr)
        return 1

    if not a.db:
        print("ERROR: --db requerido (o usar --check-snapshot).", file=sys.stderr)
        return 2
    if not os.path.exists(a.db):
        print(f"ERROR: no existe el store {a.db}", file=sys.stderr)
        return 2
    from sqlite_memory import HCMAMemorySQLite
    m = HCMAMemorySQLite(a.db, create_schema=False, read_only=True)
    try:
        if a.export:
            export_snapshot(m, manifest, a.export)
            with open(a.export, encoding="utf-8") as f:
                n = len(json.load(f).get("ratificaciones", {}))
            print(f"Snapshot exportado a {a.export}: {n} ratificaciones.")
            return 0
        r = check_coverage(manifest, m, include_sustantivos=a.include_sustantivos)
    finally:
        m.close()

    vigentes = r["total"] - len(r["missing"]) - len(r["stale"])
    print(f"Ratificación: {vigentes}/{r['total']} vigentes "
          f"({len(r['missing'])} faltan, {len(r['stale'])} stale)")
    for n in r["missing"]:
        print(f"  FALTA: {n}")
    for n in r["stale"]:
        print(f"  STALE (hash viejo): {n}")
    if r["ok"]:
        print(f"OK: {r['total']} declaraciones con significado ratificadas y vigentes.")
        return 0
    print(f"FAIL: {len(r['missing'])} sin ratificar y/o {len(r['stale'])} stale.", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
