#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""dense_model_verify.py — verifica el cache del modelo dense contra un MANIFIESTO pineado.

No es un único SHA: es un manifiesto con el hash de CADA archivo (pesos safetensors, tokenizer,
config) más el `revision` de HF. Rechaza pickle: si el snapshot contiene `.bin`/`.pt`/`.pth`/etc.
en vez de `.safetensors`, falla aunque el hash coincida.

Usado por:
  - el servicio dense (verifica al arrancar, fail-closed);
  - el instalador (verifica antes de habilitar `hybrid`, fail-closed).

Uso (CLI, stdlib-only):
  python3 architecture/scripts/dense_model_verify.py --cache <HF_HOME> --manifest <json> --model <name>

El manifiesto se genera con generate_dense_model_manifest.py (una vez, con el modelo pineado).
"""
import argparse
import hashlib
import json
import os
import sys

# Extensiones de pesos serializados con torch (pickle), NO safetensors. Si aparecen => fail-closed.
PICKLE_EXTS = (".bin", ".pt", ".pth", ".pkl", ".ckpt", ".h5", ".hdf5", ".ot", ".t7")


class ModelVerifyError(Exception):
    """La verificación del modelo falló (revision/hash/pickle). => no arrancar / no instalar."""


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _snapshot_dir(cache_dir, model_name):
    """Resuelve el snapshot activo del modelo en el layout de cache de HuggingFace.

    `<cache>/hub/models--<org>--<model>/refs/main` apunta al revision; los archivos están en
    `<cache>/hub/models--<org>--<model>/snapshots/<revision>/`."""
    slug = "models--" + model_name.replace("/", "--")
    base = os.path.join(cache_dir, "hub", slug)
    refs = os.path.join(base, "refs", "main")
    if os.path.isfile(refs):
        rev = open(refs, encoding="utf-8").read().strip()
        snap = os.path.join(base, "snapshots", rev)
        if os.path.isdir(snap):
            return snap, rev
    snapshots = os.path.join(base, "snapshots")
    if os.path.isdir(snapshots):
        dirs = sorted(d for d in os.listdir(snapshots) if os.path.isdir(os.path.join(snapshots, d)))
        if dirs:
            d = dirs[-1]
            return os.path.join(snapshots, d), d
    raise ModelVerifyError(f"no se encontró snapshot para {model_name} en {cache_dir}")


def _resolve_within(path, cache_dir):
    """Resuelve symlinks (los snapshots de HF son symlinks a blobs) y exige que apunten DENTRO del
    cache. Devuelve el path real (para hashear el contenido, no el enlace)."""
    real = os.path.realpath(path)
    cache_real = os.path.realpath(cache_dir)
    if real != cache_real and not real.startswith(cache_real + os.sep):
        raise ModelVerifyError(f"symlink fuera del cache: {path} -> {real}")
    return real


def verify_model(cache_dir, manifest_path, model_name):
    """Verifica `cache_dir` contra `manifest_path`. Lanza ModelVerifyError si algo no cuadra."""
    with open(manifest_path, encoding="utf-8") as f:
        manifest = json.load(f)
    snap, rev = _snapshot_dir(cache_dir, model_name)

    expected_rev = manifest.get("revision")
    if expected_rev and rev != expected_rev:
        raise ModelVerifyError(f"revision mismatch: cache={rev} manifest={expected_rev}")

    files = manifest.get("files") or {}
    if not files:
        raise ModelVerifyError("manifiesto sin 'files'")

    # enumerar el snapshot (recursivo) + detectar pickle (pesos torch) en cualquier nivel
    snapshot_files = set()
    pickle_files = []
    for root, _dirs, names in os.walk(snap):
        for name in names:
            rel = os.path.relpath(os.path.join(root, name), snap)
            snapshot_files.add(rel)
            if name.endswith(PICKLE_EXTS):
                pickle_files.append(rel)
    if pickle_files:
        raise ModelVerifyError(f"pickle detectado (prohibido, usá safetensors): {sorted(pickle_files)}")

    for rel, want in files.items():
        path = os.path.join(snap, rel)
        if not (os.path.isfile(path) or os.path.islink(path)):
            raise ModelVerifyError(f"falta archivo en el cache: {rel}")
        real = _resolve_within(path, cache_dir)
        got = _sha256(real)
        if got != want:
            raise ModelVerifyError(f"hash mismatch en {rel}: {got[:12]} != {want[:12]}")

    # archivos EXTRA en el snapshot (un .py suelto es el vector clásico): fail-closed
    extra = snapshot_files - set(files)
    if extra:
        raise ModelVerifyError(f"archivos extra en el snapshot (no en el manifiesto): {sorted(extra)}")
    return rev


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True, help="HF_HOME (dir del cache del modelo)")
    ap.add_argument("--manifest", required=True, help="manifiesto JSON pineado")
    ap.add_argument("--model", default="paraphrase-multilingual-MiniLM-L12-v2")
    args = ap.parse_args()
    try:
        rev = verify_model(args.cache, args.manifest, args.model)
        print(f"OK: modelo verificado (revision={rev})")
    except ModelVerifyError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
