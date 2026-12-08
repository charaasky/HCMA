#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""generate_dense_model_manifest.py — genera el MANIFIESTO del modelo dense desde el cache.

Se corre UNA vez, con el modelo ya pineado y verificado (safetensors, no pickle). El manifiesto
resultante se commitea y se usa como pin en dense_model_verify.py (instalador + servicio).

Uso:
  python3 architecture/scripts/generate_dense_model_manifest.py \
      --cache /var/lib/hcma-dense/.cache/huggingface \
      --model paraphrase-multilingual-MiniLM-L12-v2 \
      --out architecture/scripts/hcma-dense-model.manifest.json
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import dense_model_verify as MV  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", required=True)
    ap.add_argument("--model", default="paraphrase-multilingual-MiniLM-L12-v2")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    try:
        snap, rev = MV._snapshot_dir(args.cache, args.model)
    except MV.ModelVerifyError as e:
        print(f"FAIL: {e}", file=sys.stderr)
        sys.exit(1)

    pickle_files = sorted(f for f in os.listdir(snap) if f.endswith(MV.PICKLE_EXTS))
    if pickle_files:
        print(f"FAIL: el cache tiene pickle (prohibido): {pickle_files}. Usá safetensors.", file=sys.stderr)
        sys.exit(1)

    files = {}
    for root, _dirs, names in os.walk(snap):
        for name in names:
            full = os.path.join(root, name)
            files[os.path.relpath(full, snap)] = MV._sha256(full)

    manifest = {"model": args.model, "revision": rev, "files": files}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, indent=2, sort_keys=True)
    print(f"manifiesto escrito en {args.out}: {len(files)} archivos, revision={rev}")


if __name__ == "__main__":
    main()
