#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""fetch_w0.py — descarga (reanudable) y verificación sha256 de W0.

Descarga `Qwen/Qwen2.5-0.5B-Instruct` a `artifacts/W0` vía `huggingface_hub.snapshot_download`
(reanuda si una descarga anterior quedó incompleta) y verifica `model.safetensors` contra el
`lfs_sha256` publicado en el árbol del repo (tamaño + sha256).

Fuera del TCB de HCMA. Requiere el venv (`huggingface_hub`); no usa `torch`.
"""

import argparse
import hashlib
import os

HERE = os.path.dirname(os.path.abspath(__file__))

# (tamaño en bytes, lfs_sha256) publicados por HF para el snapshot de W0.
EXPECTED = {
    "model.safetensors": (
        988097824,
        "fdf756fa7fcbe7404d5c60e26bff1a0c8b8aa1f72ced49e7dd0210fe288fb7fe",
    ),
}


def sha256_file(path, chunk=1024 * 1024):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--repo", default="Qwen/Qwen2.5-0.5B-Instruct")
    ap.add_argument("--local-dir", default=os.path.join(HERE, "artifacts", "W0"))
    a = ap.parse_args(argv)

    from huggingface_hub import snapshot_download

    local = snapshot_download(repo_id=a.repo, local_dir=a.local_dir)
    ok = True
    for name, (size, sha) in EXPECTED.items():
        path = os.path.join(local, name)
        if not os.path.exists(path):
            print(f"❌ falta {name}")
            ok = False
            continue
        got_size = os.path.getsize(path)
        got_sha = sha256_file(path)
        match = got_size == size and got_sha == sha
        ok = ok and match
        tag = "✅" if match else "❌"
        sha_note = "OK" if got_sha == sha else f"MISMATCH ({got_sha})"
        print(f"{tag} {name}: size={got_size}/{size}  sha256={sha_note}")

    print("RESULT:", "OK" if ok else "FAIL")
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
