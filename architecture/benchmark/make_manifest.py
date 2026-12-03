#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""make_manifest.py — genera data/manifest.json con los SHA-256 de datasets, prompts y precios.

Un run es reproducible sii el manifest pineado coincide con los archivos. El harness valida contra
este manifest con --check-manifest.
"""
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def _walk(rel: str, exts: tuple[str, ...]) -> dict:
    out = {}
    base = os.path.join(HERE, rel)
    for root, _dirs, files in os.walk(base):
        for f in sorted(files):
            if f.endswith(exts):
                p = os.path.join(root, f)
                out[os.path.relpath(p, HERE)] = _sha256(p)
    return out


def main() -> int:
    manifest = {
        "version": 1,
        "datasets": _walk("scenarios", (".json", ".jsonl")),
        "prompts": _walk("prompts", (".txt",)) if os.path.isdir(os.path.join(HERE, "prompts")) else {},
        "prices": _walk("reproduce", (".json",)) if os.path.isdir(os.path.join(HERE, "reproduce")) else {},
    }
    out = os.path.join(HERE, "data", "manifest.json")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2, sort_keys=True)
    print(f"manifest: {out}  datasets={len(manifest['datasets'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
