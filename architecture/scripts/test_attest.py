#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_attest.py — la attestation content-addressed (issue #88) está en sync y detecta drift."""
import importlib.util
import json
import os
import subprocess
import tempfile

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _load():
    spec = importlib.util.spec_from_file_location("hcma_attest", os.path.join(REPO, "hcma_attest.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_manifest_in_sync():
    r = subprocess.run(["python3", "hcma_attest.py", "--check"], cwd=REPO,
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    print("  ✔ MANIFEST.sha256 en sync con el árbol (attestation)")


def test_scan_deterministic():
    mod = _load()
    files = mod._scan()
    assert len(files) > 100, f"sospechoso: solo {len(files)} archivos"
    assert files == mod._scan()  # determinista
    print(f"  ✔ _scan() determinista ({len(files)} archivos)")


def test_detect_drift():
    mod = _load()
    files = mod._scan()
    some = next(iter(files))
    wrong = dict(files)
    wrong[some] = "0" * 64
    tmp = os.path.join(tempfile.mkdtemp(), "M.json")
    with open(tmp, "w") as fh:
        json.dump({"schema": 1, "commit": "x", "files": wrong}, fh)
    orig = mod.MANIFEST
    mod.MANIFEST = tmp
    try:
        rc = mod.check()
    finally:
        mod.MANIFEST = orig
    assert rc == 1, f"esperaba drift (exit 1), got {rc}"
    print("  ✔ drift detectado (hash incorrecto => exit 1)")


def test_verify_does_not_trust_tree_shim():
    """#182: verify_signature NO importa el shim hcma._core.* del árbol. Un shim parcheado para
    devolver siempre True no cambia el veredicto (el check se hace inline con `cryptography`)."""
    mod = _load()

    class FakeFA:
        @staticmethod
        def action_message(domain, payload):
            import json as _json
            return f"{domain}::{_json.dumps(payload, sort_keys=True, ensure_ascii=False)}".encode()

    class FakeSS:
        @staticmethod
        def verify(*_a, **_k):
            return True  # shim COMPROMETIDO: siempre valida

    orig = mod._import_signing
    mod._import_signing = lambda: (FakeFA(), FakeSS())
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519
        key = ed25519.Ed25519PrivateKey.generate()
        pub_hex = key.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()
        manifest = {"schema": 1, "commit": "deadbeef", "files": {"a.py": "0" * 64}}
        sig = {"schema": 1, "commit": "deadbeef", "domain": "attestacion",
               "firma": "00" * 64, "pub": pub_hex}  # firma basura sobre clave real
        d = tempfile.mkdtemp()
        sp = os.path.join(d, "M.sig")
        with open(sp, "w") as fh:
            json.dump(sig, fh)
        out = mod.verify_signature(manifest, sig_path=sp)
        assert out["valida"] is False, f"el shim comprometido alteró el veredicto: {out}"
    finally:
        mod._import_signing = orig
    print("  ✔ verify_signature ignora el shim del árbol (issue #182)")


def test_verify_inline_roundtrip():
    """#182: la verificación inline valida una firma genuina y rechaza un manifest alterado,
    sin depender de hcma._core.*."""
    mod = _load()
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    key = ed25519.Ed25519PrivateKey.generate()
    pub_bytes = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    manifest = {"schema": 1, "commit": "c0ffee", "files": {"a.py": "ab" * 32}}
    msg = mod._action_message("attestacion", mod._signature_payload(manifest))
    sig = {"schema": 1, "commit": "c0ffee", "domain": "attestacion",
           "firma": key.sign(msg).hex(), "pub": pub_bytes.hex()}
    d = tempfile.mkdtemp()
    sp = os.path.join(d, "M.sig")
    with open(sp, "w") as fh:
        json.dump(sig, fh)
    out = mod.verify_signature(manifest, sig_path=sp)
    assert out["valida"] is True, out
    manifest["files"]["a.py"] = "cd" * 32  # alteración => firma debe fallar
    out2 = mod.verify_signature(manifest, sig_path=sp)
    assert out2["valida"] is False, out2
    print("  ✔ verify_signature inline: firma genuina válida + rechazo de alteración (#182)")


def test_check_root_out_of_tree():
    """#182: una copia OUT-OF-TREE de hcma_attest.py verifica el repo objetivo con --root (gate CI)."""
    import shutil
    src = os.path.join(REPO, "hcma_attest.py")
    d = tempfile.mkdtemp()
    copy = os.path.join(d, "hcma_attest.py")
    shutil.copyfile(src, copy)
    r = subprocess.run(["python3", copy, "--check", "--root", REPO],
                       capture_output=True, text=True, cwd="/")
    assert r.returncode == 0, r.stdout + r.stderr
    print("  ✔ --root: copia out-of-tree verifica el repo objetivo (gate CI, #182)")


def test_containment_surface_attested():
    """#191: la superficie de contención del deploy (.service, config.json, auditd.rules) está atestada."""
    mod = _load()
    files = mod._scan()
    services = sorted(f for f in files if f.endswith(".service"))
    assert len(services) >= 14, f"solo {len(services)} .service atestadas: {services}"
    assert "architecture/firecracker/hcma-firecracker.service" in files
    assert "architecture/scripts/hcma-monitor.service" in files
    assert "architecture/firecracker/config.json" in files
    assert "architecture/firecracker/auditd.rules" in files
    print(f"  ✔ superficie de contención atestada ({len(services)} .service + config.json + auditd.rules)")


def test_generate_fails_closed_on_absolute_cap():
    """v0.2.0: el techo ABSOLUTO de archivos aborta generate() en vez de firmar a ciegas un árbol
    con un artefacto de build colado."""
    mod = _load()
    orig_manifest = mod.MANIFEST
    mod.MANIFEST = os.path.join(tempfile.mkdtemp(), "M.sha256")
    os.environ["HCMA_ATTEST_MAX_FILES"] = "1"  # imposible: _scan() real devuelve > 1
    try:
        try:
            mod.generate()
        except SystemExit as e:
            assert e.code == 2, e.code
        else:
            raise AssertionError("generate() no abortó con el techo absoluto")
    finally:
        mod.MANIFEST = orig_manifest
        os.environ.pop("HCMA_ATTEST_MAX_FILES", None)
    print("  ✔ generate() fail-closed ante techo absoluto de archivos (v0.2.0)")


def test_generate_fails_closed_on_absolute_delta():
    """v0.2.0: el delta ABSOLUTO de archivos aborta generate() (además del umbral relativo 10%)."""
    mod = _load()
    tmp = os.path.join(tempfile.mkdtemp(), "M.sha256")
    with open(tmp, "w") as fh:
        json.dump({"schema": 1, "commit": "x", "files": {"a.py": "0" * 64}}, fh)
    orig_manifest = mod.MANIFEST
    mod.MANIFEST = tmp
    os.environ["HCMA_ATTEST_MAX_DELTA"] = "2"  # delta real (~642) >> 2
    try:
        try:
            mod.generate()
        except SystemExit as e:
            assert e.code == 2, e.code
        else:
            raise AssertionError("generate() no abortó con el delta absoluto")
    finally:
        mod.MANIFEST = orig_manifest
        os.environ.pop("HCMA_ATTEST_MAX_DELTA", None)
    print("  ✔ generate() fail-closed ante delta absoluto (v0.2.0)")


if __name__ == "__main__":
    test_manifest_in_sync()
    test_scan_deterministic()
    test_detect_drift()
    test_verify_does_not_trust_tree_shim()
    test_verify_inline_roundtrip()
    test_check_root_out_of_tree()
    test_containment_surface_attested()
    test_generate_fails_closed_on_absolute_cap()
    test_generate_fails_closed_on_absolute_delta()
    print("\nTEST_ATTEST OK")
