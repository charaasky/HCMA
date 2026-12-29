#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""hcma_attest.py — content-addressed attestation of the HCMA product code (issue #88).

Records SHA-256 of every .py/.sh/.lean/.tla under architecture/ (product + dashboard + deploy),
hcma/ (core library) and spec/ (formal specs), keyed by git commit. A third party checks out the
audited commit and runs --check to confirm the code matches the manifest (drift / tamper
detection). The manifest is committed and regenerated in the same commit as any code change
(same discipline as a golden file).

Usage:
  python3 hcma_attest.py --generate       # (re)write MANIFEST.sha256 for the current tree (unsigned)
  python3 hcma_attest.py --sign           # (re)generate + SIGN MANIFEST.sha256 -> MANIFEST.sha256.sig
  python3 hcma_attest.py --check          # verify tree matches MANIFEST.sha256 (+ signature if present)

Signing (the "tamper" half of attestation, vs. drift):
  The manifest alone only detects DRIFT (accidental change). A coherent attacker with write access
  to the repo can change code AND regenerate the manifest, so `--check` would still pass. The
  signature closes that gap: `--sign` signs the manifest {schema, commit, files} with an ML-DSA
  (mldsa44, FIPS 204; or Ed25519, via HCMA_SIGNATURE_SCHEME=ed25519) key whose PRIVATE half lives
  OUTSIDE the repo (default ~/.config/hcma/attest_mldsa44.key, or HCMA_ATTEST_KEY), under the
  `attestacion` domain.
  `--check` then verifies the signature against the public key recorded in MANIFEST.sha256.sig.
  The TRUST ANCHOR is the sha256 fingerprint of that public key, compared OUT-OF-BAND (not from the
  repo, which an attacker could rewrite): --check prints it; the auditor confirms it against a
  fingerprint published elsewhere (signed git tag / release note / keyserver).

  A coherent attacker who does NOT hold the private key cannot produce a valid signature under the
  author's public key, so a swapped manifest (re-generated + re-signed with a fresh key) is caught
  when the auditor pins the author's fingerprint.

Exit codes (--check): 0 ok · 1 drift · 2 no manifest · 3 signature present but INVALID.

Honest scope: this is FILE-INTEGRITY attestation (the checked-out code matches the manifest),
NOT runtime/remote attestation. There is no measured boot / TPM / remote attestation: in a
compromised host, an attacker can lie about which process is running. A runtime fingerprint (the
running monitor reporting its own commit + file hash) is only self-reported and does NOT replace
measured boot. The compiled artifacts (px-motor eBPF policy) are pinned separately at deploy time
via MOTOR_COMMIT + `go mod verify`.

Self-attestation of the tool: `hcma_attest.py` is itself pinned in MANIFEST.sha256. That pin only
detects tampering when `--check` is run by an INDEPENDENT copy of the tool (a previous signed tag,
a vendored copy in CI, or the external auditor's checkout) — NOT by the very copy under
verification, which an attacker could modify to skip its own checks. REGLA DE PROCEDIMIENTO: la
verificación autoritativa debe ejecutar una copia de `hcma_attest.py` obtenida FUERA del árbol bajo
verificación.

Self-contained verification (issue #182): `--check` does NOT import the signing shim
(`hcma._core.asymmetric_signature` / `signature_scheme`), which lives INSIDE the audited tree and
which a write-capable attacker could patch to always return True. `verify_signature` reimplements
the public-key check INLINE using only `cryptography` (an external, site-installed dependency, not
our code), inferring the scheme from the public-key length recorded in the .sig. This narrows the
bootstrap attack from "patch any of hcma_attest.py / asymmetric_signature.py / signature_scheme.py"
to "patch hcma_attest.py alone" — which is exactly the single point the out-of-tree-copy rule above
already covers. The SIGNING half (`--sign`) still uses the shim: it runs as a human with the private
key, outside the agent runtime.
"""
import argparse
import hashlib
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.abspath(__file__))


def _manifest_path(root):
    return os.path.join(root, "MANIFEST.sha256")


def _sig_path(root):
    return _manifest_path(root) + ".sig"


def _set_root(root):
    """Re-apunta el tool a un árbol objetivo arbitrario (issue #182, bootstrap-hardening).

    Permite que una copia INDEPENDIENTE de `hcma_attest.py` (tag previo / copia vendorizada en CI /
    checkout del auditor) audite un directorio DISTINTO vía `--root <path>`. Sin esto el tool solo
    podía escanear su propio directorio, lo que hacía inaplicable en CI la regla de copia out-of-tree.
    """
    global ROOT, MANIFEST, SIG
    ROOT = os.path.abspath(root)
    MANIFEST = _manifest_path(ROOT)
    SIG = _sig_path(ROOT)


MANIFEST = _manifest_path(ROOT)
SIG = _sig_path(ROOT)
ATTEST_DOMAIN = "attestacion"
DEFAULT_ATTEST_KEY = os.path.expanduser("~/.config/hcma/attest_mldsa44.key")
BASES = ("architecture", "hcma", "spec", "tests")
EXCLUDED_DIRS = {"__pycache__", ".deps", ".git", "arquitectura", "arquitectura.old",
                 "node_modules", ".venv", "venv", ".pytest_cache", ".mypy_cache", ".ruff_cache",
                 "rootfs-firecracker", "rootfs-lean"}  # build artifacts (rootfs Debian de build_*.sh)

# Archivos PINEADOS que también deben quedar en la atestación (no matchean .py/.sh/.lean/.tla/.service):
# el manifiesto del modelo dense (revision + hash por archivo), los datasets congelados de #117 y la
# FRONTERA DE CONFIANZA del deploy (hcma-ctl + sudoers, sin extensión). Si no existen aún se omiten;
# una vez commiteados, se cubren.
PINNED = (
    "architecture/scripts/hcma-dense-model.manifest.json",
    "architecture/benchmark/data/issue117_seed.json",
    # manifiesto por declaración del spec Lean (explicar_lean): el monitor lo consulta al ratificar.
    "spec/lean/HCMA.declarations.json",
    # snapshot firmado de ratificaciones (2B): commiteado + re-verificado en CI (--check-snapshot).
    "spec/lean/HCMA.ratifications.json",
    # Frontera de confianza del deploy (helper privilegiado + sudoers): sin extensión .py/.sh,
    # el scan por extensión no las cubre; pinearlas evita que un cambio en el gate de hcma-ctl
    # o en los sudoers pase desapercibido para la atestación.
    "architecture/deploy/hcma-ctl",
    "architecture/deploy/sudoers.hcma-dashboard",
    "architecture/deploy/sudoers.hcma-monitor",
    # Superficie de contención del microVM (#191): config.json (red/readonly/pci/smt) y
    # auditd.rules (señal fuera de banda) no matchean las extensiones del scan; pinearlas evita
    # que un cambio en el boundary pase desapercibido. Las .service se cubren por extensión.
    "architecture/firecracker/config.json",
    "architecture/firecracker/auditd.rules",
    # Infraestructura de test/CI (vive en la raíz, fuera de BASES): definir qué significa "verde"
    # también debe estar atestado. Si alguien cambia el collector pytest, la config de pytest, o los
    # workflows de CI, cambia qué se ejecuta y qué se da por verificado, sin tocar el código.
    "conftest.py",
    "pyproject.toml",
    ".github/workflows/ci.yml",
    # La HERRAMIENTA de atestación también se pinea: un cambio acá aparece como drift al verificar
    # con una copia independiente (tag previo / copia vendorizada / auditor). No la puede verificar
    # la propia copia bajo verificación (auto-referencial); ver docstring "Self-attestation".
    "hcma_attest.py",
)


def _git_commit():
    try:
        return subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                              capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return None


_ROOT_LEGACY_UNPINNED = frozenset({"upgrade_architecture.py", "verify_scripts.py"})


def _pyc_has_source(parent_dir, pyc_name):
    """True if `pyc_name` inside `parent_dir/__pycache__` corresponds to an existing `.py` source
    file OR an extensionless pinned script (such as `hcma-ctl` -> `hcma-ctlcpython-312.pyc`)."""
    stem = pyc_name.split(".", 1)[0]
    if os.path.isfile(os.path.join(parent_dir, stem + ".py")):
        return True
    if "cpython-" in stem:
        extless = stem.split("cpython-", 1)[0].rstrip(".")
        if extless and os.path.isfile(os.path.join(parent_dir, extless)):
            return True
    return False


def _scan():
    files = {}
    # 1) Root directory: detect stdlib-shadowing .py/.pth/.pyc drops on sys.path[0] (#289 / V44).
    # `conftest.py` and `hcma_attest.py` are already in PINNED; legacy unpinned helpers are skipped.
    if os.path.isdir(ROOT):
        for fn in sorted(os.listdir(ROOT)):
            p = os.path.join(ROOT, fn)
            if fn == "__pycache__" and os.path.isdir(p) and not os.path.islink(p):
                for pyc in sorted(os.listdir(p)):
                    if pyc.endswith(".pyc") and not _pyc_has_source(ROOT, pyc):
                        files[f"__pycache__/{pyc}"] = "ANOMALY:pyc_huerfano"
                continue
            if fn.endswith(".pth"):
                files[fn] = "ANOMALY:pth_no_permitido"
            elif fn.endswith(".pyc"):
                files[fn] = "ANOMALY:pyc_suelto"
            elif fn.endswith(".py"):
                if os.path.islink(p):
                    files[fn] = "ANOMALY:symlink_no_permitido"
                elif fn not in PINNED and fn not in _ROOT_LEGACY_UNPINNED:
                    with open(p, "rb") as fh:
                        files[fn] = hashlib.sha256(fh.read()).hexdigest()
    # 2) Covered BASES: hash regular files and flag symlinks, .pth hooks, and orphaned .pyc.
    for base in BASES:
        base_dir = os.path.join(ROOT, base)
        if os.path.islink(base_dir):
            files[base] = "ANOMALY:symlink_no_permitido"
            continue
        if not os.path.isdir(base_dir):
            continue
        for dirpath, dirnames, filenames in os.walk(base_dir):
            if os.path.basename(dirpath) == "__pycache__":
                parent_dir = os.path.dirname(dirpath)
                for fn in sorted(filenames):
                    if fn.endswith(".pyc") and not _pyc_has_source(parent_dir, fn):
                        rel = os.path.relpath(os.path.join(dirpath, fn), ROOT)
                        files[rel] = "ANOMALY:pyc_huerfano"
                dirnames[:] = []
                continue
            kept_dirs = []
            for d in sorted(dirnames):
                if d.startswith("linux-"):  # kernel source (gitignored build artifact)
                    continue
                dp = os.path.join(dirpath, d)
                if os.path.islink(dp):
                    if d not in EXCLUDED_DIRS:
                        files[os.path.relpath(dp, ROOT)] = "ANOMALY:symlink_no_permitido"
                    continue
                if d == "__pycache__" or d not in EXCLUDED_DIRS:
                    kept_dirs.append(d)
            dirnames[:] = kept_dirs
            for fn in sorted(filenames):
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, ROOT)
                if os.path.islink(p):
                    if fn.endswith((".py", ".sh", ".lean", ".tla", ".service", ".pth", ".pyc")):
                        files[rel] = "ANOMALY:symlink_no_permitido"
                    continue
                if fn.endswith(".pth"):
                    files[rel] = "ANOMALY:pth_no_permitido"
                elif fn.endswith(".pyc"):
                    files[rel] = "ANOMALY:pyc_fuera_de_pycache"
                elif fn.endswith((".py", ".sh", ".lean", ".tla", ".service")):
                    with open(p, "rb") as fh:
                        files[rel] = hashlib.sha256(fh.read()).hexdigest()
    # Archivos JSON/deploy pineados: se incluyen aunque no matcheen la extensión del scan.
    for rel in PINNED:
        p = os.path.join(ROOT, rel)
        if os.path.islink(p):
            files[rel] = "ANOMALY:symlink_no_permitido"
        elif os.path.isfile(p):
            with open(p, "rb") as fh:
                files[rel] = hashlib.sha256(fh.read()).hexdigest()
    return files


# Topes ABSOLUTOS de atestación (defensa en profundidad, v0.2.0): el umbral RELATIVO del 10% en
# generate() puede dejar pasar un artefacto de build moderado; estos topes duros lo frenan
# fail-closed. Ajustables por env SOLO para incorporaciones legítimas grandes (nunca silencioso).
def _max_attested_files():
    return int(os.environ.get("HCMA_ATTEST_MAX_FILES", "800"))


def _max_attested_delta():
    return int(os.environ.get("HCMA_ATTEST_MAX_DELTA", "100"))


def generate():
    # Guard fail-closed: si el conteo excede el techo absoluto, el delta supera el tope, o hay
    # anomalías (.pth/symlinks/.pyc huérfanos), se ABORTA sin firmar a ciegas.
    prev = 0
    if os.path.isfile(MANIFEST):
        try:
            with open(MANIFEST, encoding="utf-8") as f:
                prev = len(json.load(f).get("files", {}))
        except (OSError, ValueError):
            prev = 0
    scanned = _scan()
    anomalies = [f"{k} ({v})" for k, v in sorted(scanned.items()) if str(v).startswith("ANOMALY:")]
    if anomalies:
        for a in anomalies:
            print(f"  ❌ {a}", file=sys.stderr)
        print("❌ anomalías en el árbol atestado; limpiá symlinks/.pth/.pyc huérfanos antes de --generate",
              file=sys.stderr)
        raise SystemExit(2)
    manifest = {"schema": 1, "commit": _git_commit(), "files": scanned}
    cur = len(manifest["files"])
    _max_files = _max_attested_files()
    if cur > _max_files:
        print(f"❌ {cur} archivos > techo absoluto {_max_files}: posible artefacto de build colado. "
              f"Revisá EXCLUDED_DIRS/BASES o ajustá HCMA_ATTEST_MAX_FILES.", file=sys.stderr)
        raise SystemExit(2)
    if prev and cur:
        delta = abs(cur - prev)
        _max_delta = _max_attested_delta()
        if delta > _max_delta or delta > max(50, prev // 10):
            print(f"❌ delta de archivos {delta} excede el tope (absoluto {_max_delta} / relativo 10%): "
                  f"posible artefacto de build colado. Revisá EXCLUDED_DIRS/BASES o ajustá "
                  f"HCMA_ATTEST_MAX_DELTA.", file=sys.stderr)
            raise SystemExit(2)
    with open(MANIFEST, "w") as f:
        json.dump(manifest, f, sort_keys=True, indent=1)
    print(f"MANIFEST.sha256 escrito: commit={manifest['commit']} · {cur} archivos")


# ─────────────────────────────────────────────────────────────────────────────
# Firma Ed25519 (o ML-DSA) del manifest — la clave privada vive FUERA del repo
# ─────────────────────────────────────────────────────────────────────────────
def _import_signing():
    """Importa la capa de firma (hcma._core.asymmetric_signature + signature_scheme).

    SOLO la usa el camino de FIRMA (`--sign`): un humano con la clave privada, fuera del runtime
    del agente. Devuelve (FA, SS) o (None, None) si no está disponible (sin `cryptography` / sin el
    paquete). La VERIFICACIÓN (`--check`) NO pasa por acá: usa `_verify_inline` (issue #182).
    """
    try:
        if ROOT not in sys.path:
            sys.path.insert(0, ROOT)
        from hcma._core import asymmetric_signature as FA
        from hcma._core import signature_scheme as SS
        return FA, SS
    except Exception:
        return None, None


def _attest_key_path():
    return os.environ.get("HCMA_ATTEST_KEY") or DEFAULT_ATTEST_KEY


def _signature_payload(manifest):
    """Qué entra en la firma: TODO el manifest (schema + commit + files). Un cambio en cualquier
    archivo, o en el commit registrado, invalida la firma."""
    return {"schema": manifest.get("schema"), "commit": manifest.get("commit"),
            "files": manifest.get("files", {})}


def _fingerprint(pub_hex):
    """sha256 de la clave pública (bytes). Es el ancla de confianza OUT-OF-BAND."""
    return hashlib.sha256(bytes.fromhex(pub_hex)).hexdigest()


# ─────────────────────────────────────────────────────────────────────────────
# Verificación INLINE (issue #182): el verificador NO importa hcma._core.* (que vive
# DENTRO del árbol verificado y un atacante con escritura podría parchear para que
# siempre valide). Reimplementa el check de clave pública con `cryptography` (dep
# externa instalada, no nuestro código). El esquema se infiere por la longitud de la
# clave pública del .sig, NUNCA por HCMA_SIGNATURE_SCHEME (que un atacante podría fijar).
# ─────────────────────────────────────────────────────────────────────────────
# Longitudes de clave pública (bytes) → esquema (FIPS 204 ML-DSA niveles + ed25519 legacy).
_PUB_LEN_SCHEMES = {32: "ed25519", 1312: "mldsa44", 1952: "mldsa65", 2592: "mldsa87"}


def _action_message(domain, payload):
    """Serialización canónica firmada: espejo de asymmetric_signature.action_message con
    domain-separation SIEMPRE activa (comportamiento de runtime; un firmado sin dominio sería una
    configuración rota que acá se rechaza fail-closed)."""
    body = json.dumps(payload, sort_keys=True, ensure_ascii=False, allow_nan=False)
    return f"{domain}::{body}".encode("utf-8")


def _public_key_from_bytes(pub_bytes):
    """Devuelve el objeto de clave pública de `cryptography` para el esquema inferido por la
    longitud de `pub_bytes`. Levanta ValueError si la longitud no corresponde a ningún esquema;
    devuelve None si el esquema existe pero no se puede cargar acá (p.ej. ML-DSA sin `cryptography`
    >= 45)."""
    from cryptography.hazmat.primitives.asymmetric import ed25519
    n = len(pub_bytes)
    if n == 32:
        return ed25519.Ed25519PublicKey.from_public_bytes(pub_bytes)
    if n not in _PUB_LEN_SCHEMES:
        raise ValueError(f"longitud de clave pública no reconocida: {n} bytes")
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa
    except ImportError:
        mldsa = None
    if mldsa is None:
        return None
    if n == 1312:
        return mldsa.MLDSA44PublicKey.from_public_bytes(pub_bytes)
    if n == 1952:
        return mldsa.MLDSA65PublicKey.from_public_bytes(pub_bytes)
    if n == 2592:
        return mldsa.MLDSA87PublicKey.from_public_bytes(pub_bytes)
    raise ValueError(f"longitud de clave pública no reconocida: {n} bytes")


def _verify_inline(pub_bytes, message, signature_bytes):
    """Verifica `signature_bytes` sobre `message` con `pub_bytes`, sin importar hcma._core.*.

    Devuelve True (válida), False (inválida) o None (no se pudo verificar acá: sin ML-DSA)."""
    from cryptography.exceptions import InvalidSignature
    try:
        key = _public_key_from_bytes(pub_bytes)
    except (ValueError, TypeError):
        return False
    if key is None:
        return None
    try:
        key.verify(signature_bytes, message)
        return True
    except (ValueError, InvalidSignature):
        return False


def sign(manifest_path=None, sig_path=None, private_key_path=None):
    """Firma el manifest bajo el dominio `attestacion` y escribe `sig_path` (JSON autodescriptivo).

    Devuelve el dict de la firma {schema, commit, domain, firma, pub}. Levanta si no hay clave o
    si no está disponible la capa de firma (cryptography / paquete hcma)."""
    manifest_path = manifest_path or MANIFEST
    sig_path = sig_path or SIG
    FA, _SS = _import_signing()
    if FA is None:
        raise RuntimeError(
            "firmar requiere el paquete hcma + cryptography (pip install -e .[full])")
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = json.load(f)
    payload = _signature_payload(manifest)
    key_path = private_key_path or _attest_key_path()
    if not os.path.isfile(key_path):
        raise FileNotFoundError(
            f"no existe la privada de atestación en {key_path}. Generala UNA vez (fuera del repo) "
            f"y fijá su ruta con HCMA_ATTEST_KEY si usás otra ubicación:\n"
            f"  python3 -c \"from hcma._core import asymmetric_signature as FA; "
            f"import os; p, u = FA.generate_key_pair(); "
            f"os.makedirs(os.path.dirname('{key_path}'), exist_ok=True); "
            f"open('{key_path}','wb').write(p); open('{key_path}.pub','w').write(u+'\\n')\"")
    with open(key_path, "rb") as f:
        priv_pem = f.read()
    signature = FA.sign(ATTEST_DOMAIN, payload, private_key_bytes=priv_pem)
    pub = FA.derive_public_hex(priv_pem)
    sig = {"schema": 1, "commit": manifest.get("commit"), "domain": ATTEST_DOMAIN,
           "firma": signature, "pub": pub}
    with open(sig_path, "w", encoding="utf-8") as f:
        json.dump(sig, f, sort_keys=True, indent=1)
    return sig


def verify_signature(manifest, sig_path=None):
    """Verifica la firma sobre `manifest` contra la clave pública del .sig. Nunca lanza.

    Devuelve {firmada, valida, pub, fingerprint, error}. `valida` es True/False/None (None = no se
    pudo verificar acá, p.ej. sin cryptography; NO es un PASS)."""
    sig_path = sig_path or SIG
    out = {"firmada": False, "valida": None, "pub": None, "fingerprint": None, "error": None}
    if not os.path.isfile(sig_path):
        return out
    out["firmada"] = True
    try:
        with open(sig_path, "r", encoding="utf-8") as f:
            sig = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        out["valida"] = False
        out["error"] = f"archivo de firma ilegible: {e}"
        return out
    signature = sig.get("firma")
    pub = sig.get("pub")
    if not (isinstance(signature, str) and isinstance(pub, str)):
        out["valida"] = False
        out["error"] = "archivo de firma malformado (falta firma/pub)"
        return out
    out["pub"] = pub
    try:
        out["fingerprint"] = _fingerprint(pub)
    except ValueError:
        out["valida"] = False
        out["error"] = "clave pública no es hex válido"
        return out
    # Verificación INLINE (issue #182): NO se importa el shim hcma._core.* del árbol (un atacante
    # con escritura podría parchear asymmetric_signature.verify / signature_scheme.verify para que
    # siempre devuelva True). Se verifica con `cryptography` directamente, infiriendo el esquema por
    # la longitud de la clave pública del .sig.
    try:
        msg = _action_message(ATTEST_DOMAIN, _signature_payload(manifest))
        pub_bytes = bytes.fromhex(pub)
        sig_bytes = bytes.fromhex(signature)
    except ValueError as e:
        out["valida"] = False
        out["error"] = f"firma o clave pública no es hex válido: {e}"
        return out
    ok = _verify_inline(pub_bytes, msg, sig_bytes)
    if ok is None:
        out["valida"] = None
        out["error"] = "no verificada acá (falta cryptography o soporte ML-DSA)"
        return out
    out["valida"] = ok
    if not ok:
        out["error"] = "la firma no verifica (manifest cambiado o clave ajena)"
    return out


def _print_signature_status(sig):
    if not sig["firmada"]:
        print("ℹ️  manifest SIN FIRMA — solo detecta deriva accidental, no un atacante con escritura "
              "al repo (firmá con --sign)")
        return
    if sig["valida"] is True:
        print(f"✅ FIRMA VÁLIDA — manifest firmado; fingerprint de la clave pública = "
              f"{sig['fingerprint']}")
    elif sig["valida"] is False:
        print(f"❌ FIRMA INVÁLIDA — {sig['error']} (fingerprint = {sig['fingerprint']})")
    else:
        print(f"⚠️  FIRMA NO VERIFICADA — {sig['error']} (fingerprint = {sig['fingerprint']})")


_HEX64_CHARS = frozenset("0123456789abcdef")


def _is_hex64(s):
    return isinstance(s, str) and len(s) == 64 and all(c in _HEX64_CHARS for c in s)


def _validate_manifest_entries(recorded):
    """Fail-closed validation of manifest keys and SHA-256 digests (#289 / V44)."""
    if not isinstance(recorded, dict):
        return ["MANIFEST MALFORMADO: 'files' no es un objeto JSON"]
    problems = []
    for rel, h in sorted(recorded.items(), key=lambda kv: str(kv[0])):
        if not isinstance(rel, str) or not rel or "\x00" in rel or "\\" in rel or os.path.isabs(rel):
            problems.append(f"RUTA INVÁLIDA EN MANIFEST: {rel!r}")
            continue
        parts = rel.split("/")
        if any(seg in ("", ".", "..") for seg in parts) or os.path.normpath(rel).replace("\\", "/") != rel:
            problems.append(f"RUTA INVÁLIDA EN MANIFEST: {rel!r}")
            continue
        if not _is_hex64(h):
            problems.append(f"HASH INVÁLIDO EN MANIFEST: {rel} ({h!r})")
    return problems


def check(require_signature=False, pin=None):
    if not os.path.isfile(MANIFEST):
        print("❌ no existe MANIFEST.sha256; corré --generate", file=sys.stderr)
        return 2
    try:
        with open(MANIFEST, encoding="utf-8") as f:
            manifest = json.load(f)
    except (OSError, json.JSONDecodeError) as e:
        print(f"❌ MANIFEST.sha256 ilegible o malformado: {e}", file=sys.stderr)
        return 1
    if not isinstance(manifest, dict):
        print("❌ MANIFEST.sha256 malformado (raíz no es objeto JSON)", file=sys.stderr)
        return 1
    recorded = manifest.get("files", {})
    problems = _validate_manifest_entries(recorded)
    actual = _scan()
    if isinstance(recorded, dict):
        for rel, h in sorted(recorded.items(), key=lambda kv: str(kv[0])):
            if not isinstance(rel, str):
                continue
            if rel not in actual:
                problems.append(f"FALTA: {rel}")
            elif str(actual[rel]).startswith("ANOMALY:"):
                problems.append(f"ANOMALÍA ({actual[rel]}): {rel}")
            elif actual[rel] != h:
                problems.append(f"MODIFICADO: {rel}")
        for rel in sorted(actual):
            if rel not in recorded:
                if str(actual[rel]).startswith("ANOMALY:"):
                    problems.append(f"ANOMALÍA ({actual[rel]}): {rel}")
                else:
                    problems.append(f"NUEVO (no en manifest): {rel}")
    if problems:
        for p in problems:
            print("  ❌ " + p)
        print(f"DRIFT: {len(problems)} archivos difieren del manifest (commit {manifest.get('commit')})")
        return 1
    # Integridad de archivos OK. La firma distingue "deriva" de "atacante".
    # (se pasa SIG explícito, no por default, para que un monkeypatch de mod.SIG en tests funcione)
    sig = verify_signature(manifest, sig_path=SIG)
    _print_signature_status(sig)
    # PIN (ancla out-of-band): si se fija, un desajuste de fingerprint es un atacante (clave
    # reemplazada por quien regeneró el manifest). Antes era solo comparar 64 hex a ojo.
    if pin:
        pin = pin.strip().lower()
        fp = sig.get("fingerprint")
        # (fix) si se exige un pin pero no hay fingerprint (firma ausente o sin clave pública),
        # hay que fallar: antes `sig.get("fingerprint") and ...` dejaba pasar un --pin sin firma
        # (falsa tranquilidad). El pin es una ancla OUT-OF-BAND: sin fingerprint no hay nada que anclar.
        if not fp:
            print(f"❌ PIN ESPERADO ({pin}) pero no hay fingerprint: firma ausente o sin clave pública")
            return 3
        if fp != pin:
            print(f"❌ PIN MISMATCH: fingerprint de la clave = {fp} ≠ pin esperado {pin}")
            return 3
    if sig["firmada"] and sig["valida"] is False:
        return 3
    if require_signature and not sig["firmada"]:
        print("❌ FIRMA REQUERIDA: MANIFEST.sha256.sig ausente (corré --sign)")
        return 3
    print(f"✅ ATTEST OK: {len(actual)} archivos coinciden con el manifest (commit {manifest.get('commit')})")
    return 0


def main(argv):
    ap = argparse.ArgumentParser()
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--generate", action="store_true")
    g.add_argument("--sign", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--require-signature", action="store_true",
                    help="con --check: exit 3 si MANIFEST.sha256.sig está ausente")
    ap.add_argument("--pin", default=os.environ.get("HCMA_ATTEST_PUB_FP", ""),
                    help="fingerprint esperado (sha256 de la clave pública); desajuste => exit 3")
    ap.add_argument("--root", default=None,
                    help="auditar un árbol DISTINTO del directorio del script: una copia out-of-tree "
                         "(tag previo / copia vendorizada / auditor) verifica el repo objetivo (#182)")
    a = ap.parse_args(argv)
    if a.root:
        _set_root(a.root)
    if a.generate:
        generate()
        return 0
    if a.sign:
        generate()
        try:
            sig = sign()
        except (RuntimeError, FileNotFoundError) as e:
            print(f"❌ {e}", file=sys.stderr)
            return 2
        print(f"firmado: {SIG}")
        print(f"  clave pública: {sig['pub']}")
        print(f"  fingerprint (ancla out-of-band): {_fingerprint(sig['pub'])}")
        return 0
    return check(require_signature=a.require_signature, pin=(a.pin or None))


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
