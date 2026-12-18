#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""fitz_worker.py — aislamiento de fitz/pymupdf (PDFs externos) tras bwrap.

PyMuPDF (`fitz`) parsea PDFs externos o de terceros. Esas rutas corrían in-process con el UID del
gateway, exponiendo el plano de gobernanza a los CVEs de MuPDF (p. ej. CVE-2026-7233). Este módulo
mueve las operaciones DETERMINISTAS de lectura del text-layer (sin render ni LLM) a un worker que
corre dentro de `sandbox.run_sandboxed` (bwrap `--unshare-all`, sin red, sin capabilities, rootfs
read-only), con RLIMIT_CPU/RLIMIT_AS de contención extra.

El worker es stdlib + fitz únicamente (NO importa prototype/LLM/red). El proceso anfitrión solo
orquesta: copia el PDF al run_dir, invoca al worker y parsea el JSON de stdout (fail-closed).

Operaciones cubiertas (text-layer, deterministas):
  - parse_pdf       → texto + tablas        (hcma_ingest.parse_pdf)
  - text_from_pdf   → texto plano           (ingest_books._text_from_pdf)
  - extract_lines   → líneas por palabras   (extract_local.extract_lines)
  - fallback_pdf    → líneas candidatas     (extraction._fallback_pdf)

Fuera de alcance (render → imágenes, segunda pasada): `extraction._vision`,
`extract_pdf_formulas.extract_ecuaciones` y `glyph_atlas._render_gid` (SVG→pixmap interno). Esas
rutas siguen usando fitz in-process; ver docs/cve_rotation.md y docs/tool_isolation.md.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

_FITZ_CPU = int(os.environ.get("HCMA_FITZ_CPU_SEG", "120"))     # segundos de CPU (RLIMIT_CPU)
_FITZ_MEM_MIB = int(os.environ.get("HCMA_FITZ_MEM_MIB", "2048"))  # MiB de address space (RLIMIT_AS)
_FITZ_TIMEOUT = float(os.environ.get("HCMA_FITZ_TIMEOUT_SEG", "180"))  # wall-clock


class FitZError(RuntimeError):
    """fitz/pymupdf no disponible, bwrap ausente o worker fallido (denegación fail-closed)."""


# Regex del fallback de ecuaciones (idéntica a la que usaba extraction._fallback_pdf).
_RE_FALLBACK = re.compile(r"[=×÷√∑∫±·]|[α-ωΑ-Ω]|\b(MPa|kN|mm|cm|m²|mm²|kPa)\b")


# ── operaciones puras (corren DENTRO del sandbox, sobre un fitz.Document ya abierto) ────────────
def _parse_pdf(doc):
    text, tables = [], []
    for page in doc:
        text.append(page.get_text())
        for t in page.find_tables():
            tables.append(t.extract())
    return {"paginas": doc.page_count, "texto": "\n".join(text),
            "tablas": tables, "n_tablas": len(tables)}


def _text_from_pdf(doc):
    return {"paginas": doc.page_count, "texto": "\n".join(p.get_text() for p in doc)}


def _extract_lines(doc, paginas):
    by_page = {}
    for i in paginas:
        lines = {}
        for w in doc[i].get_text("words"):
            x0, y0, x1, y1, text, block, line_no, wn = w
            lines.setdefault((block, line_no), []).append((x0, text))
        by_page[i + 1] = []
        for (_b, _l), ws in sorted(lines.items(), key=lambda kv: kv[0]):
            ws.sort(key=lambda t: t[0])
            by_page[i + 1].append(" ".join(t for _, t in ws).strip())
    return by_page


def _fallback_pdf(doc):
    lines = []
    for page in doc:
        for l in page.get_text().splitlines():
            if _RE_FALLBACK.search(l):
                lines.append(l)
    return {"motor": "fallback_texto", "calidad": "baja",
            "ecuaciones_candidatas": lines[:50], "nota":
            "Ecuaciones reconstruidas de la capa de texto del PDF (se pierde la estructura "
            "simbólica). Para exactitud usar LaTeX (camino 1) o un OCR matemático real."}


# ── worker (CHILD) ───────────────────────────────────────────────────────────────────────────────
def _subprocess_worker():
    """Lee {op, path, ...} de stdin, ejecuta la operación fitz y escribe {ok, ...} a stdout.

    RLIMIT_CPU/RLIMIT_AS ya vienen aplicados (vía _FITZ_WORKER_SRC). Nunca emite stacktrace:
    cualquier fallo se reporta como {ok:False, error:...} con exit code != 0."""
    try:
        payload = json.load(sys.stdin)
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"payload inválido: {e}"}))
        sys.exit(1)
    op = payload.get("op")
    path = payload.get("path")
    if not isinstance(path, str) or not path:
        sys.stdout.write(json.dumps({"ok": False, "error": "path ausente o inválido"}))
        sys.exit(1)
    try:
        import fitz  # noqa: F401  (resuelto vía sys.path: site-packages ro-bound)
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"fitz/pymupdf no importable: {e!r}"}))
        sys.exit(1)
    try:
        doc = fitz.open(path)
        try:
            if op == "parse_pdf":
                out = _parse_pdf(doc)
            elif op == "text_from_pdf":
                out = _text_from_pdf(doc)
            elif op == "extract_lines":
                out = {"by_page": _extract_lines(doc, payload.get("paginas") or [])}
            elif op == "fallback_pdf":
                out = _fallback_pdf(doc)
            else:
                raise FitZError(f"operación desconocida: {op!r}")
        finally:
            doc.close()
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"{type(e).__name__}: {e}"}))
        sys.exit(1)
    sys.stdout.write(json.dumps({"ok": True, **out}))


_FITZ_WORKER_SRC = (
    "import resource, json, sys\n"
    "cpu, mem, scripts, sp = json.loads(sys.argv[1])\n"
    "resource.setrlimit(resource.RLIMIT_CPU, (int(cpu), int(cpu)))\n"
    "resource.setrlimit(resource.RLIMIT_AS, (int(mem), int(mem)))\n"
    "sys.path.insert(0, sp)\n"
    "sys.path.insert(0, scripts)\n"
    "import fitz_worker\n"
    "fitz_worker._subprocess_worker()\n"
)


# ── cliente (HOST): orquesta bwrap, copia el PDF y parsea el JSON (fail-closed) ─────────────────
def _run_fitz(op, path, **kwargs):
    """Ejecuta la operación `op` sobre `path` dentro de bwrap. Devuelve el dict de resultado
    (sin la clave "ok") o lanza FitZError ante cualquier fallo (bwrap ausente, fitz ausente,
    timeout, VCS STRICT, error del worker)."""
    # import perezoso: mantiene el worker (stdlib-only) sin acoplar el módulo a sandbox/vcs.
    from sandbox import run_sandboxed, sandbox_available, python_site_packages
    from vcs import ExecutionBlocked
    if not sandbox_available():
        raise FitZError("fitz: bwrap no disponible (sandbox fail-closed)")
    sp = python_site_packages()
    if not sp:
        raise FitZError("fitz/pymupdf no disponible (fail-closed)")
    scripts = os.path.dirname(os.path.abspath(__file__))
    mem = _FITZ_MEM_MIB * 1024 * 1024  # RLIMIT_AS se fija en BYTES
    arg = json.dumps([_FITZ_CPU, mem, scripts, sp])

    # El worker necesita importar fitz (dependencia third-party). A diferencia de calculator/skill_lib
    # (stdlib-only → python_interpreter()=/usr/bin/python3), acá usamos el MISMO intérprete del host
    # (sys.executable), que ya importó fitz en python_site_packages(), y montamos su prefix para poder
    # ejecutarlo. En CI, setup-python deja el intérprete + fitz bajo /opt/hostedtoolcache (fuera de
    # los mounts base /usr /lib /lib64 /bin); ro-bind de ese prefix lo hace ejecutable y cargable.
    interpreter = sys.executable
    base_prefix = getattr(sys, "base_prefix", None) or sys.prefix
    ro_bind = [(scripts, scripts), (sp, sp)]
    env = {}

    def _already_mounted(p):
        # Ya cubierto por los mounts base de _command (/usr /lib /lib64 /bin), con o sin barra final.
        return any(p == m or p.startswith(m + "/") for m in ("/usr", "/lib", "/lib64", "/bin"))

    for prefix in {sys.prefix, base_prefix}:
        if prefix and not _already_mounted(prefix):
            ro_bind.append((prefix, prefix))
    if base_prefix and not _already_mounted(base_prefix):
        env["LD_LIBRARY_PATH"] = os.path.join(base_prefix, "lib")

    run_dir = tempfile.mkdtemp(prefix="hcma-fitz-")
    try:
        basename = os.path.basename(path) or "input.pdf"
        shutil.copyfile(path, os.path.join(run_dir, basename))
        payload = json.dumps({"op": op, "path": os.path.join("/work", basename), **kwargs})
        r = run_sandboxed(
            run_dir,
            [interpreter, "-c", _FITZ_WORKER_SRC, arg],
            ro_bind=ro_bind,
            env=env,
            timeout=_FITZ_TIMEOUT,
            input=payload,
        )
    except subprocess.TimeoutExpired:
        raise FitZError("fitz: límite de tiempo excedido (subproceso)")
    except ExecutionBlocked as e:
        # STRICT: el gate VCS rechazó la ejecución. Mismo contrato fail-closed (no rompe callers).
        raise FitZError(f"fitz: ejecución bloqueada por VCS: {e}")
    except OSError as e:
        raise FitZError(f"fitz: no se pudo preparar el PDF: {e!r}")
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
    if r.returncode != 0:
        err = None
        try:
            err = json.loads(r.stdout or "").get("error")
        except Exception:
            pass
        detail = err or (r.stderr or "").strip()[-500:] or f"subproceso falló (rc={r.returncode})"
        raise FitZError(f"fitz: {detail}")
    try:
        data = json.loads(r.stdout or "")
    except Exception:
        raise FitZError("fitz: respuesta inválida del subproceso")
    if not data.get("ok"):
        raise FitZError(data.get("error") or "fitz: error del worker")
    data.pop("ok", None)
    return data


def parse_pdf(path):
    """Texto + tablas de un PDF externo, aislado en bwrap. Equivale a hcma_ingest.parse_pdf."""
    return _run_fitz("parse_pdf", path)


def text_from_pdf(path):
    """Texto plano de un PDF externo, aislado en bwrap. Equivale a ingest_books._text_from_pdf."""
    return _run_fitz("text_from_pdf", path)


def extract_lines(path, paginas):
    """Líneas reconstruidas (por palabras) de un PDF externo, aislado en bwrap. Devuelve
    {pagina(1-based): [linea, ...]}. Equivale a extract_local.extract_lines."""
    data = _run_fitz("extract_lines", path, paginas=paginas)
    return {int(k): v for k, v in data.get("by_page", {}).items()}


def fallback_pdf(path):
    """Líneas candidatas a ecuación (text-layer), aislado en bwrap. Equivale a extraction._fallback_pdf."""
    return _run_fitz("fallback_pdf", path)
