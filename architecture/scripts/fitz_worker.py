#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""fitz_worker.py — aislamiento de fitz/pymupdf (PDFs externos) tras bwrap.

PyMuPDF (`fitz`) parsea PDFs externos o de terceros. Esas rutas corrían in-process con el UID del
gateway, exponiendo el plano de gobernanza a los CVEs de MuPDF (p. ej. CVE-2026-7233). Este módulo
mueve las operaciones DETERMINISTAS (lectura del text-layer + render a imagen, sin LLM) a un worker
que corre dentro de `sandbox.run_sandboxed` (bwrap `--unshare-all`, sin red, sin capabilities, rootfs
read-only), con RLIMIT_CPU/RLIMIT_AS de contención extra.

El worker es stdlib + fitz únicamente (NO importa prototype/LLM/red). El proceso anfitrión solo
orquesta: copia el PDF al run_dir, invoca al worker y parsea el JSON de stdout (fail-closed).

Operaciones cubiertas (text-layer + render, deterministas):
  - parse_pdf       → texto + tablas          (hcma_ingest.parse_pdf)
  - text_from_pdf   → texto plano             (ingest_books._text_from_pdf)
  - extract_lines   → líneas por palabras     (extract_local.extract_lines)
  - fallback_pdf    → líneas candidatas       (extraction._fallback_pdf)
  - detect_pages    → ranking de páginas      (extract_pdf_formulas.detectar_paginas)
  - render_pages    → páginas a PNG           (extraction._vision)
  - render_math     → páginas+regiones a PNG  (extract_pdf_formulas.extract_ecuaciones)
  - render_svg      → SVG a pixmap gris       (glyph_atlas._render_gid)
"""
import base64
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


# ── render (segunda pasada #198): detección de páginas/regiones + render a PNG ────────────
# Regex de símbolos matemáticos (idéntica a extract_pdf_formulas.RE_MATEMATICA).
_RE_MATEMATICA = re.compile(
    r"[=≠≈<≤>≥×÷±∓·⋅√∛∜∑∏∫∂∇∞∈∉⊂⊆∪∩∅∧∨⊕⊗⊥∥∠→⇒↔−⁄°"
    r"α-ωΑ-Ωℓ]"
    r"|\b(?:MPa|GPa|kPa|kN|MN|mm|cm|m²|mm²|cm²|m³|kg|kgf|Pa|Hz|°C)\b"
)
_PAD_REGION = 18.0
_MERGE_MARGIN = 20.0
_MAX_REGIONS_BY_PAGE = 10


def _densidad_matematica(text):
    return len(_RE_MATEMATICA.findall(text))


def _is_source_math(name):
    name = (name or "").lower()
    return any(s in name for s in ("math", "cmsy", "cmmi", "mtextra", "stix", "xits", "latinmodern"))


def _has_source_math(page):
    return any(_is_source_math(f[3]) for f in page.get_fonts())


def _ratio_pua(text):
    if not text:
        return 0.0
    return sum(1 for ch in text if 0xE000 <= ord(ch) <= 0xF8FF or ch == "\ufffd") / len(text)


def _detect_pages(doc, max_paginas):
    scored = []
    for i, p in enumerate(doc):
        text = p.get_text()
        score = _densidad_matematica(text)
        if _has_source_math(p):
            score += 10
        if _ratio_pua(text) > 0.02:
            score += 10
        if score > 0:
            scored.append((score, i))
    scored.sort(reverse=True)
    return [i for _, i in scored[:max_paginas]]


def _detect_regions(doc, page_index, pad=_PAD_REGION, margin=_MERGE_MARGIN):
    """Cajas que encierran las matemáticas de la página (geometry interna, solo para clip)."""
    import fitz  # noqa: F401  (resuelto dentro del worker)
    page = doc[page_index]
    lines = []
    for b in page.get_text("dict").get("blocks", []):
        if b.get("type") != 0:
            continue
        for l in b.get("lines", []):
            spans = l.get("spans", [])
            text = "".join(s.get("text", "") for s in spans)
            if _RE_MATEMATICA.search(text) or _ratio_pua(text) > 0.2:
                lines.append(fitz.Rect(l["bbox"]))
    if not lines:
        return []

    rects = [fitz.Rect(r.x0 - pad, r.y0 - pad, r.x1 + pad, r.y1 + pad) for r in lines]
    n = len(rects)
    parent = list(range(n))

    def find(a):
        while parent[a] != a:
            parent[a] = parent[parent[a]]
            a = parent[a]
        return a

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for i in range(n):
        for j in range(i + 1, n):
            r, s = rects[i], rects[j]
            if (r.x0 <= s.x1 + margin and s.x0 <= r.x1 + margin and
                    r.y0 <= s.y1 + margin and s.y0 <= r.y1 + margin):
                union(i, j)

    groups = {}
    for i in range(n):
        groups.setdefault(find(i), []).append(rects[i])

    page_rect = page.rect
    out = []
    for g in groups.values():
        r = fitz.Rect(min(x.x0 for x in g), min(x.y0 for x in g),
                      max(x.x1 for x in g), max(x.y1 for x in g)) & page_rect
        if not r.is_empty:
            out.append(r)
    out = [r for r in out if not any(s.contains(r) and s != r for s in out)]
    out.sort(key=lambda r: (r.y0, r.x0))
    return out


def _render_pages(doc, paginas, dpi):
    if paginas is None:
        paginas = list(range(min(doc.page_count, 6)))  # default de _vision
    images = []
    for i in paginas:
        if 0 <= i < doc.page_count:
            pix = doc[i].get_pixmap(dpi=dpi)
            images.append({"page": i, "png_b64": base64.b64encode(pix.tobytes("png")).decode(),
                           "width": pix.width, "height": pix.height})
    return {"paginas": paginas, "page_count": doc.page_count, "images": images}


def _render_math(doc, paginas, max_paginas, dpi, recortar):
    if paginas is None:
        paginas = _detect_pages(doc, max_paginas)
    imagenes = []
    areas = {"pagina_completa": 0.0, "recortada": 0.0, "paginas_recortadas": 0}
    for i in paginas:
        if not (0 <= i < doc.page_count):
            continue
        page = doc[i]
        regiones = _detect_regions(doc, i) if recortar else []
        if regiones and len(regiones) <= _MAX_REGIONS_BY_PAGE:
            areas["paginas_recortadas"] += 1
            for ri, rect in enumerate(regiones):
                pix = page.get_pixmap(clip=rect, dpi=dpi)
                imagenes.append({"page": i, "region": ri,
                                 "png_b64": base64.b64encode(pix.tobytes("png")).decode(),
                                 "area": rect.width * rect.height})
                areas["recortada"] += rect.width * rect.height
        else:
            pix = page.get_pixmap(dpi=dpi)
            imagenes.append({"page": i, "region": None,
                             "png_b64": base64.b64encode(pix.tobytes("png")).decode(),
                             "area": page.rect.width * page.rect.height})
            areas["pagina_completa"] += page.rect.width * page.rect.height
    return {"paginas": paginas, "imagenes": imagenes, "areas": areas}


def _render_svg(svg, cell):
    import fitz  # noqa: F401
    doc = fitz.open(stream=svg.encode(), filetype="svg")
    try:
        pix = doc[0].get_pixmap(matrix=fitz.Matrix(1, 1), colorspace=fitz.csGRAY, alpha=False)
        return {"width": pix.width, "height": pix.height,
                "samples_b64": base64.b64encode(pix.samples).decode()}
    finally:
        doc.close()


# ── worker (CHILD) ───────────────────────────────────────────────────────────────────────────────
def _subprocess_worker():
    """Lee {op, path|svg, ...} de stdin, ejecuta la operación fitz y escribe {ok, ...} a stdout.

    RLIMIT_CPU/RLIMIT_AS ya vienen aplicados (vía _FITZ_WORKER_SRC). Nunca emite stacktrace:
    cualquier fallo se reporta como {ok:False, error:...} con exit code != 0."""
    try:
        payload = json.load(sys.stdin)
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"payload inválido: {e}"}))
        sys.exit(1)
    op = payload.get("op")
    try:
        import fitz  # noqa: F401  (resuelto vía sys.path: site-packages ro-bound)
    except Exception as e:
        sys.stdout.write(json.dumps({"ok": False, "error": f"fitz/pymupdf no importable: {e!r}"}))
        sys.exit(1)
    try:
        if op == "render_svg":
            svg = payload.get("svg")
            if not isinstance(svg, str):
                raise FitZError("render_svg requiere svg str")
            out = _render_svg(svg, payload.get("cell", 64))
        else:
            path = payload.get("path")
            if not isinstance(path, str) or not path:
                raise FitZError("path ausente o inválido")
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
                elif op == "detect_pages":
                    out = {"paginas": _detect_pages(doc, payload.get("max_paginas", 8))}
                elif op == "render_pages":
                    out = _render_pages(doc, payload.get("paginas"), payload.get("dpi", 150))
                elif op == "render_math":
                    out = _render_math(doc, payload.get("paginas"), payload.get("max_paginas", 8),
                                       payload.get("dpi", 150), payload.get("recortar", True))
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
def _run_fitz_worker(payload, path=None):
    """Corre el worker fitz en bwrap con `payload` (dict). Si `path` es dado, lo copia al run_dir
    y setea payload['path'] = /work/<basename>. Devuelve el dict de resultado (sin 'ok') o lanza
    FitZError ante cualquier fallo (bwrap ausente, fitz ausente, timeout, VCS STRICT, error worker)."""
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
        if path:
            basename = os.path.basename(path) or "input.pdf"
            shutil.copyfile(path, os.path.join(run_dir, basename))
            payload = dict(payload)
            payload["path"] = os.path.join("/work", basename)
        r = run_sandboxed(
            run_dir,
            [interpreter, "-c", _FITZ_WORKER_SRC, arg],
            ro_bind=ro_bind,
            env=env,
            timeout=_FITZ_TIMEOUT,
            input=json.dumps(payload),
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


def _run_fitz(op, path, **kwargs):
    """Operación sobre un PDF externo (path) dentro de bwrap."""
    return _run_fitz_worker({"op": op, **kwargs}, path=path)


def render_svg(svg, cell=64):
    """Rasteriza un SVG (string) a pixmap gris dentro de bwrap. Devuelve {width, height, samples_b64}."""
    return _run_fitz_worker({"op": "render_svg", "svg": svg, "cell": cell})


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


def detect_pages(path, max_paginas=8):
    """Índices (0-based) de las páginas con mayor señal matemática, aislado en bwrap."""
    return _run_fitz("detect_pages", path, max_paginas=max_paginas)["paginas"]


def render_pages(path, paginas=None, dpi=150):
    """Renderiza páginas completas a PNG base64 dentro de bwrap. `paginas=None` => primeras 6.
    Devuelve {paginas, page_count, images: [{page, png_b64, width, height}]}."""
    return _run_fitz("render_pages", path, paginas=paginas, dpi=dpi)


def render_math(path, paginas=None, max_paginas=8, dpi=150, recortar=True):
    """Detección de páginas + regiones + render a PNG base64 dentro de bwrap.
    Devuelve {paginas, imagenes: [{page, region, png_b64, area}], areas}."""
    return _run_fitz("render_math", path, paginas=paginas, max_paginas=max_paginas,
                     dpi=dpi, recortar=recortar)
