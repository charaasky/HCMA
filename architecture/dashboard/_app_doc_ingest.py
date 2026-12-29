# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""SSRF-pinned URL/HTML/PDF text extraction, book reference chunking, and cortex ingestion."""
import base64
import html
import http.client
import ipaddress
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import urllib.request
from urllib.parse import urlparse

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
if SCRIPTS not in sys.path:
    sys.path.insert(0, SCRIPTS)

import llm_gateway  # noqa: E402

_APP_MOD = None


def _bind_app(mod):
    global _APP_MOD
    _APP_MOD = mod


def _app():
    return _APP_MOD or sys.modules.get("app") or sys.modules[__name__]


MAX_PDF_CHARS = int(os.environ.get("HCMA_DASH_PDF_CHARS", "30000"))
MAX_PDF_BYTES = int(os.environ.get("HCMA_DASH_PDF_BYTES", str(20 * 1024 * 1024)))


def _extract_pdf_text(data_b64):
    """Extracts text from a PDF (base64) via pdftotext (poppler-utils), aislado en bwrap.

    The chat attaches PDFs (those produced by HCMA or any other); the extracted text is injected as
    document context (NOT as memory). It is capped to MAX_PDF_CHARS to avoid blowing the LLM context.
    pdftotext corre dentro de `sandbox.run_sandboxed` (fail-closed): sin bwrap ni pdftotext NO se
    parsea el PDF en el proceso del dashboard."""
    if not data_b64:
        return "", "sin datos (archivo vacío)"
    try:
        raw = base64.b64decode(data_b64)
    except Exception as e:
        return "", f"invalid base64: {e}"
    if len(raw) > MAX_PDF_BYTES:
        return "", f"PDF demasiado grande (máx {MAX_PDF_BYTES // (1024*1024)} MB)"
    try:
        from sandbox import run_sandboxed, sandbox_available
    except Exception as e:
        return "", f"aislamiento pdftotext no disponible: {e}"
    if not sandbox_available():
        return "", "bwrap no disponible (aislamiento pdftotext fail-closed)"
    if not shutil.which("pdftotext"):
        return "", "pdftotext no está instalado (poppler-utils)"
    run_dir = tempfile.mkdtemp(prefix="hcma-pdftxt-")
    try:
        with open(os.path.join(run_dir, "in.pdf"), "wb") as f:
            f.write(raw)
        r = run_sandboxed(run_dir, ["pdftotext", "-layout", "/work/in.pdf", "-"],
                          timeout=60)
    except subprocess.TimeoutExpired:
        return "", "pdftotext agotó el tiempo de extracción"
    except Exception as e:
        return "", f"extracción de PDF: {e}"
    finally:
        shutil.rmtree(run_dir, ignore_errors=True)
    if r.returncode != 0:
        return "", (r.stderr or "pdftotext no pudo leer el PDF").strip()[:300]
    return r.stdout[:MAX_PDF_CHARS], ""


MAX_URL_CHARS = int(os.environ.get("HCMA_DASH_URL_CHARS", "30000"))
MAX_URL_BYTES = int(os.environ.get("HCMA_DASH_URL_BYTES", str(2 * 1024 * 1024)))


def _decode_text(raw):
    for enc in ("utf-8", "latin-1"):
        try:
            return raw.decode(enc)
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", "replace")


def _strip_html(text):
    t = re.sub(r"<script[\s\S]*?</script>", " ", text, flags=re.IGNORECASE)
    t = re.sub(r"<style[\s\S]*?</style>", " ", t, flags=re.IGNORECASE)
    t = re.sub(r"<[^>]+>", " ", t)
    return html.unescape(t)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Does not follow HTTP redirects: avoids forwarding to an internal host on a 30x (SSRF)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _is_private_ip(host):
    """True if `host` resolves to a loopback/private/link-local/reserved address (SSRF guard)."""
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError:
        return True  # fail-closed: if it cannot resolve, block it
    for info in infos:
        ip = info[4][0]
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            continue
        if (a.is_loopback or a.is_private or a.is_link_local or a.is_reserved
                or a.is_multicast or a.is_unspecified or not a.is_global):
            return True
    return False


class _PinnedPublicHTTPSHandler(urllib.request.HTTPSHandler):
    """HTTPS a host PÚBLICO conectándose a la IP validada (anti DNS rebinding)."""
    def https_open(self, req):
        return self.do_open(llm_gateway._PinnedHTTPSConnection, req, context=self._context)


class _PinnedPublicHTTPConnection(http.client.HTTPConnection):
    """HTTP a host PÚBLICO conectándose a la IP validada (anti DNS rebinding)."""
    def connect(self):
        host, port = self.host, self.port or 80
        addrs = llm_gateway._public_addrs(host, port)
        if not addrs:
            raise OSError("destination not allowed: %s does not resolve to public IPs" % host)
        last = None
        for ip in addrs:
            try:
                sock = socket.create_connection((ip, port), self.timeout, self.source_address)
                break
            except OSError as e:
                last = e
        else:
            raise last
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = sock


class _PinnedPublicHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedPublicHTTPConnection, req)


def _fetch_url_text(url):
    """Downloads a URL (http/https) and returns its plain text. SSRF-aware: http/https only, se
    conecta a la IPv4 pública PINEADA (anti DNS rebinding), NO sigue redirects, con timeout y cap."""
    u = (url or "").strip()
    if not u:
        return "", "sin URL"
    p = urlparse(u)
    if p.scheme not in ("http", "https") or not p.netloc:
        return "", "URL inválida (solo http/https)"
    try:
        req = urllib.request.Request(u, headers={"User-Agent": "HCMA-dashboard/1.0"})
        # (issue #219) ProxyHandler({}) desactiva HTTP_PROXY/HTTPS_PROXY del entorno: si quedara un
        # túnel proxy activo, _PinnedHTTPSConnection saltearía el pinning DNS (rama _tunnel_host).
        opener = urllib.request.build_opener(_NoRedirect(), urllib.request.ProxyHandler({}),
                                             _PinnedPublicHTTPSHandler(),
                                             _PinnedPublicHTTPHandler())
        with opener.open(req, timeout=30) as r:
            raw = r.read(MAX_URL_BYTES + 1)
    except urllib.error.HTTPError as e:
        return "", f"HTTP {e.code} {e.reason}"
    except Exception as e:
        return "", f"no se pudo descargar: {e}"
    if len(raw) > MAX_URL_BYTES:
        return "", f"contenido demasiado grande (máx {MAX_URL_BYTES // (1024*1024)} MB)"
    text = _strip_html(_decode_text(raw))
    text = " ".join(text.split())
    return text[:MAX_URL_CHARS], ""


def _extract_document(filename, data_b64):
    """Extracts text from a document (PDF or other type) from its name and base64 data.
    Returns {tipo, texto, error}. Detects PDF by extension or by %PDF magic."""
    fname = (filename or "").lower()
    raw = None
    if data_b64:
        try:
            raw = base64.b64decode(data_b64)
        except Exception as e:
            return {"tipo": "text", "texto": "", "error": f"invalid base64: {e}"}
    is_pdf = fname.endswith(".pdf") or (raw is not None and raw[:5] == b"%PDF-")
    if is_pdf:
        text, err = _extract_pdf_text(data_b64)
        return {"tipo": "pdf", "texto": text, "error": err}
    text = _decode_text(raw) if raw is not None else ""
    if not text:
        return {"tipo": "text", "texto": "", "error": "file is empty or cannot be read as text"}
    return {"tipo": "text", "texto": text[:MAX_PDF_CHARS], "error": ""}


CHUNK_THRESHOLD = 4000  # if text exceeds this, it is stored mapped in chunks (book)


_BOOK_REF_RE = re.compile(r"^((?:[A-Za-zÁ-úÑñ0-9]+\s+)+\d+\s*:\s*\d+)")
_REF_RE_CAP = re.compile(r"^(\d+\s*:\s*\d+)")


def _reference(line):
    """Extracts a 'Book Cap:Vers' (Juan 3:16) or 'Cap:Vers' (3:16) reference at the start, or None."""
    s = (line or "").strip()
    m = _BOOK_REF_RE.match(s)
    if m:
        return m.group(1).strip()
    m = _REF_RE_CAP.match(s)
    if m:
        return m.group(1).strip()
    return None


def _chunk_text(text):
    """Splits text into STRUCTURAL chunks with coordinates (page, para) and, if applicable, a REFERENCE
    (verse / numbered section like 'Juan 3:16'). Enables positional retrieval ('page 50, third
    paragraph'), by reference ('Juan 3:16') and by content (FTS).

    Pages are marked with form-feed (\f, which pdftotext emits); within each page, paragraphs by blank
    line. If most paragraphs start with a reference, they are grouped by reference (verse structure)."""
    paginas = re.split(r"\f", text)
    parrafos = []
    for p_idx, pagina in enumerate(paginas, start=1):
        for q_idx, par in enumerate((p.strip() for p in re.split(r"\n\s*\n", pagina) if p.strip()),
                                    start=1):
            ref = _reference(par)
            text_par = par
            if ref and par.startswith(ref):
                # the reference lives in meta.ref; the body does not repeat it
                text_par = par[len(ref):].strip(" :.-")
            parrafos.append({"text": text_par, "page": p_idx, "para": q_idx, "ref": ref})
    with_ref = sum(1 for p in parrafos if p["ref"])
    if with_ref and parrafos and with_ref / len(parrafos) >= 0.5:
        chunks = []
        for p in parrafos:
            if p["ref"]:
                chunks.append(p)
            elif chunks:
                chunks[-1]["text"] += "\n" + p["text"]  # line without ref: appended to previous verse
            else:
                chunks.append(p)
        return chunks
    return parrafos


def _ingest_document(filename, data_b64, url, text, user, alcance="privado"):
    """Ingests an ORIGIN into governed memory with PROVENANCE (right to be forgotten).

    Supported: PDF (file), text/other documents (file or pasted) and WEB LINK (url).
    1) Extracts/downloads the text.
    2) Creates the root `doc:<tipo>:<sha256>` (claim, meta.tipo='documento', with the URL if applicable).
    3) If it is a LONG text (book): stores it MAPPED in chunks `chunk:<sha>:<n>` with coordinates
       (page, para), to retrieve a PORTION without bringing the whole book. If short: extracts facts
       (LLM) and writes them with `derived_from` → root, so deleting the root reaches the WHOLE tree
       (including what other users re-wrote)."""
    import hashlib as _hl
    if url:
        text_doc, err = _fetch_url_text(url)
        if err:
            return {"ok": False, "error": err}
        kind = "url"
        ident = url.strip()
        sha = _hl.sha256(ident.encode("utf-8")).hexdigest()
    elif text:
        text_doc = text[:MAX_PDF_CHARS]
        kind = "text"
        ident = text_doc
        sha = _hl.sha256(ident.encode("utf-8")).hexdigest()
    else:
        d = _extract_document(filename, data_b64)
        if d["error"]:
            return {"ok": False, "error": d["error"]}
        text_doc = d["texto"]
        kind = d["tipo"]
        try:
            raw = base64.b64decode(data_b64 or "")
        except Exception:
            raw = None
        ident = (raw or text_doc.encode("utf-8"))
        sha = _hl.sha256(ident).hexdigest()
    if not text_doc.strip():
        return {"ok": False, "error": "content is empty"}
    # Cortex chunk retrieval is not scoped by user. Do not persist private documents through
    # the shared chunk namespace until scoped retrieval is available.
    if alcance != "publico":
        return {"ok": False, "error": "Private document ingestion is unavailable until document retrieval supports user scope."}
    doc_key = f"doc:{kind}:{sha[:16]}"
    doc_meta = {"tipo": "documento", "sub_tipo": kind, "filename": filename or "",
                "sha256": sha, "chars": len(text_doc)}
    if url:
        doc_meta["url"] = url.strip()
    r = _app()._incident_op_via_monitor({"tipo": "escribir_hecho", "key": doc_key,
                                   "value": doc_meta, "unit": "", "usuario": user,
                                   "alcance": alcance})
    if not r.get("ok"):
        return {"ok": False, "error": "document root: " + (r.get("detalle") or r.get("error"))}
    doc_version = r.get("version")
    if len(text_doc) > CHUNK_THRESHOLD:
        # BOOK / long document: store MAPPED in chunks with coordinates (page, para), to retrieve a
        # PORTION (e.g. a verse or a paragraph) without bringing the whole book.
        chunks = _chunk_text(text_doc)
        n = 0
        for i, c in enumerate(chunks):
            meta_c = {"n": i, "page": c["page"], "para": c["para"], "chars": len(c["text"])}
            if c.get("ref"):
                meta_c["ref"] = c["ref"]
            rr = _app()._incident_op_via_monitor({"tipo": "escribir_chunk",
                                            "key": f"chunk:{sha[:16]}:{i}",
                                            "value": c["text"], "usuario": user,
                                            "meta": meta_c,
                                            "derived_from": {doc_key: doc_version}})
            if rr.get("ok"):
                n += 1
        return {"ok": True, "doc_key": doc_key, "tipo": kind, "sha256": sha,
                "chars": len(text_doc), "n_chunks": n,
                "n_pages": (chunks[-1]["page"] if chunks else 0)}
    # Fable paso 1: SIEMPRE guardar el crudo byte-exacto. Un script/documento corto no debe
    # perderse (el extractor de hechos no extrae nada de un script). chunk:<sha>:raw con el texto
    # íntegro, sin pasar por _chunk_text (que hace .strip() y muta la reconstrucción).
    _app()._incident_op_via_monitor({"tipo": "escribir_chunk",
                               "key": f"chunk:{sha[:16]}:raw",
                               "value": text_doc, "usuario": user,
                               "meta": {"raw": True, "chars": len(text_doc)},
                               "derived_from": {doc_key: doc_version}})
    facts = []
    try:
        import llm_gateway as LG
        facts = LG.extract_facts([{"role": "user", "content": "Texto del documento:\n" + text_doc[:15000]}])
    except Exception as e:
        return {"ok": False, "error": "fact extraction: %s" % e}
    n = 0
    clarificaciones = []
    for f in facts[:100]:
        rr = _app()._incident_op_via_monitor({"tipo": "escribir_hecho", "key": f["key"],
                                        "value": f["value"], "unit": f.get("unit", ""),
                                        "usuario": user, "alcance": alcance,
                                        "derived_from": {doc_key: doc_version}})
        if rr.get("ok"):
            n += 1
        elif rr.get("clarification") == "required":
            # (denylist) key revocada + value distinto: el monitor pide supersede/relearn.
            # Se SURFACE al frontend para que el usuario declare la intención.
            clarificaciones.append({"key": f["key"], "value": f["value"],
                                    "detalle": rr.get("detalle")})
    result = {"ok": True, "doc_key": doc_key, "tipo": kind, "sha256": sha,
              "chars": len(text_doc), "n_hechos": n}
    if clarificaciones:
        result["clarificaciones"] = clarificaciones
    return result


def _ingest_pdf(filename, data_b64, user, alcance="privado"):
    """Compat: PDF ingestion via the unified path (tipo 'pdf')."""
    return _ingest_document(filename, data_b64, None, None, user, alcance=alcance)

