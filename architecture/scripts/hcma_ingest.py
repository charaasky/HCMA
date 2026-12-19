#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""First knowledge ingestion slice: discover → fetch → parse → extract.

Demonstrates the mechanism with a real web document:
  1. discover  → real web search (OpenRouter) to find an engineering PDF.
  2. fetch     → download the PDF.
  3. parse     → extract text + tables (pymupdf) and detect equations (heuristic).
  4. extract   → the LLM converts a fragment into structured facts (formulas/tables/facts).
"""
import json, os, re, sys, socket, ipaddress, urllib.request, http.client
from urllib.request import Request, build_opener
from urllib.parse import urlparse

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from prototype import web_search, call_llm, parse_json, MODEL
import fitz_worker  # parse_pdf aislado en bwrap (PDFs externos)
import ip_global_v4 as IPG

HERE = os.path.dirname(os.path.abspath(__file__))

SYS_EXTRACTOR = (
    "Eres un extractor de conocimiento de ingeniería. Dado un fragmento de un documento "
    "técnico, extraé SOLO JSON (json_object) con:\n"
    '- "formulas": lista de {"expresion", "variables", "contexto"} (ecuaciones del texto)\n'
    '- "tablas": lista de {"nombre", "columnas", "nota"}\n'
    '- "hechos": objeto {clave: valor} (propiedades, constantes, coeficientes, normas citadas)\n'
    '- "limitacion": string (qué NO se pudo extraer y por qué)\n'
    "Reglas: sé fiel al texto; NO inventes números ni fórmulas que no estén explícitas. "
    "Si el fragmento no tiene fórmulas, devolvé formulas=[] y explicalo en limitacion."
)


def discover(query):
    r = web_search(query)
    urls = [f["url"] for f in r.get("fuentes", [])]
    return urls, r.get("hechos", {})


MAX_PDF_BYTES = 50 * 1024 * 1024  # 50 MB cap


def _public_v4_addrs(host, port):
    """Resuelve `host` (AF_INET) y devuelve la lista de IPs (str) SOLO si TODAS son públicas
    global-unicast IPv4 (ip_global_v4.is_ip_allowed). Si alguna es privada/loopback/link-local/
    reservada, o el DNS falla, devuelve [] (fail-closed, anti DNS rebinding TOCTOU)."""
    try:
        infos = socket.getaddrinfo(host, port, socket.AF_INET, socket.SOCK_STREAM)
    except Exception:
        return []
    out = []
    for fam, _socktype, _proto, _canon, sockaddr in infos:
        if fam != socket.AF_INET:
            return []
        try:
            ip = ipaddress.ip_address(sockaddr[0])
        except ValueError:
            return []
        if not IPG.is_ip_allowed(ip):
            return []
        out.append(sockaddr[0])
    return out


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """No sigue redirects HTTP: evita reenviar a un host interno en un 30x (SSRF)."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS a host público conectándose a la IP validada (anti DNS rebinding). El SNI y la
    verificación del certificado siguen usando el hostname original."""
    def connect(self):
        if self._tunnel_host:
            # no debería ocurrir: _ingest_opener() agrega ProxyHandler({}) (sin proxy del entorno).
            return super().connect()
        host, port = self.host, self.port or 443
        addrs = _public_v4_addrs(host, port)
        if not addrs:
            raise OSError("destination not allowed: %s no resuelve a IPv4 pública" % host)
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
        self.sock = self._context.wrap_socket(sock, server_hostname=host)


class _PinnedHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req):
        return self.do_open(_PinnedHTTPSConnection, req, context=self._context)


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP a host público conectándose a la IP validada (anti DNS rebinding)."""
    def connect(self):
        if self._tunnel_host:
            return super().connect()
        host, port = self.host, self.port or 80
        addrs = _public_v4_addrs(host, port)
        if not addrs:
            raise OSError("destination not allowed: %s no resuelve a IPv4 pública" % host)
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


class _PinnedHTTPHandler(urllib.request.HTTPHandler):
    def http_open(self, req):
        return self.do_open(_PinnedHTTPConnection, req)


def _ingest_opener():
    """Opener SSRF-hardening (#221): no redirects, sin proxy del entorno (ProxyHandler({})), y
    conexión pineada a la IPv4 pública validada (anti DNS rebinding)."""
    return build_opener(_NoRedirect(), urllib.request.ProxyHandler({}),
                        _PinnedHTTPSHandler(), _PinnedHTTPHandler())


def _download(url, max_bytes, timeout=180):
    """Descarga http/https con SSRF hardening y tope de tamaño. Devuelve bytes."""
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError(f"esquema no permitido: {urlparse(url).scheme}")
    req = Request(url, headers={"User-Agent": "Mozilla/5.0 (X11; Linux x86_64)"})
    with _ingest_opener().open(req, timeout=timeout) as resp:
        cl = resp.headers.get("Content-Length")
        if cl:
            try:
                n = int(cl)
            except ValueError:
                n = None  # Content-Length malformado/no confiable: se acota con resp.read()
            if n is not None and n > max_bytes:
                raise ValueError("artefacto demasiado grande (Content-Length)")
        data = resp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError("artefacto demasiado grande")
    return data


def fetch_pdf(url, destination):
    """Downloads a PDF with security restrictions: only http/https, host público validado a
    conexión (anti DNS rebinding), sin redirects, size cap y %PDF- magic bytes (E1/E6, #221)."""
    data = _download(url, MAX_PDF_BYTES, timeout=120)
    if not data.startswith(b"%PDF-"):
        raise ValueError("no es un PDF (magic bytes)")
    with open(destination, "wb") as f:
        f.write(data)
    return destination


def parse_pdf(path):
    """Texto + tablas de un PDF externo, aislado en bwrap (fitz_worker, fail-closed)."""
    return fitz_worker.parse_pdf(path)


def detectar_ecuaciones(text):
    """Cheap heuristic: count lines with typical formula signs."""
    lines = [l for l in text.splitlines() if re.search(r"[=×÷√∑∫±·]|[α-ωΑ-Ω]|/(?![/])", l)]
    return len(lines)


def extract(fragment):
    return parse_json(call_llm(f"Fragmento:\n\n{fragment}", MODEL, system=SYS_EXTRACTOR))


def main():
    query = os.environ.get("INGESTA_QUERY",
                           "tesis de ingeniería civil cálculo de vigas de acero filetype:pdf")
    print(f"1) Descubriendo: {query}")
    urls, facts = discover(query)
    print(f"   URLs encontradas: {len(urls)}")
    for u in urls[:5]:
        print(f"     - {u}")

    destination = os.path.join(HERE, "documento_ingenieria.pdf")
    ok = False
    for u in urls:
        try:
            fetch_pdf(u, destination)
            with open(destination, "rb") as f:
                head = f.read(5)
            if head == b"%PDF-":
                print(f"2) PDF descargado: {u}")
                ok = True
                break
            print(f"   (no es PDF): {u}")
        except Exception as e:
            print(f"   (falló {u}): {e}")
    if not ok:
        print("   ⚠️ No se pudo descargar un PDF directo desde los resultados.")
        return

    print("3) Parseando...")
    p = parse_pdf(destination)
    n_eq = detectar_ecuaciones(p["texto"])
    print(f"   Páginas: {p['paginas']} | tablas detectadas: {p['n_tablas']} | "
          f"chars de texto: {len(p['texto'])} | líneas con signos de ecuación: {n_eq}")

    if p["tablas"]:
        print(f"   Primera tabla detectada: {p['tablas'][0][:2]}")

    print("4) Extracción estructurada (fragmento 6000 chars)...")
    frag = p["texto"][:6000]
    out = extract(frag)
    print(json.dumps(out, ensure_ascii=False, indent=2)[:3500])


# Historical function names remain available.
descubrir = discover
legacy_descubrir = descubrir


if __name__ == "__main__":
    main()
