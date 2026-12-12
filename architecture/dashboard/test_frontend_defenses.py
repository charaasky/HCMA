#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_frontend_defenses.py — issue #15: CSP + SRI + sin Access-Control-Allow-Origin.

Verifica:
  1. index.html: los scripts de CDN (jsDelivr) llevan integrity= (SRI) + crossorigin.
  2. app.CSP está definido con connect-src 'self' (bloquea exfiltración) y object-src 'none'.
  3. _send() NO emite Access-Control-Allow-Origin; _send_html() emite CSP + nosniff.
Exit 0 = OK, 1 = FAIL.
"""
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import app  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


def main():
    # 1) SRI en los scripts de CDN.
    html = open(app.INDEX, encoding="utf-8").read()
    cdn = re.findall(r'<script src="https://cdn\.jsdelivr\.net[^"]*"', html)
    check("index.html carga 3 scripts de CDN", len(cdn) == 3, len(cdn))
    for tag in cdn:
        has_integrity = ('integrity="sha384-' in html[html.find(tag):html.find(tag) + len(tag) + 200])
        # integrity puede estar dentro del tag o justo después; buscamos en el tag completo.
        tag_full = html[html.find(tag):html.find('</script>', html.find(tag)) + 9]
        ok = ('integrity="sha384-' in tag_full) and ('crossorigin="anonymous"' in tag_full)
        check(f"SRI en {tag.split('/')[-1]}", ok, tag_full[:120])
        if not ok:
            break

    # 2) CSP definido y con las protecciones clave.
    check("app.CSP definido", bool(getattr(app, "CSP", "")), "")
    check("CSP connect-src 'self' (anti-exfiltración)", "connect-src 'self'" in app.CSP, app.CSP)
    check("CSP object-src 'none'", "object-src 'none'" in app.CSP, app.CSP)
    check("CSP default-src 'self'", "default-src 'self'" in app.CSP, app.CSP)
    # issue #119: unsafe-eval removido (Mermaid 10.9.1 no lo necesita en browser; verificado headless)
    check("CSP sin 'unsafe-eval'", "'unsafe-eval'" not in app.CSP, app.CSP)
    # issue #178: script-src sin 'unsafe-inline' (handlers inline reemplazados por delegación en dashboard.js).
    # style-src SÍ conserva 'unsafe-inline' (estilos inline, riesgo menor), así que se mira solo script-src.
    script_src = app.CSP.split('script-src', 1)[1].split(';', 1)[0]
    check("CSP script-src sin 'unsafe-inline'", "'unsafe-inline'" not in script_src, script_src)
    # issue #178 (handlers estáticos): index.html no debe emitir handlers inline
    # (onclick/onchange/oninput/...): el CSP script-src sin 'unsafe-inline' los bloquea, así que
    # romperían login/tabs/chat. Deben ser data-action + delegación (dashboard.js), igual que los
    # generados por innerHTML.
    inline_handlers = re.findall(r'\son[a-z]+\s*=', html)
    check("index.html sin handlers inline (onclick/onchange/...)", not inline_handlers, inline_handlers[:5])

    # 3) _send() NO emite CORS; _send_html() emite CSP + nosniff.
    src = open(os.path.join(HERE, "app.py"), encoding="utf-8").read()
    send_body = src[src.find("    def _send("):src.find("    def _send_html(")]
    check("_send() no emite Access-Control-Allow-Origin",
          'send_header("Access-Control-Allow-Origin"' not in send_body, "")
    check("_send_html() emite Content-Security-Policy",
          'send_header("Content-Security-Policy", CSP)' in src, "")
    check("_send_html() emite nosniff",
          'send_header("X-Content-Type-Options", "nosniff")' in src, "")

    # 4) XSS (hallazgo auditoría): timelineDiff NO debe interpolar shortJson sin esc().
    js = open(os.path.join(HERE, "assets", "dashboard.js"), encoding="utf-8").read()
    check("dashboard.js timelineDiff escapa shortJson", "${shortJson(" not in js, "")

    print(f"\nRESULT: {len(FAIL)} FAIL")
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
