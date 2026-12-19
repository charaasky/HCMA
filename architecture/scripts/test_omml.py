#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""Tests deterministas para extract_omml.py (sin API, sin modelo).

1. Construye un .docx mínimo con OMML a mano y verifica la conversión a LaTeX.
2. Si hay pandoc, verificación end-to-end: LaTeX -> .docx -> OMML -> LaTeX.
"""
import os, shutil, subprocess, sys, tempfile, zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from extract_omml import extract_math_docx

HERE = os.path.dirname(os.path.abspath(__file__))

# ── OMML mínimo para: (1) fracción  (2) raíz  (3) sumatoria con límites  (4) sub/sup
M = "http://schemas.openxmlformats.org/officeDocument/2006/math"
W = "http://schemas.openxmlformats.org/wordprocessingml/2006/main"

def _r(text):
    return f'<m:r><m:t xml:space="preserve">{text}</m:t></m:r>'


OMML_BODY = f"""
<m:oMathPara>
  <m:oMath>
    <m:f><m:num>{_r("a")}</m:num><m:den>{_r("b")}</m:den></m:f>
  </m:oMath>
  <m:oMath>
    <m:rad><m:e>{_r("x")}</m:e></m:rad>
  </m:oMath>
  <m:oMath>
    <m:rad><m:deg>{_r("3")}</m:deg><m:e>{_r("y")}</m:e></m:rad>
  </m:oMath>
  <m:oMath>
    <m:nary>
      <m:naryPr><m:chr m:val="∑"/></m:naryPr>
      <m:sub>{_r("i=1")}</m:sub><m:sup>{_r("n")}</m:sup><m:e>{_r("x")}</m:e>
    </m:nary>
  </m:oMath>
  <m:oMath>
    <m:sSubSup><m:e>{_r("x")}</m:e><m:sub>{_r("i")}</m:sub><m:sup>{_r("2")}</m:sup></m:sSubSup>
  </m:oMath>
  <m:oMath>
    <m:d><m:dPr><m:begChr m:val="("/><m:endChr m:val=")"/></m:dPr><m:e>{_r("a+b")}</m:e></m:d>
  </m:oMath>
  <m:oMath>
    <m:d><m:e>{_r("c+d")}</m:e></m:d>
  </m:oMath>
  <m:oMath>
    <m:nary>
      <m:sub>{_r("0")}</m:sub><m:sup>{_r("1")}</m:sup><m:e>{_r("f(x)")}</m:e>
    </m:nary>
  </m:oMath>
  <m:oMath>
    <m:limLow><m:e>{_r("lim")}</m:e><m:lim>{_r("x→0")}</m:lim></m:limLow>
  </m:oMath>
</m:oMathPara>
"""

DOCUMENT = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:document xmlns:w="{W}" xmlns:m="{M}">
  <w:body>
    <w:p><w:r><w:t>Contexto de prueba</w:t></w:r></w:p>
    {OMML_BODY}
  </w:body>
</w:document>"""


def _build_docx_in_tmp(document):
    """Construye un .docx en un directorio temporal (sin ensuciar el working tree). Devuelve (path, tmp)."""
    tmp = tempfile.mkdtemp(prefix="omml_test_")
    path = os.path.join(tmp, "doc.docx")
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", document)
    return path, tmp


def _build_min_docx():
    return _build_docx_in_tmp(DOCUMENT)


def test_minimal():
    path, tmp = _build_min_docx()
    try:
        r = extract_math_docx(path)
        assert "error" not in r, r
        lats = [e["latex"] for e in r["ecuaciones"]]
        print("LaTeX extraídos:", lats)
        expected_items = [
            r"\frac{a}{b}",
            r"\sqrt{x}",
            r"\sqrt[3]{y}",
            r"\sum_{i=1}^{n} x",
            r"{x}_{i}^{2}",
            r"\left(a+b\right)",
            r"\left(c+d\right)",
            r"\int_{0}^{1} f(x)",
            r"{lim}_{x{\rightarrow}0}",
        ]
        assert lats == expected_items, f"esperado {expected_items}, obtuve {lats}"
        assert r["total_ecuaciones"] == len(expected_items)
        print("✅ test_minimal OK")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def test_pandoc_roundtrip():
    """End-to-end: LaTeX -> docx (pandoc) -> OMML -> LaTeX (nuestro)."""
    pandoc = subprocess.run(["which", "pandoc"], capture_output=True, text=True).stdout.strip()
    if not pandoc:
        print("⏭  pandoc no disponible: salteo test end-to-end")
        return
    tex = os.path.join(HERE, "_test_omml.tex")
    docx = os.path.join(HERE, "_test_pandoc.docx")
    with open(tex, "w", encoding="utf-8") as f:
        f.write(r"""
\documentclass{article}
\begin{document}
La fórmula es $\frac{a}{b}$ y también $\sqrt{x}$ y $\sum_{i=1}^{n} x_i$.
\end{document}
""")
    subprocess.run([pandoc, tex, "-o", docx, "-s"], check=True)
    r = extract_math_docx(docx)
    assert "error" not in r, r
    lats = [e["latex"] for e in r["ecuaciones"]]
    print("pandoc roundtrip LaTeX:", lats)
    # debe recuperar la fracción, la raíz y la sumatoria
    joined = " ".join(lats)
    for frag in (r"\frac", r"\sqrt", r"\sum"):
        assert frag in joined, f"falta {frag} en {lats}"
    print("✅ test_pandoc_roundtrip OK")


def _build_docx_from_document(name, document):
    path = os.path.join(HERE, name)
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("word/document.xml", document)
    return path


def _assert_rejects_xml(name, document):
    """extract_math_docx debe RECHAZAR XML hostil (XXE / entity bomb), sin expandirlo."""
    path = _build_docx_from_document(name, document)
    try:
        extract_math_docx(path)
    except ValueError as e:
        # defusedxml lanza EntitiesForbidden / DTDForbidden (subclases de ValueError)
        print(f"✅ {name} rechazado ({type(e).__name__})")
        return
    finally:
        if os.path.exists(path):
            os.remove(path)
    raise AssertionError(f"se esperaba rechazo del DTD/entidad (XXE), pero {name} se parseó")


def test_xxe_entity_bomb_rejected():
    """B314/DoS: una 'billion laughs' entity bomb no debe expandirse."""
    bomb = f"""<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol1 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
  <!ENTITY lol2 "&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;&lol1;">
  <!ENTITY lol3 "&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;&lol2;">
  <!ENTITY lol4 "&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;&lol3;">
  <!ENTITY lol5 "&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;&lol4;">
  <!ENTITY lol6 "&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;&lol5;">
  <!ENTITY lol7 "&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;&lol6;">
  <!ENTITY lol8 "&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;&lol7;">
  <!ENTITY lol9 "&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;&lol8;">
]>
<w:document xmlns:w="{W}" xmlns:m="{M}"><w:body><w:p>&lol9;</w:p></w:body></w:document>"""
    _assert_rejects_xml("_test_xxe_bomb.docx", bomb)


def test_xxe_external_entity_rejected():
    """B314/XXE: una entidad externa (file://) no debe leer archivos locales."""
    ext = f"""<?xml version="1.0"?>
<!DOCTYPE foo [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> ]>
<w:document xmlns:w="{W}" xmlns:m="{M}"><w:body><w:p>&xxe;</w:p></w:body></w:document>"""
    _assert_rejects_xml("_test_xxe_external.docx", ext)


def test_zip_bomb_rejected():
    """Zip-bomb/OOM (#221): un document.xml inflado por encima del tope se rechaza sin expandirlo.

    El contenido es altamente compresible ('A'*N), así que el `file_size` comprimido queda chico (el
    header puede falsificarse), pero el contenido INFLADO excede el tope: la lectura real con
    `z.open(doc).read(MAX+1)` lo corta antes de llegar a defusedxml."""
    import extract_omml as EO
    saved = EO.MAX_DOCUMENT_XML_BYTES
    try:
        EO.MAX_DOCUMENT_XML_BYTES = 2048
        big = DOCUMENT.replace("Contexto de prueba", "A" * 100000)
        path, tmp = _build_docx_in_tmp(big)
        try:
            r = extract_math_docx(path)
            assert "error" in r, r
            assert any(k in r["error"] for k in ("grande", "tope", "excede")), r
            print("✅ test_zip_bomb_rejected OK")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    finally:
        EO.MAX_DOCUMENT_XML_BYTES = saved


if __name__ == "__main__":
    test_minimal()
    test_xxe_entity_bomb_rejected()
    test_xxe_external_entity_rejected()
    test_zip_bomb_rejected()
    test_pandoc_roundtrip()
    print("\nTODOS LOS TESTS OMML PASARON")
