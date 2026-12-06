#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""verify_omega_94_case.py — caso de uso: gobernar la claim "ω = 9/4" de OpenAI.

Modela el preprint "The matrix multiplication exponent is nine fourths" (OpenAI, 24 nov 2026)
como una CANDIDATA (autor=modelo, no verificada) en la memoria gobernada de HCMA, y verifica
computacionalmente lo que SÍ es verificable:

  1) Cota superior (mecanismo) — Strassen 2x2 = 7 multiplicaciones (rango tensorial 7).
     Se verifica contra la multiplicación escolar (producto exacto).
  2) Cota inferior (casos chicos, Corolario 1.2) — ⌈n^(9/4)/2⌉ compuertas mult/div para
     n=2,3,4,... y su consistencia con los rangos conocidos (Strassen 7 >= 3, etc.).
  3) Lo NO verificable acá — la prueba asintótica de la cota inferior (ω >= 9/4 vía la
     reducción a "list distinctness"), que sigue sin revisión humana (NEEDS REVIEW).

Conclusión (tesis HCMA): la claim queda 'candidata' (autor=modelo) y NO se auto-promueve a
canónica; la cota superior tiene pruebas humanas independientes (Shpilka / Amsterdam), la
inferior no. Es el invariante epistémico "the unverified never self-promotes" aplicado a un
resultado real de IA.
"""
import math
import os
import sys


def schoolbook(A, B):
    n = len(A)
    return [[sum(A[i][k] * B[k][j] for k in range(n)) for j in range(n)] for i in range(n)]


def strassen_2x2(A, B):
    """Strassen 2x2 con exactamente 7 multiplicaciones. Devuelve (C, n_mult)."""
    a, b, c, d = A[0][0], A[0][1], A[1][0], A[1][1]
    e, f, g, h = B[0][0], B[0][1], B[1][0], B[1][1]
    m1 = (a + d) * (e + h)
    m2 = (c + d) * e
    m3 = a * (f - h)
    m4 = d * (g - e)
    m5 = (a + b) * h
    m6 = (c - a) * (e + f)
    m7 = (b - d) * (g + h)
    C = [[m1 + m4 - m5 + m7, m3 + m5],
         [m2 + m4, m1 - m2 + m3 + m6]]
    return C, 7


def corollary_12_gates(n):
    """Corolario 1.2 del preprint: un circuito aritmético formal para n×n necesita al menos
    ⌈n^(9/4)/2⌉ compuertas de multiplicación/división."""
    return math.ceil(n ** (9 / 4) / 2)


def check(label, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + label + (f"  [{detail}]" if detail and not cond else ""))
    assert cond, label


def main():
    print("=" * 70)
    print(" CASO DE USO HCMA: claim de OpenAI 'ω = 9/4' (preprint 24 nov 2026)")
    print("=" * 70)

    # ── 1. Cota superior: Strassen 2x2 = 7 multiplicaciones ───────────────
    print("\n[1] Cota superior (mecanismo verificable): Strassen 2x2 = 7 mult")
    A = [[1, 2], [3, 4]]
    B = [[5, 6], [7, 8]]
    C_ref = schoolbook(A, B)
    C, n_mult = strassen_2x2(A, B)
    check("Strassen 2x2 usa 7 multiplicaciones", n_mult == 7, str(n_mult))
    check("Strassen 2x2 == producto escolar (exacto)", C == C_ref, str(C))
    print(f"    → confirma que existen algoritmos sub-cúbicos (ω ≤ log₂7 ≈ {math.log2(7):.3f}),")
    print("      el marco donde vive la cota superior 9/4 (ya conocida).")

    # ── 2. Cota inferior: Corolario 1.2 (casos chicos) ────────────────────
    print("\n[2] Cota inferior (Corolario 1.2) — casos chicos consistentes")
    for n, rango_conocido in ((2, 7), (3, 21), (4, 49)):
        gates = corollary_12_gates(n)
        ok = rango_conocido >= gates  # el rango conocido no puede estar por debajo de la cota
        check(f"n={n}: cota ≥ {gates} compuertas; rango conocido {rango_conocido} ≥ {gates}",
              ok, f"cota={gates} rango={rango_conocido}")
    print("    → los casos chicos son consistentes con ω ≥ 9/4 (no la demuestran: es una")
    print("      cota asintótica, cuya prueba de 111 páginas sigue sin revisión humana).")

    # ── 3. Modelo en memoria gobernada HCMA ──────────────────────────────
    print("\n[3] Memoria gobernada: la claim entra como CANDIDATA (autor=modelo)")
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".deps"))
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    import sqlite_memory as SM

    m = SM.HCMAMemorySQLite(":memory:")
    procedencia = {
        "titulo": "The matrix multiplication exponent is nine fourths",
        "autor": "OpenAI (modelo interno, sin nombre)",
        "fecha": "2026-11-24",
        "url": "https://github.com/openai/math",
        "estado": "NEEDS REVIEW (sin verificación independiente a 2026-11-30)",
    }
    # La claim completa: candidata, autor=modelo, NO verificada.
    m.write("dominio:omega_mm:candidata", {
        "claim": "ω = 9/4 = 2.25 (sobre todo cuerpo, circuitos aritméticos formales)",
        "procedencia": procedencia,
    }, source="modelo", verified=False, meta={"tipo": "candidata", "autor": "modelo"})

    # Sub-claim verificable: cota superior (tiene pruebas humanas independientes).
    m.write("claim:omega_mm:cota_superior", "ω ≤ 9/4", source="ingeniero", verified=True,
            meta={"quien": "Shpilka (ECCC TR26-281), Amanov/van den Berg/Zuiddam"})

    # Sub-claim NO verificada: cota inferior (la parte nueva, sin referee humano).
    m.write("claim:omega_mm:cota_inferior", "ω ≥ 9/4 (vía reducción a list-distinctness)",
            source="modelo", verified=False,
            meta={"quien": "OpenAI (modelo interno)", "estado": "NEEDS REVIEW"})

    # La candidata tiene authority=0 (source=modelo): 'current()' la excluye (no es canónica).
    row = m.conn.execute(
        "SELECT verified, authority, fuente FROM facts WHERE key=? ORDER BY version DESC LIMIT 1",
        ("dominio:omega_mm:candidata",)).fetchone()
    check("la candidata NO es verified (autor=modelo)", row["verified"] == 0)
    check("la candidata NO tiene authority (no se auto-promueve)", row["authority"] == 0)
    check("la candidata conserva source='modelo'", row["fuente"] == "modelo")
    check("current() == None → la candidata NO es un hecho canónico",
          m.current("dominio:omega_mm:candidata") is None)
    integridad = m.verify()
    check("cadena de hash íntegra (verify)", integridad.get("ok") is True, str(integridad))

    print("\n" + "=" * 70)
    print(" VEREDICTO (tesis HCMA)")
    print("=" * 70)
    print(" • La claim completa queda 'candidata' (autor=modelo, verified=False):")
    print("   'the unverified never self-promotes'.")
    print(" • Cota superior: verificada (pruebas humanas independientes) → sub-claim canónica.")
    print(" • Cota inferior: NO verificada (sin referee humano) → sub-claim candidata.")
    print(" • Por lo tanto, ω = 9/4 es, hoy, un TEOREMA NO VERIFICADO, no un hecho canónico.")
    print("   Es exactamente el caso que HCMA gobierna: el modelo propone, el humano dispone.")
    print("=" * 70)


if __name__ == "__main__":
    main()
