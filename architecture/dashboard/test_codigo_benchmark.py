#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""test_codigo_benchmark.py — benchmark adversarial de `_looks_like_code` (dictamen Fable 5.2).

Casos diseñados para pasar el prefiltro de cálculo (números + palabra pista) y atacar el detector:
falsos positivos (fórmula LaTeX/JSON/set, palabras españolas que contienen keywords) y falsos
negativos (código sin keywords Python, con tabs, minificado, SQL/JS/Lisp). Exit 0 = OK, 1 = FAIL.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.join(HERE, "..", "scripts")
for p in (HERE, SCRIPTS):
    if p not in sys.path:
        sys.path.insert(0, p)

import llm_gateway as LG  # noqa: E402

FAIL = []


def check(name, cond, detail=""):
    print(("  ✅ " if cond else "  ❌ ") + name + (("  " + str(detail)) if detail else ""))
    if not cond:
        FAIL.append(name)


# (entrada, esperado) — esperado True = código, False = NO código
CASOS = [
    # falsos positivos a evitar (NO código)
    ("Calcula la energía: E = \\frac{1}{2} m v^2 con m=80 kg, v=12 m/s", False),   # LaTeX {}
    ("Calcula la energía de un fotón con lambda = 500 nm", False),                  # lambda=longitud de onda
    ("Calcula el peso total de 5 cajas de 12 kg, excepto la primera", False),        # excepto
    ("Calcula el importe CIF de 1200 USD más 8% de flete", False),                   # CIF contiene 'if '
    ("Country: AR. Calcula el peso de 3 bultos de 20 kg", False),                    # Country contiene 'try:'
    ("Calcula el peso de comida: 2 kg/día for the horse, 7 días", False),            # 'for ' inglés
    ("Calcula el peso promedio de {70, 82, 65} kg", False),                          # set notation
    ('Calcula la energía con {"masa": 80, "velocidad": 12}', False),                 # JSON es dato
    ("Es importante: en la clase 3 calcula la velocidad media de 120 km en 1.5 h", False),
    ("Calcula la energía: E = m*c**2 con m = 2 kg", False),                          # fórmula con sintaxis py
    ("Calcula el determinante de [[1,2],[3,4]]", False),                             # matriz
    # falsos negativos a capturar (código)
    ("if(velocidad>120) multa=tiempo*3;", True),
    ("# calcula energía\ne = 0.5*80*12**2\nprint (e)", True),                        # 'print (' con espacio
    ("UPDATE sensores SET velocidad = velocidad*1.5 WHERE tiempo > 30;", True),       # SQL
    ("const energia=(m,v)=>.5*m*v**2;console.log(energia(80,12)) // calcula energía", True),  # JS
    ("p=lambda:9.81*70;p()  # calcula peso", True),                                  # lambda:
    ("(define (peso m) (* m 9.81)) (peso 70)", True),                                # Lisp
    ('exec("".join(map(chr,[112,114,105,110,116,40,52,50,41]))) # calcula peso', True),  # ofuscado
    ("def\tpeso(m):\n\treturn\tm*9.81  # peso de 70 kg", True),                      # tabs
    ("Calcula el tiempo total de este script con 3 tramos: for v in [10, 20, 30]: total += v", True),  # prosa+código
]


def main():
    for i, (input_value, esperado) in enumerate(CASOS, 1):
        got = LG._looks_like_code(input_value)
        check(f"#{i} {'código' if esperado else 'NO código'}: {input_value[:40]!r}",
              got is esperado,
              f"esperado={esperado} obtuve={got}")

    print("\nRESULTADO: %d FAIL / %d casos" % (len(FAIL), len(CASOS)))
    sys.exit(1 if FAIL else 0)


if __name__ == "__main__":
    main()
