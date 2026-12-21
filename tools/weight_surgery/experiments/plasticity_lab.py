#!/usr/bin/env python3
# Copyright 2026 Mauro Javier Silva
# SPDX-License-Identifier: Apache-2.0
"""plasticity_lab.py — laboratorio de plasticidad (Fase 5, opcional, post-MVP).

Compara mitigación externa (HCMA) vs. cirugía (`W1`) vs. adaptación efímera, SIN contaminar
producción: un LoRA o *fast-weight* efímero sobre una copia `W_lab` para (a) inyectar un *glitch*
sintético controlado, o (b) probar adaptación rápida antes de consolidar y pasar por `gate.py`
(o descartar).

TODO (Fase 5, requiere torch + peft): implementar los brazos de comparación y la tabla final
(% resuelto por alias/frontera en HCMA vs. W1, qué falló en Q4, y el criterio de falsación para
descartar operar pesos en un caso dado).
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def main(argv=None):
    print("plasticity_lab: TODO (Fase 5) — LoRA/fast-weights efímeros en W_lab + tabla comparativa.")


if __name__ == "__main__":
    main()
