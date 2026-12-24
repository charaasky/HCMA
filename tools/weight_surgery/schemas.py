"""Contratos compartidos del quirófano (linaje + umbrales congelados).

Define los veredictos *fail-closed*, los umbrales que se congelan **antes** de operar (Fase 2) y
los constructores de los artefactos JSON (`heatmap.json`, `delta_manifest.json`, `gate_report.json`).
Vivir acá (y no duplicados en `diagnose`/`operate`/`gate`) cierra el contrato de linaje del MVP.

Esto es parte del **quirófano** (fuera del TCB de HCMA): no importa `hcma-*` ni `px-motor`, y no
usa `torch`.
"""

VERDICT_OPERABLE = "OPERABLE"
VERDICT_INCIERTO = "INCIERTO"
VERDICT_NO_OPERABLE = "NO_OPERABLE"

# Orden *fail-closed*: INCIERTO y NO_OPERABLE pesan más que OPERABLE. Un veredicto global es el
# "peor" (más a la izquierda) de sus celdas.
VERDICT_ORDER = (VERDICT_INCIERTO, VERDICT_NO_OPERABLE, VERDICT_OPERABLE)

# Umbrales congelados ANTES de operar (Fase 2). Cualquier señal que no alcance el piso fuerza
# INCIERTO/NO_OPERABLE; OPERABLE recién al final (precedencia fail-closed).
DEFAULT_THRESHOLDS = {
    "min_stability": 0.70,              # consistencia split-half de forget_mass (1.0 = mitades idénticas)
    "min_nullspace": 0.05,              # margen ortogonal mínimo (fracción de la norma retenida)
    "max_retain_critic": 0.10,          # criticidad vital sobre Retain (techo)
    "max_router_js_uncertain": 0.50,    # JS divergence del router bajo perturbación (solo MoE)
    "max_kl": 0.01,                     # techo KL global (sincronizado con gate.py)
    "delta_budget": 3.0,                # cota de norma ‖ΔW‖ de la edición (Fase 1: L15-L19)
}


def heatmap_document(model_id, w0_sha256, thresholds, cells, global_verdict):
    """Esquema de `artifacts/heatmap.json` (salida de `diagnose.py`)."""
    return {
        "schema_version": 1,
        "model_id": model_id,
        "W0_sha256": w0_sha256,
        "thresholds": dict(thresholds),
        "global_verdict": global_verdict,
        "cells": cells,
    }


def delta_manifest_document(parent_hash, child_hash, thresholds, cells_touched, norm, rank):
    """Esquema de `delta_manifest.json` (linaje W0 -> W1, salida de `operate.py`)."""
    return {
        "schema_version": 1,
        "parent_hash": parent_hash,      # W0_sha256
        "child_hash": child_hash,        # W1_sha256
        "thresholds": dict(thresholds),  # congelados en diagnose, re-afirmados acá
        "cells_touched": list(cells_touched),
        "delta_norm": norm,              # ||W1 - W0|| (Frobenius)
        "delta_rank": rank,              # rango efectivo del delta (post proyección)
    }


def gate_report_document(verdict, checks):
    """Esquema de `artifacts/gate_report.json` (salida de `gate.py`).

    `verdict` ∈ {PASS, FAIL, INCIERTO_QUANT}; `checks` es la lista ordenada (early-exit) de cada
    compuerta con su resultado y métrica.
    """
    return {"schema_version": 1, "verdict": verdict, "checks": checks}
