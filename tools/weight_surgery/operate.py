"""operate.py — proyección en el espacio nulo de Retain -> W1 (nunca pisa W0).

Fase 3. Lee `artifacts/heatmap.json`, aborta si el veredicto global o de las celdas objetivo no es
OPERABLE, proyecta el delta en el espacio nulo de la covarianza de Retain y escribe `W1` +
`delta_manifest.json`. Nunca sobrescribe `W0` (es read-only).

La proyección + SVD requieren `numpy`/`torch` (Fase 3); acá queda el contrato y el fail-closed de
entrada, que es testeable sin modelo.
"""

import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import schemas as S


def load_heatmap(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def assert_operable(heatmap, target_cells=None):
    """Fail-closed: si el veredicto global no es OPERABLE, o alguna celda objetivo no lo es, aborta.

    `target_cells` es la lista de `cell_id` a tocar; si es None, exige que TODAS sean OPERABLE.
    Lanza ValueError con el detalle (no opera con señal incierta/no operable).
    """
    if heatmap.get("global_verdict") != S.VERDICT_OPERABLE:
        raise ValueError(f"veredicto global {heatmap.get('global_verdict')!r} != OPERABLE")
    by_cell = {c["cell_id"]: c["verdict"] for c in heatmap.get("cells", [])}
    cells = target_cells if target_cells is not None else list(by_cell)
    for cid in cells:
        if by_cell.get(cid) != S.VERDICT_OPERABLE:
            raise ValueError(f"celda {cid!r} no OPERABLE ({by_cell.get(cid)!r})")


def project_nullspace(delta, retain_cov, rank):
    """Proyecta `delta` al espacio nulo de la covarianza de Retain.

    TODO (Fase 3): SVD de `retain_cov` (top-k) + proyección ortogonal del delta. Requiere numpy.
    `rank` es el rango efectivo a conservar del delta post-proyección.
    """
    raise NotImplementedError("project_nullspace requiere numpy/torch (Fase 3)")


def operate(heatmap_path, delta, target_cells, w0_sha256, thresholds, out_manifest,
            retain_cov=None):
    """Flujo de operación: valida OPERABLE, proyecta, escribe W1 + delta_manifest.json."""
    heatmap = load_heatmap(heatmap_path)
    assert_operable(heatmap, target_cells)
    # TODO (Fase 3): cargar W0 read-only, proyectar delta, escribir W1, calcular W1_sha256.
    raise NotImplementedError("operate requiere el modelo + numpy/torch (Fase 3)")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--heatmap", default="artifacts/heatmap.json")
    ap.add_argument("--out-manifest", default="artifacts/delta_manifest.json")
    a = ap.parse_args(argv)
    # El flujo real se conecta en Fase 3. Acá solo validamos el contrato de entrada.
    heatmap = load_heatmap(a.heatmap)
    try:
        assert_operable(heatmap)
        print("OPERABLE: listo para operar (Fase 3 pendiente de modelo).")
    except ValueError as e:
        print(f"abortado (fail-closed): {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
