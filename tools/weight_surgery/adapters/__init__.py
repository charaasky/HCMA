"""Adapters del quirófano (fuera del TCB de HCMA).

`base.py` es la interfaz (no importa `torch`). El adapter denso real vive en
`transformers_adapter.py` y se importa explícitamente
(`from adapters.transformers_adapter import TransformersAdapter`) para no arrastrar `torch` al
importar el paquete.
"""
from .base import ModelAdapter, cell_id

__all__ = ["ModelAdapter", "cell_id"]
