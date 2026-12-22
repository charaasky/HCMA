"""Interfaz `ModelAdapter` — denso hoy, MoE mañana.

El adapter desacopla `diagnose`/`operate`/`gate` del formato concreto del modelo (safetensors +
transformers hoy, GGUF en la VM mañana). Cell IDs canónicos: `L{layer}.{attn|mlp}[.e{expert}]`.

Regla de diseño (no bifurcar por modelo): la interfaz base **ya** soporta MoE vía
`router_logits_hook()` opcional, que un adapter denso deja en `None`. Así no se reescribe al
escalar. NO importa `torch` acá (el adapter real lo hará en su módulo concreto).
"""

from abc import ABC, abstractmethod


def cell_id(layer, part, expert=None):
    """ID canónico `L{layer}.{attn|mlp}[.e{expert}]`."""
    base = f"L{layer}.{part}"
    return f"{base}.e{expert}" if expert is not None else base


class ModelAdapter(ABC):
    """Contrato mínimo para diagnosis/cirugía. El adapter real (torch/GGUF) lo implementa."""

    @abstractmethod
    def model_id(self) -> str:
        """Identificador canónico del modelo (ej. `Qwen2.5-1.5B-Instruct`)."""

    @abstractmethod
    def iter_cells(self) -> list[str]:
        """Itera los `cell_id` canónicos de todas las celdas operables del modelo."""

    @abstractmethod
    def forward(self, prompt: str) -> dict:
        """Corre el modelo sobre `prompt` y devuelve un dict con:

        - `output`: texto crudo generado (para el verificador mecánico).
        - `activations`: `{cell_id: vector}` (list[float]) por celda observada.
        - `router_logits`: `{layer: vector}` en MoE, o `None` en denso.
        """

    def router_logits_hook(self):
        """Hook de logits del router MoE (opcional). Un adapter denso devuelve `None`.

        El adapter MoE lo sobrecarga para exponer los logits del router por capa/token; el denso
        no necesita reimplementarlo.
        """
