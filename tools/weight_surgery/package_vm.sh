#!/bin/sh
# package_vm.sh — empaqueta el Q4 aprobado en un volumen read-only para la VM (Fase 4).
# Fuera del TCB de HCMA: no toca hcma-* ni px-motor.
#
# TODO (Fase 4, requiere llama.cpp + nodo con cómputo):
#   1. convertir el W1 aprobado a GGUF Q4 (convert_hf_to_gguf.py + llama-quantize).
#   2. armar weights.ext4 read-only con el Q4 + el manifiesto de linaje.
#   3. sha256 del volumen + rollback por hash (W1 <-> W0).
#
# Contrato de linaje (no romper):
#   W0_sha256 -> W1_sha256, heatmap_sha256, gate_report_sha256.
set -eu

WEIGHTS_Q4="${1:?uso: $0 <weights.q4.gguf>}"
OUT_EXT4="${2:-artifacts/weights.ext4}"

echo "TODO (Fase 4): empaquetar $WEIGHTS_Q4 en $OUT_EXT4 (read-only + sha256 + manifiesto)"
exit 1
