#!/bin/sh
# build_weights_disk.sh — descarga un modelo GGUF y crea weights.ext4 (segundo disco read-only).
# SPDX-License-Identifier: Apache-2.0
#
# El modelo NO se versiona ni se mete en el rootfs: va en un segundo disco read-only (weights.ext4)
# que guest_init monta en /mnt/weights y llama-server lee desde ahí. Igual que el kernel y
# llama-server, no se instala sin un SHA-256 fijado (fail-closed). El tamaño del ext4 se calcula
# del tamaño del modelo + ~5% (reserva de mkfs.ext4) + margen.
#
# Uso:
#   HCMA_MODEL_URL=<url> HCMA_MODEL_SHA256=<sha256> [HCMA_MODEL_FILE=model.gguf] \
#     [HCMA_WEIGHTS_MARGIN_MB=64] sudo sh build_weights_disk.sh
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required for mkfs.ext4 + mount)..."
  exec sudo sh "$0" "$@"
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
IMG="$HERE/weights.ext4"
URL="${HCMA_MODEL_URL:-}"
EXPECT="${HCMA_MODEL_SHA256:-}"
MODEL_FILE="${HCMA_MODEL_FILE:-model.gguf}"
MARGIN_MB="${HCMA_WEIGHTS_MARGIN_MB:-64}"

command -v curl >/dev/null 2>&1 || { echo "  missing curl" >&2; exit 1; }
command -v mkfs.ext4 >/dev/null 2>&1 || { echo "  missing mkfs.ext4 (e2fsprogs)" >&2; exit 1; }
[ -n "$URL" ] || { echo "  ❌ HCMA_MODEL_URL no fijado" >&2; exit 1; }
[ -n "$EXPECT" ] || { echo "  ❌ HCMA_MODEL_SHA256 no fijado (fijá el sha256 auditado del modelo)" >&2; exit 1; }

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
MODEL="$TMPD/$MODEL_FILE"

echo "==> downloading model ($MODEL_FILE) ..."
curl -fsSL --retry 3 --retry-delay 2 -o "$MODEL" "$URL"

ACTUAL=$(sha256sum "$MODEL" | awk '{print $1}')
if [ "$ACTUAL" != "$EXPECT" ]; then
  echo "  ❌ model SHA-256 mismatch (esperado $EXPECT, obtenido $ACTUAL); refusing." >&2
  exit 1
fi
echo "  ok: model verificado (sha256=$ACTUAL)"

SIZE_BYTES=$(stat -c %s "$MODEL")
SIZE_MB=$(( (SIZE_BYTES / 1048576) + (SIZE_BYTES / 1048576 / 20) + MARGIN_MB ))

echo "==> creating weights.ext4 (${SIZE_MB}M, read-only) ..."
rm -f "$IMG"
truncate -s "${SIZE_MB}M" "$IMG"
mkfs.ext4 -F "$IMG" >/dev/null 2>&1

MNT="$(mktemp -d)"
mount -o loop "$IMG" "$MNT"
install -m 0644 "$MODEL" "$MNT/$MODEL_FILE"
umount "$MNT"
rmdir "$MNT"

echo "==> weights.ext4 ready: $IMG ($SIZE_MB MB, $MODEL_FILE)"
