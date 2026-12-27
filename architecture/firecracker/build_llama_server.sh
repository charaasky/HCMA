#!/bin/sh
# build_llama_server.sh — descarga y verifica el binario estático llama-server (llama.cpp).
# SPDX-License-Identifier: Apache-2.0
#
# Descarga el release de llama.cpp y extrae `llama-server` a ./llama-server (que luego copia
# build_rootfs_firecracker.sh al rootfs). Igual que el kernel y Firecracker, NO se instala sin un
# SHA-256 fijado: el runtime de inferencia corre dentro de la microVM (guest no confiable), así
# que su integridad es parte del ancla de confianza.
#
# Uso:
#   HCMA_LLAMA_URL=<url-del-zip> HCMA_LLAMA_SERVER_SHA256=<sha256> sudo sh build_llama_server.sh
#
# El zip debe contener `llama-server` (en build/bin/ o en la raíz); el script lo busca. El URL y
# el SHA-256 se obtienen de la página de releases de llama.cpp (ggml-org/llama.cpp).
#
# Structured output / prompt caching (Tramo 2 del gateway LLM): el gateway envía
#   response_format={"type":"json_schema",...}  (llguidance en tags recientes de llama.cpp; GBNF
#   como fallback) y cache_prompt=true (reuso del prefijo de KV-cache).
# Si el tag descargado incluye llguidance, el binario lo expone en runtime; en tags sin llguidance
# el gateway degrada a json_object (HCMA_STRUCTURED_JSON=json_object). Verificar el tag antes de
# fijar URL/SHA-256: no hay flag de compilación en este script (usa binario precompilado).
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Re-running with sudo (root is required)..."
  exec sudo sh "$0" "$@"
fi

HERE=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
URL="${HCMA_LLAMA_URL:-}"
EXPECT="${HCMA_LLAMA_SERVER_SHA256:-}"

command -v curl >/dev/null 2>&1 || { echo "  missing curl" >&2; exit 1; }
command -v unzip >/dev/null 2>&1 || { echo "  missing unzip" >&2; exit 1; }
[ -n "$URL" ] || { echo "  ❌ HCMA_LLAMA_URL no fijado" >&2; exit 1; }
[ -n "$EXPECT" ] || { echo "  ❌ HCMA_LLAMA_SERVER_SHA256 no fijado (fijá el sha256 auditado del zip)" >&2; exit 1; }

TMPD="$(mktemp -d)"
trap 'rm -rf "$TMPD"' EXIT
ZIP="$TMPD/llama.zip"

echo "==> downloading llama.cpp release ..."
curl -fsSL --retry 3 --retry-delay 2 -o "$ZIP" "$URL"

ACTUAL=$(sha256sum "$ZIP" | awk '{print $1}')
if [ "$ACTUAL" != "$EXPECT" ]; then
  echo "  ❌ SHA-256 mismatch (esperado $EXPECT, obtenido $ACTUAL); refusing." >&2
  exit 1
fi
echo "  ok: llama.cpp release verificado (sha256=$ACTUAL)"

echo "==> extracting llama-server ..."
mkdir -p "$TMPD/x"
unzip -q "$ZIP" -d "$TMPD/x"
BIN="$(find "$TMPD/x" -type f -name 'llama-server' | head -n 1)"
[ -n "$BIN" ] || { echo "  ❌ no se encontró 'llama-server' en el zip" >&2; exit 1; }

install -m 0755 "$BIN" "$HERE/llama-server"
echo "==> llama-server ready: $HERE/llama-server"
