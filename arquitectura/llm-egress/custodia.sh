#!/bin/sh
# custodia.sh — guarda la API key de un proveedor en /etc/hcma/llm-keys/<host> (solo legible por
# hcma-llm-egress). A partir de ahí el daemon USA ESA key e IGNORA la que mande el cliente.
#
# Uso:  sudo sh custodia.sh <host>            (la key se lee por stdin, sin eco)
#       sudo sh custodia.sh <host> --borrar
# Ej.:  sudo sh custodia.sh openrouter.ai
#
# IMPORTANTE: la custodia solo protege si la key DEJA de estar en dashboard/llm_config.json
# (borrala desde el panel «Conexión del LLM») y la ROTÁS en el proveedor: la anterior ya estuvo
# al alcance del usuario del dashboard.
set -eu
[ "$(id -u)" -eq 0 ] || exec sudo sh "$0" "$@"
HOST="${1:-}"
case "$HOST" in ""|*/*|*..*|*[!a-z0-9.-]*) echo "uso: custodia.sh <host>  (host en minúsculas, ej. openrouter.ai)" >&2; exit 2;; esac
F="/etc/hcma/llm-keys/$HOST"
if [ "${2:-}" = "--borrar" ]; then rm -f "$F"; echo "key custodiada de $HOST eliminada"; exit 0; fi
printf 'API key de %s (no se muestra): ' "$HOST" >&2
stty -echo 2>/dev/null || true
IFS= read -r KEY
stty echo 2>/dev/null || true
echo >&2
[ -n "$KEY" ] || { echo "key vacía" >&2; exit 1; }
umask 077
printf '%s\n' "$KEY" > "$F"
chown hcma-llm-egress "$F"; chmod 0400 "$F"
echo "ok: $F (0400, hcma-llm-egress). El daemon la usa de inmediato (se lee en cada request)."
