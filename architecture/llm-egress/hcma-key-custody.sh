#!/bin/sh
# hcma-key-custody.sh — store a provider API key in /etc/hcma/llm-keys/<host> (readable only
# by hcma-llm-egress). The daemon then uses that key and ignores the client's key.
#
# Usage: sudo sh hcma-key-custody.sh <host>           (read key from stdin without echo)
#        sudo sh hcma-key-custody.sh <host> --delete   (--borrar remains supported)
# Example: sudo sh hcma-key-custody.sh openrouter.ai
#
# IMPORTANT: custody only protects the key if it is removed from dashboard/llm_config.json
# (delete it from the LLM connection panel) and rotated at the provider: the previous key was
# already accessible to the dashboard user.
set -eu
[ "$(id -u)" -eq 0 ] || exec sudo sh "$0" "$@"
HOST="${1:-}"
case "$HOST" in ""|"."|".."|"-"*|*/*|*..*|*[!a-z0-9.-]*) echo "usage: hcma-key-custody.sh <host> (lowercase host, e.g. openrouter.ai)" >&2; exit 2;; esac
F="/etc/hcma/llm-keys/$HOST"
if [ "${2:-}" = "--delete" ] || [ "${2:-}" = "--borrar" ]; then rm -f "$F"; echo "stored key for $HOST deleted"; exit 0; fi
printf 'API key for %s (not displayed): ' "$HOST" >&2
stty -echo 2>/dev/null || true
IFS= read -r KEY
stty echo 2>/dev/null || true
echo >&2
[ -n "$KEY" ] || { echo "empty key" >&2; exit 1; }
# (#228) escritura ATÓMICA: mktemp en el MISMO filesystem (mv = rename, sin ventana de clave
# vacía/parcial ni EACCES antes del chown) + chown/chmod ANTES del mv.
mkdir -p /etc/hcma/llm-keys
umask 077
TMP="$(mktemp /etc/hcma/llm-keys/.tmp.XXXXXX)"
# limpiar el temporal ante fallo (mv aún no corrió; rm -f de un path ya movido es no-op).
trap 'rm -f "${TMP}"' EXIT INT TERM
printf '%s\n' "$KEY" > "$TMP"
chown hcma-llm-egress "$TMP"
chmod 0400 "$TMP"
mv -f "$TMP" "$F"
trap - EXIT INT TERM
echo "ok: $F (0400, hcma-llm-egress). The daemon uses it immediately (read on each request)."
