#!/bin/sh
# dashboard_access.sh — print the dashboard / gateway access URLs (shared by install, setup and
# the lib deployers). Reads /etc/hcma/dash.env for HCMA_DASH_HOST / HCMA_DASH_PORT; defaults to
# localhost:8787. This is the single place that knows where the dashboard lives, so every
# (re)deploy prints the same, always-current access info.
# SPDX-License-Identifier: Apache-2.0
set -eu

SRC="$(cd "$(dirname "$0")" && pwd)"
. "${SRC}/i18n.sh"
hcmai_parse_lang "$@"

DASH_HOST="localhost"
DASH_PORT="8787"
if [ -f /etc/hcma/dash.env ]; then
  . /etc/hcma/dash.env
fi
[ -n "${HCMA_DASH_HOST:-}" ] && DASH_HOST="${HCMA_DASH_HOST}"
[ -n "${HCMA_DASH_PORT:-}" ] && DASH_PORT="${HCMA_DASH_PORT}"

echo ""
t "  ACCESS" "  ACCESO"
echo "    Dashboard:   https://${DASH_HOST}:${DASH_PORT}/   (localhost/VPN-only)"
echo "    Gateway LLM: https://${DASH_HOST}:${DASH_PORT}/v1"
