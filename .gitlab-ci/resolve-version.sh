#!/bin/sh
set -eu

environment="${1:-}"
override="${VERSION_OVERRIDE:-0}"
case "$environment" in
  e1) suffix='-develop'; override_version="${E1_VERSION:-}" ;;
  e2) suffix='-testing'; override_version="${E2_VERSION:-}" ;;
  e3) suffix=''; override_version="${E3_VERSION:-}" ;;
  *) echo "ERROR: Usage: $0 <e1|e2|e3>" >&2; exit 1 ;;
esac
case "$override" in
  0|'') core="${HVER_CORE:-}" ;;
  1) core="${override_version%-develop}"; core="${core%-testing}"; core="${core%-staging}" ;;
  *) echo 'ERROR: VERSION_OVERRIDE must be 0 or 1.' >&2; exit 1 ;;
esac
if [ -z "$core" ] || ! printf '%s\n' "$core" | LC_ALL=C grep -Eq '^[0-9]{4}\.[1-9][0-9]*\.(0|[1-9][0-9]*)$'; then
  echo 'ERROR: Missing or invalid HVer core. Run the HVer allocation job first.' >&2
  exit 1
fi
printf '%s%s\n' "$core" "$suffix"
