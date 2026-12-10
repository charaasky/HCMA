#!/bin/sh
# i18n.sh — installer output language. Default: English. Spanish via HCMA_LANG=es or --lang=es.
#
# Source this file, then emit user-facing output with:
#   t  "English" "Spanish"     (stdout)
#   te "English" "Spanish"     (stderr)
#
# Select Spanish with any of:
#   HCMA_LANG=es sh architecture/hcma-install.sh
#   sh architecture/hcma-install.sh --lang=es        (or --es)
#   sh architecture/hcma-install.sh --lang=en        (explicit English default)

HCMA_LANG="${HCMA_LANG:-en}"

# Normalize the language token.
case "${HCMA_LANG}" in
  es|ES|espanol|español|spanish|Spanish) HCMA_LANG=es ;;
  *) HCMA_LANG=en ;;
esac

# Parse a --lang=es|en / --es / --en flag from the caller's positional arguments.
# Call once at the top of each entry-point script (after sourcing this file).
hcmai_parse_lang() {
  for _a in "$@"; do
    case "${_a}" in
      --lang=es|--es) HCMA_LANG=es ;;
      --lang=en|--en) HCMA_LANG=en ;;
    esac
  done
  export HCMA_LANG
}

# Print the message for the active language (arg1=English, arg2=Spanish).
t() {
  if [ "${HCMA_LANG}" = es ]; then
    printf '%s\n' "${2:-$1}"
  else
    printf '%s\n' "${1}"
  fi
}

# Same as t(), but to stderr.
te() {
  t "$@" >&2
}
