#!/usr/bin/env bash
# Etapa 1. Secretos en el código y en todo el histórico.
source "$(dirname "$0")/lib.sh"
need gitleaks git

[[ "$(git -C "$ROOT" rev-parse --is-shallow-repository)" == false ]] ||
  fail "Clonado superficial: el histórico no se puede analizar"
gitleaks git "$ROOT" --config "$ROOT/pipeline/rules/gitleaks.toml" --redact --no-banner --exit-code 0 \
  --report-format json --report-path "$REPORTS_DIR/gitleaks.json"
