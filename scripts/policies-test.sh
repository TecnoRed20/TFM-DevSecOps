#!/usr/bin/env bash
# =========================================================================
# policies-test.sh — corre tests de Rego/OPA
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

if command -v opa >/dev/null 2>&1; then
  log "opa test"
  opa test "${REPO_ROOT}/policies/gating.rego" "${REPO_ROOT}/policies/gating.yaml" "${REPO_ROOT}/policies/test" -v
elif command -v conftest >/dev/null 2>&1; then
  log "conftest verify"
  conftest verify --policy "${REPO_ROOT}/policies" --data "${REPO_ROOT}/policies/gating.yaml"
else
  err "Necesitas opa o conftest instalado."
  exit 127
fi
