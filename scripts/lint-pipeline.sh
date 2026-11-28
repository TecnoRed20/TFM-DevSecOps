#!/usr/bin/env bash
# =========================================================================
# lint-pipeline.sh — lints de YAML + Dockerfile + shell scripts
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"
status=0

if command -v yamllint >/dev/null 2>&1; then
  log "yamllint"
  yamllint -c "${REPO_ROOT}/.yamllint.yaml" "${REPO_ROOT}" || status=1
else
  err "Falta herramienta requerida: yamllint"
  status=1
fi

if command -v hadolint >/dev/null 2>&1; then
  log "hadolint"
  find "${REPO_ROOT}/codigo" -name Dockerfile -exec hadolint {} + || status=1
else
  warn "hadolint no instalado: Dockerfiles no verificados por este lint"
fi

if command -v shellcheck >/dev/null 2>&1; then
  log "shellcheck"
  find "${REPO_ROOT}/scripts" "${REPO_ROOT}/evaluacion" -name "*.sh" -exec shellcheck -x {} + || status=1
else
  err "Falta herramienta requerida: shellcheck"
  status=1
fi

if command -v actionlint >/dev/null 2>&1; then
  log "actionlint"
  actionlint -color "${REPO_ROOT}/.github/workflows/pipeline.yml" || status=1
else
  err "Falta herramienta requerida: actionlint"
  status=1
fi

exit "$status"
