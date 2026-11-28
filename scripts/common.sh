#!/usr/bin/env bash
# =========================================================================
# common.sh — utilidades compartidas por run-*.sh
# =========================================================================
set -Eeuo pipefail

# Directorios canónicos
REPO_ROOT="${REPO_ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)}"
REPORTS_DIR="${REPORTS_DIR:-${REPO_ROOT}/reports}"
SBOM_DIR="${SBOM_DIR:-${REPO_ROOT}/sbom}"
mkdir -p "${REPORTS_DIR}" "${SBOM_DIR}"

# Colores
if [[ -t 1 ]]; then
  C_RED=$'\033[0;31m'; C_GRN=$'\033[0;32m'; C_YEL=$'\033[0;33m'
  C_BLU=$'\033[0;34m'; C_RST=$'\033[0m'
else
  C_RED=""; C_GRN=""; C_YEL=""; C_BLU=""; C_RST=""
fi

log()  { echo "${C_BLU}[$(date -u +%H:%M:%S)] $*${C_RST}"; }
ok()   { echo "${C_GRN}[OK]${C_RST} $*"; }
warn() { echo "${C_YEL}[WARN]${C_RST} $*" >&2; }
err()  { echo "${C_RED}[ERR]${C_RST} $*"  >&2; }

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    err "Falta herramienta requerida: $1"
    return 127
  fi
}

# Servicios target (alterables por env)
SERVICES_DEFAULT="api-dotnet svc-node web-react"
SERVICES="${SERVICES:-$SERVICES_DEFAULT}"

# Imágenes
IMAGE_REGISTRY="${IMAGE_REGISTRY:-tfm}"
IMAGE_TAG="${IMAGE_TAG:-local}"

image_ref() {
  local svc="$1"
  echo "${IMAGE_REGISTRY}/${svc}:${IMAGE_TAG}"
}

# Branch/commit
BRANCH="${PIPELINE_BRANCH:-${GITHUB_BASE_REF:-${CI_MERGE_REQUEST_TARGET_BRANCH_NAME:-${GITHUB_REF_NAME:-${CI_COMMIT_REF_NAME:-$(git -C "${REPO_ROOT}" rev-parse --abbrev-ref HEAD 2>/dev/null || echo local)}}}}}"
COMMIT="${GITHUB_SHA:-${CI_COMMIT_SHA:-$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo local)}}"

export REPO_ROOT REPORTS_DIR SBOM_DIR SERVICES IMAGE_REGISTRY IMAGE_TAG BRANCH COMMIT
