#!/usr/bin/env bash
# =========================================================================
# run-build-test.sh — build + tests unitarios de los 3 servicios
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

build_dotnet() {
  log "build api-dotnet"
  (
    cd "${REPO_ROOT}/codigo/api-dotnet"
    dotnet restore --locked-mode
    dotnet build  -c Release --no-restore
    dotnet test   -c Release --no-build --logger "trx;LogFileName=${REPORTS_DIR}/api-dotnet.trx" \
                  --results-directory "${REPORTS_DIR}" \
                  --collect:"XPlat Code Coverage"
  )
  ok "api-dotnet"
}

build_node() {
  log "build svc-node"
  (
    cd "${REPO_ROOT}/codigo/svc-node"
    npm ci --ignore-scripts
    npm run lint
    npm run typecheck
    npm run build
    npm test
  )
  ok "svc-node"
}

build_web() {
  log "build web-react"
  (
    cd "${REPO_ROOT}/codigo/web-react"
    npm ci --ignore-scripts
    npm run lint
    npm run typecheck
    npm run build
    npm test
  )
  ok "web-react"
}

for svc in ${SERVICES}; do
  case "$svc" in
    api-dotnet) build_dotnet ;;
    svc-node)   build_node   ;;
    web-react)  build_web    ;;
    *) err "servicio desconocido: $svc"; exit 2 ;;
  esac
done
