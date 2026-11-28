#!/usr/bin/env bash
# =========================================================================
# run-container-build.sh — construye imágenes OCI (buildx) reproducibles
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need docker || exit 127
need jq

# Habilitar buildkit para reproducibilidad y multi-arch (si se desea)
export DOCKER_BUILDKIT=1
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --pretty=%ct 2>/dev/null || date +%s)}"

build_one() {
  local svc="$1"
  local ctx="${REPO_ROOT}/codigo/${svc}"
  [[ -f "${ctx}/Dockerfile" ]] || { err "sin Dockerfile en ${svc}"; return 1; }
  local ref; ref="$(image_ref "$svc")"
  local started; started="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  log "docker build ${svc} → ${ref}"
  docker build \
    --pull \
    --progress=plain \
    --label "org.opencontainers.image.revision=${COMMIT}" \
    --label "org.opencontainers.image.created=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --label "org.opencontainers.image.title=tfm-${svc}" \
    --tag "${ref}" \
    "${ctx}"
  jq -n --arg service "$svc" --arg commit "$COMMIT" --arg started "$started" \
    --arg finished "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    '{service: $service, commit: $commit, started: $started, finished: $finished}' \
    > "${REPORTS_DIR}/build-${svc}.json"
  ok "built ${ref}"
}

for svc in ${SERVICES}; do build_one "$svc"; done
