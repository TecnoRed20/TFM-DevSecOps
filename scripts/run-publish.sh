#!/usr/bin/env bash
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

[[ "${ENABLE_PUBLISH:-false}" == true ]] || { err 'Publicacion no habilitada explicitamente'; exit 2; }
case "$BRANCH" in main|release/*) ;; *) err 'Rama no autorizada para publicar'; exit 2 ;; esac
need docker
need jq
[[ -n "${REGISTRY_HOST:-}" && -n "${REGISTRY_USER:-}" && -n "${REGISTRY_PASSWORD:-}" ]] || { err 'Registry no configurado'; exit 2; }
jq -e --arg commit "$COMMIT" '.block == false and .mode == "block" and .commit == $commit' \
  "${REPORTS_DIR}/gating-report.json" >/dev/null
docker load --input "${REPORTS_DIR}/images.tar"
printf '%s' "$REGISTRY_PASSWORD" | docker login "$REGISTRY_HOST" --username "$REGISTRY_USER" --password-stdin
for service in ${SERVICES}; do
  local_ref="tfm/${service}:${COMMIT}"
  remote_ref="$(image_ref "$service")"
  revision="$(docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$local_ref")"
  [[ "$revision" == "$COMMIT" ]] || { err 'La imagen no corresponde al commit evaluado'; exit 1; }
  docker tag "$local_ref" "$remote_ref"
  docker push "$remote_ref"
done
bash "${REPO_ROOT}/scripts/run-sign.sh"