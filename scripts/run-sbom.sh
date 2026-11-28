#!/usr/bin/env bash
# =========================================================================
# run-sbom.sh — genera SBOM CycloneDX por imagen + por código fuente con Syft
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need syft || exit 127
need jq

for svc in ${SERVICES}; do
  ref="$(image_ref "$svc")"
  log "SBOM imagen ${ref}"
  syft "docker:${ref}" -o cyclonedx-json="${SBOM_DIR}/${svc}-image.cdx.json"
  syft "docker:${ref}" -o spdx-json="${SBOM_DIR}/${svc}-image.spdx.json"
  jq -e '.bomFormat == "CycloneDX" and (.specVersion | split(".") | .[0] == "1" and (.[1] | tonumber) >= 5) and (.components | type == "array" and length > 0)' \
    "${SBOM_DIR}/${svc}-image.cdx.json" >/dev/null

  src="${REPO_ROOT}/codigo/${svc}"
  if [[ -d "$src" ]]; then
    log "SBOM fuente ${svc}"
    syft "dir:${src}" -o cyclonedx-json="${SBOM_DIR}/${svc}-source.cdx.json"
  fi
done
ok "SBOMs → ${SBOM_DIR}"
