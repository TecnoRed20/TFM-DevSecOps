#!/usr/bin/env bash
# =========================================================================
# run-container-scan.sh — escaneo de imágenes con Trivy (vuln + misconfig + secret)
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need trivy || exit 127
need jq

for svc in ${SERVICES}; do
  ref="$(image_ref "$svc")"
  log "trivy image ${ref}"
  trivy image \
    --quiet \
    --scanners vuln,secret,misconfig \
    --severity LOW,MEDIUM,HIGH,CRITICAL \
    --ignore-unfixed=false \
    --format json \
    "${ref}" | jq 'del(.Results[]?.Secrets[]?.Match)' > "${REPORTS_DIR}/trivy-image-${svc}.json"
  ok "trivy image ${svc} → reports/trivy-image-${svc}.json"
done
