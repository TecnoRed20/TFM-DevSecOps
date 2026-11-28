#!/usr/bin/env bash
# =========================================================================
# run-sca.sh — análisis SCA: Trivy fs + OWASP Dependency-Check
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

# ---------- Trivy fs ----------
need trivy
  log "Trivy fs (vuln+license)"
  for svc in ${SERVICES}; do
    [[ -d "${REPO_ROOT}/codigo/${svc}" ]] || continue
    trivy fs \
      --quiet \
      --scanners vuln \
      --severity LOW,MEDIUM,HIGH,CRITICAL \
      --format json \
      --output "${REPORTS_DIR}/trivy-fs-${svc}.json" \
      "${REPO_ROOT}/codigo/${svc}"
  done
  ok "trivy fs → reports/trivy-fs-*.json"

# ---------- OWASP Dependency-Check ----------
if [[ "${RUN_DEPENDENCY_CHECK:-false}" == "true" ]]; then
  need dependency-check
  log "Dependency-Check"
  DC_OUT="${REPORTS_DIR}/dc"
  mkdir -p "${DC_OUT}"
  dependency-check \
    --project "tfm-devsecops" \
    --scan "${REPO_ROOT}/codigo" \
    --format JSON --format HTML --format SARIF \
    --out "${DC_OUT}" \
    --enableExperimental \
    ${DC_NVD_API_KEY:+--nvdApiKey "${DC_NVD_API_KEY}"} \
    --failOnCVSS 11
  ok "dependency-check → ${DC_OUT}"
else
  log "Dependency-Check omitido (opcional; RUN_DEPENDENCY_CHECK=true para habilitarlo)"
fi
