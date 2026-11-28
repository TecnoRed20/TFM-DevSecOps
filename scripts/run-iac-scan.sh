#!/usr/bin/env bash
# =========================================================================
# run-iac-scan.sh — Checkov + Trivy config (Dockerfiles, compose, k8s, etc.)
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need checkov
need trivy
  log "Checkov"
  checkov \
    --directory "${REPO_ROOT}" \
    --framework dockerfile --quiet --output json --soft-fail \
    > "${REPORTS_DIR}/checkov.json"
  ok "checkov → ${REPORTS_DIR}/checkov.json"

  log "Trivy config"
  trivy config \
    --quiet \
    --severity LOW,MEDIUM,HIGH,CRITICAL \
    --format json \
    --output "${REPORTS_DIR}/trivy-config.json" \
    "${REPO_ROOT}"
  ok "trivy config → ${REPORTS_DIR}/trivy-config.json"
