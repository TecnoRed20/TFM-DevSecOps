#!/usr/bin/env bash
# =========================================================================
# pipeline-local.sh — ejecuta TODO el pipeline localmente
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

S=( run-secret-scan.sh run-build-test.sh run-sast.sh run-sca.sh
    run-iac-scan.sh run-container-build.sh run-container-scan.sh
    run-sbom.sh run-gating.sh )

for s in "${S[@]}"; do
  log "▶ ${s}"
  bash "${REPO_ROOT}/scripts/${s}"
done
ok "Pipeline local completo."
