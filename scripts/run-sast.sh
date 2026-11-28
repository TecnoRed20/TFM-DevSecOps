#!/usr/bin/env bash
# =========================================================================
# run-sast.sh — Semgrep + SecurityCodeScan + ESLint (security plugins)
# Salidas SARIF en reports/.
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

# ---------- Semgrep ----------
need semgrep
  log "Semgrep"
  semgrep \
    --config "${REPO_ROOT}/security/semgrep/rules.yml" \
    --sarif --output "${REPORTS_DIR}/semgrep.sarif" \
    --strict \
    --exclude '**/node_modules/**' --exclude '**/bin/**' --exclude '**/obj/**' \
    --exclude '**/dist/**' --exclude '**/coverage/**' --exclude '**/test/**' \
    --exclude '**/*.test.*' --exclude '**/Api.Tests/**' --exclude testing \
    "${REPO_ROOT}/codigo"
  ok "semgrep → ${REPORTS_DIR}/semgrep.sarif"

# ---------- SecurityCodeScan (.NET) ----------
if [[ "${SERVICES}" == *api-dotnet* ]]; then
  need dotnet
  log "SecurityCodeScan (.NET via dotnet build con SARIF)"
  (
    cd "${REPO_ROOT}/codigo/api-dotnet"
    # SCS está como analyzer; el SARIF se emite via /p:ErrorLog
    dotnet build Api/Api.csproj -c Release --no-incremental \
      /p:TreatWarningsAsErrors=false \
      /p:ErrorLog="${REPORTS_DIR}/scs.sarif%2Cversion=2.1" \
      /p:RunAnalyzersDuringBuild=true
  )
fi

# ---------- ESLint (svc-node + web-react) ----------
for svc in svc-node web-react; do
  if [[ "${SERVICES}" == *${svc}* && -d "${REPO_ROOT}/codigo/${svc}" ]]; then
    log "ESLint ${svc}"
    (
      cd "${REPO_ROOT}/codigo/${svc}"
      npm ci --ignore-scripts
      lint_status=0
      npx --no-install eslint . \
        --format @microsoft/eslint-formatter-sarif \
        --output-file "${REPORTS_DIR}/eslint-${svc}.sarif" \
        || lint_status=$?
      if [[ "$lint_status" -gt 1 || ! -s "${REPORTS_DIR}/eslint-${svc}.sarif" ]]; then
        err "ESLint ${svc} no pudo producir un informe valido"
        exit 1
      fi
    )
  fi
done
