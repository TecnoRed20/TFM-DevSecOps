#!/usr/bin/env bash
# =========================================================================
# run-secret-scan.sh — Gitleaks + (opcional) TruffleHog
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

log "Secret scan: branch=${BRANCH} commit=${COMMIT}"
need gitleaks || exit 127

GL_OUT="${REPORTS_DIR}/gitleaks.json"
scan_options=()
if ! git -C "${REPO_ROOT}" rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  warn "Sin Git: se analiza el directorio, no el historial."
  scan_options+=(--no-git)
fi
gitleaks detect \
  --source "${REPO_ROOT}" \
  --config "${REPO_ROOT}/.gitleaks.toml" \
  --report-format json \
  --report-path "${GL_OUT}" \
  --redact \
  --no-banner \
  --exit-code 0 "${scan_options[@]}"
[[ -s "${GL_OUT}" ]] || { err "Gitleaks no genero informe"; exit 1; }
ok "gitleaks → ${GL_OUT}"

if [[ "${RUN_TRUFFLEHOG:-false}" == "true" ]]; then
  need trufflehog
  need python3
  TH_OUT="${REPORTS_DIR}/trufflehog.json"
  trufflehog git "file://${REPO_ROOT}" \
    --no-verification --json | python3 -c '
import json, sys
for line in sys.stdin:
    if line.strip():
        row = json.loads(line)
        for field in ("Raw", "RawV2", "Redacted"):
            row.pop(field, None)
        print(json.dumps(row))
' > "${TH_OUT}"
  ok "trufflehog → ${TH_OUT}"
fi
