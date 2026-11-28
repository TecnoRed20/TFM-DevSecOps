#!/usr/bin/env bash
# =========================================================================
# run-gating.sh — Pipeline gating con OPA/Rego + conftest
#
# Pasos:
#   1) normaliza reports/*.json a reports/findings.json
#   2) enriquece con EPSS+KEV → reports/findings.enriched.json
#   3) evalúa policies/gating.rego con conftest
#   4) genera reports/gating-report.json y reports/gating-report.md
#   5) exit 1 si decision.block && mode=block, else 0
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need python3   || exit 127
need jq
need opa

PY="${REPO_ROOT}/scripts"

log "1) normalize"
normalize_args=(
  --out "${REPORTS_DIR}/findings.json"
  --semgrep "${REPORTS_DIR}/semgrep.sarif"
  --gitleaks "${REPORTS_DIR}/gitleaks.json"
  --checkov "${REPORTS_DIR}/checkov.json"
  --trivy-config "${REPORTS_DIR}/trivy-config.json"
  --vex "${REPO_ROOT}/policies/exceptions.vex.json"
)
for service in ${SERVICES}; do
  normalize_args+=(--trivy "${REPORTS_DIR}/trivy-fs-${service}.json" "${REPORTS_DIR}/trivy-image-${service}.json")
  if [[ "$service" == "api-dotnet" ]]; then
    normalize_args+=(--scs "${REPORTS_DIR}/scs.sarif")
  else
    normalize_args+=(--eslint "${REPORTS_DIR}/eslint-${service}.sarif")
  fi
done
if [[ "${RUN_DEPENDENCY_CHECK:-false}" == "true" ]]; then
  normalize_args+=(--dc "${REPORTS_DIR}/dc/dependency-check-report.json")
fi
[[ ! -f "${REPORTS_DIR}/trufflehog.json" ]] || normalize_args+=(--trufflehog "${REPORTS_DIR}/trufflehog.json")
python3 "${PY}/normalize.py" "${normalize_args[@]}"

log "2) enrich (EPSS+KEV)"
enrich_args=(--in "${REPORTS_DIR}/findings.json" --out "${REPORTS_DIR}/findings.enriched.json")
[[ -z "${EPSS_CSV:-}" ]] || enrich_args+=(--epss-csv "${EPSS_CSV}")
[[ -z "${KEV_JSON:-}" ]] || enrich_args+=(--kev-json "${KEV_JSON}")
[[ "${ENRICH_OFFLINE:-false}" != "true" ]] || enrich_args+=(--offline)
python3 "${PY}/enrich.py" "${enrich_args[@]}"

log "3) OPA evaluation"
INPUT_JSON="${REPORTS_DIR}/gating-input.json"
jq -n \
  --slurpfile f "${REPORTS_DIR}/findings.enriched.json" \
  --arg branch "${BRANCH}" \
  --arg commit "${COMMIT}" \
  --arg repo   "${REPO_NAME:-tfm-devsecops}" \
  '{context: {branch: $branch, commit: $commit, repo: $repo}, findings: $f[0].findings}' \
  > "${INPUT_JSON}"

DECISION_JSON="${REPORTS_DIR}/gating-report.json"
if command -v opa >/dev/null 2>&1; then
  opa eval --fail --format json \
    --data "${REPO_ROOT}/policies/gating.rego" \
    --data "${POLICY_FILE:-${REPO_ROOT}/policies/gating.yaml}" \
    --input "${INPUT_JSON}" \
    'data.tfm.gating.decision' \
    | jq -e '.result[0].expressions[0].value | select(type == "object") | select((.block | type) == "boolean" and (.mode == "block" or .mode == "warn"))' > "${DECISION_JSON}"
else
  err "opa no disponible (instalar https://www.openpolicyagent.org)"
  exit 127
fi

log "4) Markdown report"
python3 - "${DECISION_JSON}" "${REPORTS_DIR}/gating-report.md" <<'PY'
import json, sys, datetime
inp, outp = sys.argv[1], sys.argv[2]
d = json.load(open(inp, encoding="utf-8"))
lines = []
lines.append(f"# Gating report — branch `{d.get('branch','?')}` (commit `{d.get('commit','?')[:8]}`)")
lines.append("")
lines.append(f"- **Mode**: `{d.get('mode','?')}`")
lines.append(f"- **Block**: `{d.get('block', False)}`")
s = d.get("summary", {})
lines.append(f"- **Findings totales**: {s.get('total', 0)}  ·  ignorados via VEX: {s.get('ignored_vex',0)}")
lines.append(f"- **Violaciones**: {s.get('violations', 0)}")
lines.append("")
lines.append("## Por categoría")
for k,v in (s.get("by_category") or {}).items():
    lines.append(f"- {k}: {v}")
lines.append("")
lines.append("## Por severidad")
for k,v in (s.get("by_severity") or {}).items():
    lines.append(f"- {k}: {v}")
lines.append("")
lines.append("## Violaciones (top 50)")
lines.append("| rule | id | severity | category | location | reason |")
lines.append("|---|---|---|---|---|---|")
for v in (d.get("violations") or [])[:50]:
    lines.append(f"| {v.get('rule')} | `{v.get('finding')}` | {v.get('severity')} | {v.get('category')} | `{v.get('location')}` | {v.get('reason')} |")
lines.append("")
lines.append(f"_Generated: {datetime.datetime.utcnow().isoformat()}Z_")
open(outp,"w",encoding="utf-8").write("\n".join(lines))
PY

ok "gating-report → ${REPORTS_DIR}/gating-report.{json,md}"

BLOCK="$(jq -r '.block' "${DECISION_JSON}")"
MODE_OUT="$(jq -r '.mode'  "${DECISION_JSON}")"
log "decision: mode=${MODE_OUT} block=${BLOCK}"
if [[ "${BLOCK}" == "true" && "${MODE_OUT}" == "block" ]]; then
  err "Pipeline bloqueado por política."
  exit 1
fi
ok "Gating PASSED"
