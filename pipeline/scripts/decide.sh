#!/usr/bin/env bash
# Etapa 8. Normaliza, enriquece y decide.
# Solo necesita los informes, Python y OPA: sirve también para recalcular un paquete guardado.
#   SNAPSHOT_DIR  instantáneas de EPSS y KEV; si no se indica, se descargan
#   POLICY_FILE   datos de la política (por defecto, policy/gating.yaml)
#   DECISION_DATE fecha para la caducidad de las excepciones (AAAA-MM-DD)
#   REPORT_ROOT   prefijo adicional que se elimina de las rutas
#   CVSS_RULE     orden | maximo
source "$(dirname "$0")/lib.sh"
need python3 opa

policy="$ROOT/policy"
normalizer="$ROOT/pipeline/normalizer"
rm -f "$REPORTS_DIR"/{findings,decision}.json "$REPORTS_DIR/decision.md"

read -r -a services <<< "$SERVICES"
python3 "$normalizer/normalize.py" --reports "$REPORTS_DIR" --services "${services[@]}" \
  --iac-severity "$policy/iac-severity.json" --root "$ROOT" --root "${REPORT_ROOT:-}" \
  --cvss-rule "${CVSS_RULE:-orden}" --out "$REPORTS_DIR/findings.json"

enrich=(--in "$REPORTS_DIR/findings.json" --out "$REPORTS_DIR/findings.json" --vex "$policy/vex.cdx.json")
if [[ -n "${SNAPSHOT_DIR:-}" ]]; then
  enrich+=(--snapshots "$SNAPSHOT_DIR")
else
  enrich+=(--snapshots "$REPORTS_DIR/instantaneas" --download)
fi
[[ -z "${DECISION_DATE:-}" ]] || enrich+=(--today "$DECISION_DATE")
python3 "$normalizer/enrich.py" "${enrich[@]}"

python3 - "$REPORTS_DIR/findings.json" "$BRANCH" "$COMMIT" "$PLATFORM" "$RUN_URL" > "$REPORTS_DIR/opa-input.json" <<'PY'
import json, sys
path, branch, commit, platform, url = sys.argv[1:]
json.dump({"context": {"branch": branch, "commit": commit, "platform": platform, "run": url},
           "findings": json.load(open(path, encoding="utf-8"))["findings"]}, sys.stdout)
PY
opa eval --fail --format raw --data "$policy/gating.rego" --data "${POLICY_FILE:-$policy/gating.yaml}" \
  --input "$REPORTS_DIR/opa-input.json" 'data.tfm.gating.decision' > "$REPORTS_DIR/decision.json" ||
  fail "La política o la entrada no son válidas: no hay decisión"
rm "$REPORTS_DIR/opa-input.json"

python3 "$normalizer/report.py" --decision "$REPORTS_DIR/decision.json" --findings "$REPORTS_DIR/findings.json" \
  --policy-dir "$policy" --trivy-version "$REPORTS_DIR/trivy-version.json" --markdown "$REPORTS_DIR/decision.md"
[[ -z "${GITHUB_STEP_SUMMARY:-}" ]] || cat "$REPORTS_DIR/decision.md" >> "$GITHUB_STEP_SUMMARY"
cat "$REPORTS_DIR/decision.md"

if python3 -c 'import json,sys; sys.exit(json.load(open(sys.argv[1], encoding="utf-8"))["block"])' "$REPORTS_DIR/decision.json"; then
  log "Decisión: apta"
else
  log "Decisión: bloqueada por la política"
  trap - ERR
  exit 1
fi
