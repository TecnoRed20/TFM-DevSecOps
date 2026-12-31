#!/usr/bin/env bash
# Etapa 5. Configuración de Dockerfile. Compose lo cubre Semgrep en la etapa 3.
source "$(dirname "$0")/lib.sh"
need checkov

log "Checkov"
(cd "$ROOT" && checkov --directory app --framework dockerfile --quiet --compact --soft-fail \
  --skip-path node_modules --output json > "$REPORTS_DIR/checkov.json")

if [[ "${RUN_TRIVY_CONFIG:-false}" == true ]]; then
  need trivy
  log "Trivy config (opcional)"
  (cd "$ROOT" && trivy config --quiet --format json --output "$REPORTS_DIR/trivy-config.json" app)
fi
