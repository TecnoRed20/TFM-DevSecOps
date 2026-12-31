#!/usr/bin/env bash
# Etapa 4. Dependencias declaradas en los ficheros de bloqueo.
source "$(dirname "$0")/lib.sh"
need trivy

for service in $SERVICES; do
  log "Trivy fs: $service"
  trivy fs --quiet --scanners vuln --format json \
    --skip-dirs '**/bin' --skip-dirs '**/obj' --skip-dirs '**/node_modules' \
    --skip-dirs '**/dist' --skip-dirs '**/coverage' \
    --output "$REPORTS_DIR/trivy-fs-$service.json" "$ROOT/app/$service"
done
trivy version --format json > "$REPORTS_DIR/trivy-version.json"
