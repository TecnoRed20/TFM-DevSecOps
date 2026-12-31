#!/usr/bin/env bash
# Etapa 6b. Vulnerabilidades y secretos dentro de las imágenes.
source "$(dirname "$0")/lib.sh"
need trivy jq

for service in $SERVICES; do
  log "Trivy image: $service"
  # El valor de un secreto nunca llega al informe guardado.
  trivy image --quiet --scanners vuln,secret --format json "$(image_ref "$service")" |
    jq 'del(.Results[]?.Secrets[]? | .Match, .Code)' > "$REPORTS_DIR/trivy-image-$service.json"
done
