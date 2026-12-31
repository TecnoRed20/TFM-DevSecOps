#!/usr/bin/env bash
# Etapa 7. SBOM CycloneDX de cada imagen, validado contra el esquema oficial.
source "$(dirname "$0")/lib.sh"
need syft cyclonedx jq

for service in $SERVICES; do
  log "SBOM: $service"
  output="$SBOM_DIR/$service.cdx.json"
  syft scan "docker:$(image_ref "$service")" --quiet --output "cyclonedx-json=$output"
  jq -e '.components | length > 0' "$output" >/dev/null || fail "SBOM sin componentes: $service"
  cyclonedx validate --input-file "$output" --input-format json --fail-on-errors
done
