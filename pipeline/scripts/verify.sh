#!/usr/bin/env bash
# Etapa 10. Comprobaciones del consumidor sobre una imagen publicada.
# Solo necesita cosign, jq y cyclonedx: ni el código ni credenciales de publicación.
# Uso: verify.sh registro/imagen@sha256:…
#   EXPECTED_REPO      propietario/repositorio
#   EXPECTED_WORKFLOW  fichero del flujo (por defecto, .github/workflows/pipeline.yml)
#   EXPECTED_REF       referencia de Git (por defecto, refs/heads/main)
source "$(dirname "$0")/lib.sh"
need cosign jq cyclonedx

image="${1:-}"
[[ "$image" =~ ^[^[:space:]@]+@sha256:[a-f0-9]{64}$ ]] || fail "Indique la imagen por digest, no por etiqueta"
repo="${EXPECTED_REPO:?Indique EXPECTED_REPO}"
ref="${EXPECTED_REF:-refs/heads/main}"
workflow="${EXPECTED_WORKFLOW:-.github/workflows/pipeline.yml}"
digest="${image##*@sha256:}"
# Identidad y emisor exactos, sin expresiones regulares.
identity=(--certificate-identity "https://github.com/$repo/$workflow@$ref"
          --certificate-oidc-issuer https://token.actions.githubusercontent.com)
work="$(mktemp -d)"

log "Firma"
cosign verify "${identity[@]}" "$image" > "$work/firma.json" 2> "$work/error" || fail "Firma rechazada: $(tail -n 1 "$work/error")"

log "SBOM"
cosign verify-attestation "${identity[@]}" --type cyclonedx "$image" > "$work/sbom.jsonl" 2> "$work/error" ||
  fail "SBOM rechazado: $(tail -n 1 "$work/error")"
head -n 1 "$work/sbom.jsonl" | jq '.payload | @base64d | fromjson' > "$work/sbom-statement.json"
jq -e --arg digest "$digest" 'any(.subject[]; .digest.sha256 == $digest)' "$work/sbom-statement.json" >/dev/null ||
  fail "El SBOM no corresponde a la imagen"
jq '.predicate' "$work/sbom-statement.json" > "$work/sbom.cdx.json"
cyclonedx validate --input-file "$work/sbom.cdx.json" --input-format json --fail-on-errors >/dev/null ||
  fail "El SBOM no cumple el esquema CycloneDX"

log "Procedencia"
cosign verify-attestation "${identity[@]}" --type slsaprovenance1 "$image" > "$work/procedencia.jsonl" 2> "$work/error" ||
  fail "Procedencia rechazada: $(tail -n 1 "$work/error")"
head -n 1 "$work/procedencia.jsonl" | jq '.payload | @base64d | fromjson' > "$work/procedencia.json"
jq -e --arg digest "$digest" --arg repo "https://github.com/$repo" --arg path "$workflow" --arg ref "$ref" '
  any(.subject[]; .digest.sha256 == $digest)
  and .predicateType == "https://slsa.dev/provenance/v1"
  and .predicate.buildDefinition.externalParameters.workflow.repository == $repo
  and .predicate.buildDefinition.externalParameters.workflow.path == $path
  and .predicate.buildDefinition.externalParameters.workflow.ref == $ref
  and (.predicate.runDetails.builder.id | startswith("https://github.com/"))
' "$work/procedencia.json" >/dev/null || fail "La procedencia no describe el repositorio y el flujo esperados"

jq -n --arg image "$image" --slurpfile sbom "$work/sbom.cdx.json" --slurpfile provenance "$work/procedencia.json" '{
  imagen: $image, firma: true, sbom: true, procedencia: true,
  componentes_sbom: ($sbom[0].components | length), version_cyclonedx: $sbom[0].specVersion,
  constructor: $provenance[0].predicate.runDetails.builder.id,
  commit: $provenance[0].predicate.buildDefinition.resolvedDependencies[0].digest.gitCommit,
  ejecucion: $provenance[0].predicate.runDetails.metadata.invocationId
}'
[[ -z "${KEEP_EVIDENCE:-}" ]] || { mkdir -p "$KEEP_EVIDENCE"; cp "$work"/*.json* "$KEEP_EVIDENCE/"; }
log "Verificación correcta"
