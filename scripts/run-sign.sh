#!/usr/bin/env bash
# =========================================================================
# run-sign.sh — firma imágenes con cosign + SLSA provenance attestation.
#
# Modos:
#   MODE=keyless (default en CI con OIDC):
#       cosign sign --yes <ref>
#       cosign attest --type slsaprovenance --predicate provenance.json
#
#   MODE=keyfile (local/CI on-prem):
#       requiere COSIGN_KEY=path COSIGN_PASSWORD env
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need cosign || exit 127
need docker
need jq
MODE="${MODE:-keyless}"
identity_args=()
[[ -z "${SIGSTORE_ID_TOKEN:-}" ]] || identity_args+=(--identity-token "$SIGSTORE_ID_TOKEN")

[[ "$COMMIT" =~ ^([a-f0-9]{40}|[a-f0-9]{64})$ ]] || { err "Commit verificable requerido para procedencia"; exit 2; }
[[ -n "${BUILDER_ID:-}" && -n "${BUILD_URI:-}" && -n "${BUILD_TYPE:-}" ]] || { err "BUILDER_ID, BUILD_URI y BUILD_TYPE requeridos"; exit 2; }

build_provenance() {
  local svc="$1"
  local out="${REPORTS_DIR}/provenance-${svc}.json"
  jq -e --arg commit "$COMMIT" '.commit == $commit and (.started | type == "string") and (.finished | type == "string")' \
    "${REPORTS_DIR}/build-${svc}.json" >/dev/null
  jq -n --slurpfile build "${REPORTS_DIR}/build-${svc}.json" \
    --arg builder "$BUILDER_ID" --arg uri "$BUILD_URI" --arg type "$BUILD_TYPE" \
    --arg service "$svc" --arg branch "$BRANCH" --arg commit "$COMMIT" '
    {buildDefinition: {
      buildType: $type,
      externalParameters: {service: $service, branch: $branch},
      internalParameters: {},
      resolvedDependencies: [{uri: $uri, digest: {sha1: $commit}}]
    }, runDetails: {
      builder: {id: $builder},
      metadata: {startedOn: $build[0].started, finishedOn: $build[0].finished}
    }}' > "$out"
  echo "$out"
}

for svc in ${SERVICES}; do
  ref="$(docker image inspect "$(image_ref "$svc")" | jq -er --arg prefix "${IMAGE_REGISTRY}/${svc}@sha256:" '.[0].RepoDigests[] | select(startswith($prefix))')"
  [[ "$ref" =~ @sha256:[a-f0-9]{64}$ ]] || { err "Digest publicado no encontrado"; exit 2; }
  jq -e '.bomFormat == "CycloneDX" and (.components | type == "array" and length > 0)' "${SBOM_DIR}/${svc}-image.cdx.json" >/dev/null
  prov="$(build_provenance "$svc")"
  log "cosign sign ${ref} (mode=${MODE})"
  case "$MODE" in
    keyless)
      cosign sign --yes "${identity_args[@]}" "${ref}"
      cosign attest --yes "${identity_args[@]}" --type cyclonedx \
        --predicate "${SBOM_DIR}/${svc}-image.cdx.json" "${ref}"
      cosign attest --yes "${identity_args[@]}" --type slsaprovenance1 \
        --predicate "${prov}" "${ref}"
      ;;
    keyfile)
      [[ -n "${COSIGN_KEY:-}" ]] || { err "COSIGN_KEY no definido"; exit 2; }
      cosign sign --yes --key "${COSIGN_KEY}" "${ref}"
      cosign attest --yes --key "${COSIGN_KEY}" --type cyclonedx \
        --predicate "${SBOM_DIR}/${svc}-image.cdx.json" "${ref}"
      cosign attest --yes --key "${COSIGN_KEY}" --type slsaprovenance1 \
        --predicate "${prov}" "${ref}"
      ;;
    *) err "MODE inválido: $MODE"; exit 2 ;;
  esac
  EXPECTED_BUILDER_ID="$BUILDER_ID" bash "${REPO_ROOT}/scripts/verify-deploy.sh" "$ref"
  ok "firmado + attestations adjuntas → ${ref}"
done
