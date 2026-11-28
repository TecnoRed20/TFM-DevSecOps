#!/usr/bin/env bash
# =========================================================================
# verify-deploy.sh — verifica imágenes firmadas y attestations antes de desplegar
# =========================================================================
set -Eeuo pipefail
. "$(dirname "$0")/common.sh"

need cosign
need jq
ref="${1:-}"
[[ "$ref" =~ ^[^[:space:]@]+@sha256:[a-f0-9]{64}$ ]] || { err "Uso: verify-deploy.sh registry/image@sha256:<64 hex>"; exit 2; }
[[ -n "${EXPECTED_BUILDER_ID:-}" ]] || { err "EXPECTED_BUILDER_ID requerido"; exit 2; }
verify_args=()
case "${MODE:-keyless}" in
  keyless)
    [[ -n "${COSIGN_CERTIFICATE_IDENTITY:-}" && -n "${COSIGN_OIDC_ISSUER:-}" ]] || { err "Identidad e issuer OIDC exactos requeridos"; exit 2; }
    verify_args+=(--certificate-identity "${COSIGN_CERTIFICATE_IDENTITY}" --certificate-oidc-issuer "${COSIGN_OIDC_ISSUER}")
    ;;
  keyfile)
    [[ -n "${COSIGN_PUB:-}" ]] || { err "COSIGN_PUB requerido"; exit 2; }
    verify_args+=(--key "${COSIGN_PUB}")
    ;;
  *) err "MODE no valido"; exit 2 ;;
esac

digest="${ref##*@sha256:}"
prefix="${REPORTS_DIR}/verified-${digest}"
cosign verify "${verify_args[@]}" "$ref" > "${prefix}-signature.json"
cosign verify-attestation "${verify_args[@]}" --type cyclonedx "$ref" > "${prefix}-sbom.json"
cosign verify-attestation "${verify_args[@]}" --type slsaprovenance1 "$ref" > "${prefix}-provenance.json"
jq -se --arg digest "$digest" '
  length > 0 and all(.[];
    (.payload | @base64d | fromjson) as $statement |
    any($statement.subject[]; .digest.sha256 == $digest) and
    $statement.predicate.bomFormat == "CycloneDX" and
    ($statement.predicate.specVersion | test("^1\\.[5-9][0-9]*$")) and
    ($statement.predicate.components | type == "array" and length > 0))
' "${prefix}-sbom.json" >/dev/null
jq -se --arg digest "$digest" --arg builder "$EXPECTED_BUILDER_ID" '
  length > 0 and all(.[];
    (.payload | @base64d | fromjson) as $statement |
    any($statement.subject[]; .digest.sha256 == $digest) and
    $statement.predicateType == "https://slsa.dev/provenance/v1" and
    $statement.predicate.runDetails.builder.id == $builder and
    ($statement.predicate.buildDefinition.resolvedDependencies | length > 0))
' "${prefix}-provenance.json" >/dev/null
ok "verified ${ref}"
