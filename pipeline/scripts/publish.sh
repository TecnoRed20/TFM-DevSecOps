#!/usr/bin/env bash
# Etapa 9. Publica las imágenes ya auditadas, las firma y adjunta su SBOM.
# No reconstruye nada: comprueba que lo publicado es exactamente lo que se escaneó.
source "$(dirname "$0")/lib.sh"
need docker cosign jq

: "${REGISTRY:?}" "${REGISTRY_USER:?}" "${REGISTRY_PASSWORD:?}" "${IMAGES_TAR:?}"
case "$BRANCH" in main | release/*) ;; *) fail "Rama no autorizada para publicar: $BRANCH" ;; esac
jq -e --arg commit "$COMMIT" '.block == false and .mode == "block" and .context.commit == $commit' \
  "$REPORTS_DIR/decision.json" >/dev/null || fail "No hay una decisión apta para este commit"

prefix="$REGISTRY/$(tr '[:upper:]' '[:lower:]' <<< "${GITHUB_REPOSITORY:?}")"
docker load --input "$IMAGES_TAR"
docker login "$REGISTRY" --username "$REGISTRY_USER" --password-stdin <<< "$REGISTRY_PASSWORD"

records=()
for service in $SERVICES; do
  remote="$prefix/$service"
  docker tag "$(image_ref "$service")" "$remote:${COMMIT:0:12}"
  docker push --quiet "$remote:${COMMIT:0:12}" >/dev/null
  digest="$(docker buildx imagetools inspect "$remote:${COMMIT:0:12}" --format '{{.Manifest.Digest}}')"
  [[ "$digest" =~ ^sha256:[a-f0-9]{64}$ ]] || fail "Digest no válido: $service"

  # El digest del manifiesto cambia al publicar; el de configuración identifica el contenido.
  published="$(docker buildx imagetools inspect --raw "$remote@$digest" | jq -r '.config.digest')"
  scanned="$(jq -r '.Metadata.ImageID' "$REPORTS_DIR/trivy-image-$service.json")"
  [[ "$published" == "$scanned" ]] || fail "$service: se publicó $published y se auditó $scanned"

  log "Firma y SBOM: $service@$digest"
  cosign sign --yes "$remote@$digest"
  cosign attest --yes --type cyclonedx --predicate "$SBOM_DIR/$service.cdx.json" "$remote@$digest"
  records+=("$(jq -n --arg service "$service" --arg image "$remote" --arg digest "$digest" --arg config "$published" \
    '{servicio: $service, imagen: $image, digest: $digest, configuracion_auditada: $config}')")
  [[ -z "${GITHUB_OUTPUT:-}" ]] || echo "$service=$digest" >> "$GITHUB_OUTPUT"
done
[[ -z "${GITHUB_OUTPUT:-}" ]] || echo "prefix=$prefix" >> "$GITHUB_OUTPUT"
printf '%s\n' "${records[@]}" | jq -s --arg commit "$COMMIT" --arg run "$RUN_URL" \
  '{commit: $commit, ejecucion: $run, imagenes: .}' | tee "$REPORTS_DIR/publicacion.json"
