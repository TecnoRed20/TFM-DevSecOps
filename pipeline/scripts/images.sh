#!/usr/bin/env bash
# Etapa 6a. Construcción de las imágenes.
source "$(dirname "$0")/lib.sh"
need docker

for service in $SERVICES; do
  log "Imagen: $service"
  # La procedencia que añade BuildKit se desactiva: la válida es la que genera
  # la plataforma al publicar, y así cada imagen es un único manifiesto.
  docker build --progress=plain --provenance=false --sbom=false \
    --label "org.opencontainers.image.revision=$COMMIT" \
    --label "org.opencontainers.image.source=https://github.com/TecnoRed20/TFM-DevSecOps" \
    --tag "$(image_ref "$service")" "$ROOT/app/$service"
done
