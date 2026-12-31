#!/usr/bin/env bash
# Etapa 2. Compilación y pruebas de los tres servicios.
source "$(dirname "$0")/lib.sh"

for service in $SERVICES; do
  log "Compilación y pruebas: $service"
  cd "$ROOT/app/$service"
  if [[ "$service" == api-dotnet ]]; then
    need dotnet
    dotnet restore --locked-mode
    dotnet build --configuration Release --no-restore
    dotnet test --configuration Release --no-build --logger "trx;LogFileName=$REPORTS_DIR/$service.trx"
  else
    need npm
    npm ci --ignore-scripts --no-audit --no-fund
    npm run lint
    npm run typecheck
    npm run build
    npm test -- --reporter=default --reporter=junit --outputFile.junit="$REPORTS_DIR/$service.junit.xml"
  fi
done
