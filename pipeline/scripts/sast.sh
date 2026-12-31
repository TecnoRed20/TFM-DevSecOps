#!/usr/bin/env bash
# Etapa 3. Análisis estático: Semgrep, analizadores de .NET y ESLint.
source "$(dirname "$0")/lib.sh"
need semgrep

public="$TOOLS_DIR/semgrep-rules"
configs=(--config "$ROOT/pipeline/rules/semgrep-propias.yml")
while read -r directory; do
  [[ -z "$directory" || "$directory" == \#* ]] && continue
  [[ -d "$public/$directory" ]] || fail "Faltan las reglas públicas: $directory"
  configs+=(--config "$public/$directory")
done < "$ROOT/pipeline/rules/semgrep-publicas.txt"

log "Semgrep"
(cd "$ROOT" && semgrep scan "${configs[@]}" --metrics=off --disable-version-check --quiet \
  --exclude node_modules --exclude bin --exclude obj --exclude dist --exclude coverage \
  --exclude test --exclude '*.test.*' --exclude Api.Tests \
  --sarif --output "$REPORTS_DIR/semgrep.sarif" app)

for service in $SERVICES; do
  cd "$ROOT/app/$service"
  if [[ "$service" == api-dotnet ]]; then
    log "Analizadores de .NET"
    need dotnet
    dotnet build Api/Api.csproj --configuration Release --no-incremental --verbosity quiet \
      -p:TreatWarningsAsErrors=false -p:RunAnalyzersDuringBuild=true \
      "-p:ErrorLog=$REPORTS_DIR/scs.sarif%2Cversion=2.1"
  else
    log "ESLint: $service"
    need npm
    [[ -d node_modules ]] || npm ci --ignore-scripts --no-audit --no-fund
    status=0
    npx --no-install eslint . --format @microsoft/eslint-formatter-sarif \
      --output-file "$REPORTS_DIR/eslint-$service.sarif" || status=$?
    # ESLint devuelve 1 si hay hallazgos y 2 si no pudo ejecutarse.
    [[ "$status" -le 1 ]] || fail "ESLint no pudo analizar $service"
  fi
done
