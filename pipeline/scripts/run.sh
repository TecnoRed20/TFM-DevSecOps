#!/usr/bin/env bash
# Ejecuta una configuración completa y registra duración y código de cada etapa.
# Uso: run.sh audit | base-t
source "$(dirname "$0")/lib.sh"

case "${1:-audit}" in
  audit) stages=(secrets build-test sast sca iac images image-scan sbom decide) ;;
  base-t) stages=(build-test images) ;;
  *) fail "Configuración desconocida: $1" ;;
esac

record="$REPORTS_DIR/etapas.csv"
echo "etapa,segundos,codigo" > "$record"
trap - ERR
for stage in "${stages[@]}"; do
  [[ "${GITHUB_ACTIONS:-}" == true ]] && echo "::group::$stage" || log "=== $stage"
  started=$(date +%s.%N)
  status=0
  bash "$ROOT/pipeline/scripts/$stage.sh" || status=$?
  finished=$(date +%s.%N)
  [[ "${GITHUB_ACTIONS:-}" == true ]] && echo "::endgroup::"
  LC_ALL=C awk -v s="$stage" -v a="$started" -v b="$finished" -v c="$status" \
    'BEGIN { printf "%s,%.3f,%d\n", s, b - a, c }' >> "$record"
  if [[ "$status" -ne 0 ]]; then
    if [[ "$stage" == decide && "$status" -eq 1 ]]; then
      log "Rechazo por política"
      exit 1
    fi
    log "Error de ejecución en la etapa $stage (código $status)"
    exit 2
  fi
done
log "Ejecución completa"
