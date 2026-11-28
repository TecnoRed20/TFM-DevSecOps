#!/usr/bin/env bash
# =========================================================================
# eval-baseline.sh — corre el pipeline N veces sobre main (rama segura),
# cronometra duraciones por etapa y agrega métricas en results/baseline.json
# =========================================================================
set -Eeuo pipefail
exec python3 "$(dirname "$0")/experiment.py" baseline "$@"
