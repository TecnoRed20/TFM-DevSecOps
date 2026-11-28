#!/usr/bin/env bash
# =========================================================================
# eval-seeds.sh — para cada seed/vN aplica el patch, corre el pipeline,
# verifica que el gating BLOQUEA con la regla esperada, y vuelve a main.
#
# Salidas:
#   evaluacion/results/seeds-summary.json
#   evaluacion/results/seeds-detail/<vN>/gating-report.json
# =========================================================================
set -Eeuo pipefail
exec python3 "$(dirname "$0")/experiment.py" seeds "$@"
