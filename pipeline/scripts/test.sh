#!/usr/bin/env bash
# Pruebas del propio pipeline: normalizador, política y reglas.
# Uso: test.sh [decide]   con `decide` se omiten las que necesitan Semgrep.
source "$(dirname "$0")/lib.sh"
need python3 opa

python3 -m unittest discover -s "$ROOT/pipeline/normalizer/tests"
for data in gating gating-cvss; do
  opa check --strict "$ROOT/policy/gating.rego" "$ROOT/policy/$data.yaml"
done
opa test "$ROOT/policy/gating.rego" "$ROOT/policy/gating.yaml" "$ROOT/policy/tests"
[[ "${1:-}" == decide ]] || python3 "$ROOT/pipeline/rules/check_cases.py"
