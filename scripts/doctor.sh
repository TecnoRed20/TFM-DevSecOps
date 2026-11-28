#!/usr/bin/env bash
# =========================================================================
# doctor.sh — verifica disponibilidad de herramientas locales
# =========================================================================
set -u
TOOLS=(
  git make docker
  dotnet node npm npx
  python3 jq
  gitleaks semgrep
  trivy syft checkov
  opa cosign
  yamllint actionlint shellcheck
)
if [[ "${RUN_DEPENDENCY_CHECK:-false}" == "true" ]]; then
  TOOLS+=(dependency-check)
fi
ok=0; ko=0
for t in "${TOOLS[@]}"; do
  if command -v "$t" >/dev/null 2>&1; then
    printf "  ✔ %-20s %s\n" "$t" "$($t --version 2>/dev/null | head -n1 || echo present)"
    ok=$((ok+1))
  else
    printf "  ✘ %-20s MISSING\n" "$t"
    ko=$((ko+1))
  fi
done
if ! docker compose version >/dev/null 2>&1; then
  echo "  MISSING docker compose"
  ko=$((ko+1))
fi
if command -v node >/dev/null 2>&1 && [[ "$(node --version)" != v20.* ]]; then
  echo "  UNSUPPORTED Node runtime: expected 20.x for the approved scope"
  ko=$((ko+1))
fi
echo
echo "Resumen: ${ok} disponibles, ${ko} ausentes."
[[ $ko -eq 0 ]]
