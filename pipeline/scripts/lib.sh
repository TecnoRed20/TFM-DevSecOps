# Base común de las etapas. Se carga con `source`.
# Códigos de salida: 0 etapa ejecutada; 1 bloqueo por política (solo decide.sh);
# 2 o más, error de ejecución.
set -Eeuo pipefail
trap 'exit 2' ERR

ROOT="${ROOT:-$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)}"
REPORTS_DIR="${REPORTS_DIR:-$ROOT/reports}"
SBOM_DIR="${SBOM_DIR:-$ROOT/sbom}"
TOOLS_DIR="${TOOLS_DIR:-$HOME/.cache/tfm-tools}"
SERVICES="${SERVICES:-api-dotnet svc-node web-react}"
export PATH="$TOOLS_DIR/bin:$TOOLS_DIR/node/bin:$TOOLS_DIR/dotnet:$PATH"
export DOTNET_ROOT="$TOOLS_DIR/dotnet" DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0
mkdir -p "$REPORTS_DIR" "$SBOM_DIR"

log() { printf '[%s] %s\n' "$(date -u +%H:%M:%S)" "$*"; }
fail() { printf '[ERROR] %s\n' "$*" >&2; exit 2; }
need() { for tool in "$@"; do command -v "$tool" >/dev/null || fail "Falta la herramienta: $tool"; done; }

# Único punto que traduce las variables de cada plataforma a las comunes.
if [[ "${GITHUB_ACTIONS:-}" == true ]]; then
  PLATFORM=github
  BRANCH="${GITHUB_BASE_REF:-$GITHUB_REF_NAME}"
  COMMIT="$GITHUB_SHA"
  RUN_URL="$GITHUB_SERVER_URL/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID"
elif [[ "${GITLAB_CI:-}" == true ]]; then
  PLATFORM=gitlab
  BRANCH="${CI_MERGE_REQUEST_TARGET_BRANCH_NAME:-$CI_COMMIT_REF_NAME}"
  COMMIT="$CI_COMMIT_SHA"
  RUN_URL="${CI_JOB_URL:-}"
else
  PLATFORM=local
  BRANCH="$(git -C "$ROOT" rev-parse --abbrev-ref HEAD 2>/dev/null || echo desconocida)"
  COMMIT="$(git -C "$ROOT" rev-parse HEAD 2>/dev/null || echo desconocido)"
  RUN_URL=""
fi
# La evaluación fija el contexto de política aunque la rama sea otra.
BRANCH="${POLICY_BRANCH:-$BRANCH}"
COMMIT="${POLICY_COMMIT:-$COMMIT}"

image_ref() { printf 'tfm/%s:%s' "$1" "${COMMIT:0:12}"; }
