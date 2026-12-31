#!/usr/bin/env bash
# Instala las herramientas fijadas en pipeline/versions.env, con comprobación de suma.
# Uso: install-tools.sh audit | decide | publish | verify
source "$(dirname "$0")/lib.sh"
source "$ROOT/pipeline/versions.env"

group="${1:-audit}"
[[ "$(uname -sm)" == "Linux x86_64" ]] || fail "Se requiere Linux x86_64"
need curl tar sha256sum
mkdir -p "$TOOLS_DIR/bin" "$TOOLS_DIR/downloads"

fetch() { # url suma [algoritmo]
  local target="$TOOLS_DIR/downloads/$2" check="${3:-sha256}sum"
  if [[ ! -f "$target" ]]; then
    curl --fail --silent --show-error --location --retry 3 --output "$target.part" "$1"
    printf '%s  %s\n' "$2" "$target.part" | "$check" --check --status || fail "Suma incorrecta: $1"
    mv "$target.part" "$target"
  fi
  FETCHED="$target"
}

from_tar() { # url suma binario
  fetch "$1" "$2"
  tar -xzf "$FETCHED" -C "$TOOLS_DIR/bin" "$3"
}

binary() { # url suma nombre
  fetch "$1" "$2"
  install -m 0755 "$FETCHED" "$TOOLS_DIR/bin/$3"
}

python_tool() { # nombre version
  local venv="$TOOLS_DIR/$1-$2"
  if [[ ! -x "$venv/bin/$1" ]]; then
    python3 -m venv "$venv"
    "$venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes \
      --requirement "$ROOT/pipeline/requirements/$1.txt"
  fi
  ln -sf "$venv/bin/$1" "$TOOLS_DIR/bin/$1"
}

github=https://github.com
opa() { binary "$github/open-policy-agent/opa/releases/download/v$OPA_VERSION/opa_linux_amd64_static" "$OPA_SHA256" opa; }
cosign() { binary "$github/sigstore/cosign/releases/download/v$COSIGN_VERSION/cosign-linux-amd64" "$COSIGN_SHA256" cosign; }
cyclonedx() {
  binary "$github/CycloneDX/cyclonedx-cli/releases/download/v$CYCLONEDX_CLI_VERSION/cyclonedx-linux-x64" \
    "$CYCLONEDX_CLI_SHA256" cyclonedx
}
gh_cli() {
  fetch "$github/cli/cli/releases/download/v$GH_VERSION/gh_${GH_VERSION}_linux_amd64.tar.gz" "$GH_SHA256"
  tar -xzf "$FETCHED" -C "$TOOLS_DIR/bin" --strip-components=2 "gh_${GH_VERSION}_linux_amd64/bin/gh"
}

audit() {
  need python3 git xz
  opa
  cyclonedx
  from_tar "$github/gitleaks/gitleaks/releases/download/v$GITLEAKS_VERSION/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz" \
    "$GITLEAKS_SHA256" gitleaks
  from_tar "$github/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    "$TRIVY_SHA256" trivy
  from_tar "$github/anchore/syft/releases/download/v$SYFT_VERSION/syft_${SYFT_VERSION}_linux_amd64.tar.gz" \
    "$SYFT_SHA256" syft

  fetch "https://nodejs.org/dist/v$NODE_VERSION/node-v$NODE_VERSION-linux-x64.tar.xz" "$NODE_SHA256"
  mkdir -p "$TOOLS_DIR/node"
  tar -xJf "$FETCHED" --strip-components=1 -C "$TOOLS_DIR/node"
  fetch "https://builds.dotnet.microsoft.com/dotnet/Sdk/$DOTNET_SDK_VERSION/dotnet-sdk-$DOTNET_SDK_VERSION-linux-x64.tar.gz" \
    "$DOTNET_SDK_SHA512" sha512
  mkdir -p "$TOOLS_DIR/dotnet"
  tar -xzf "$FETCHED" -C "$TOOLS_DIR/dotnet"

  python_tool semgrep "$SEMGREP_VERSION"
  python_tool checkov "$CHECKOV_VERSION"

  local rules="$TOOLS_DIR/semgrep-rules"
  if [[ "$(git -C "$rules" rev-parse HEAD 2>/dev/null)" != "$SEMGREP_RULES_COMMIT" ]]; then
    git init --quiet "$rules"
    git -C "$rules" fetch --quiet --depth 1 "$SEMGREP_RULES_REPO" "$SEMGREP_RULES_COMMIT"
    git -C "$rules" checkout --quiet FETCH_HEAD
  fi
}

case "$group" in
  audit) audit ;;
  decide) opa ;;
  publish) cosign ;;
  verify) cosign; gh_cli; cyclonedx ;;
  *) fail "Grupo desconocido: $group" ;;
esac
log "Herramientas instaladas: $group"
