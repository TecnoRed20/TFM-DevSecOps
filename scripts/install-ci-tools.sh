#!/usr/bin/env bash
set -Eeuo pipefail

[[ "$(uname -s)" == Linux && "$(uname -m)" == x86_64 ]] || { echo 'Linux x86_64 required' >&2; exit 2; }
tool_root="${TFM_TOOL_ROOT:-${HOME}/.cache/tfm-tools}"
mkdir -p "$tool_root/bin" "$tool_root/downloads"
export PATH="$tool_root/bin:$tool_root/node/bin:$tool_root/dotnet:$tool_root/python/bin:$PATH"

download_checked() {
  local base="$1" asset="$2" manifest="$3" binary="$4"
  local archive="$tool_root/downloads/$asset"
  local checksums="$tool_root/downloads/$manifest"
  curl --fail --silent --show-error --location --retry 3 "$base/$asset" -o "$archive"
  curl --fail --silent --show-error --location --retry 3 "$base/$manifest" -o "$checksums"
  local expected
  expected="$(awk -v name="$asset" '$2 == name || $2 == "*" name {print $1}' "$checksums")"
  [[ "$expected" =~ ^[a-fA-F0-9]{64}$ ]] || { echo "Missing checksum: $asset" >&2; exit 1; }
  printf '%s  %s\n' "$expected" "$archive" | sha256sum --check --status
  if [[ "$asset" == *.tar.gz ]]; then
    tar -xzf "$archive" -C "$tool_root/bin" "$binary"
  else
    install -m 0755 "$archive" "$tool_root/bin/$binary"
  fi
}

if [[ "${TFM_INSTALL_GROUP:-audit}" == audit ]]; then
  download_checked 'https://github.com/gitleaks/gitleaks/releases/download/v8.21.2' \
    gitleaks_8.21.2_linux_x64.tar.gz gitleaks_8.21.2_checksums.txt gitleaks
  download_checked 'https://github.com/aquasecurity/trivy/releases/download/v0.74.0' \
    trivy_0.74.0_Linux-64bit.tar.gz trivy_0.74.0_checksums.txt trivy
  download_checked 'https://github.com/anchore/syft/releases/download/v1.16.0' \
    syft_1.16.0_linux_amd64.tar.gz syft_1.16.0_checksums.txt syft
  download_checked 'https://github.com/open-policy-agent/opa/releases/download/v0.69.0' \
    opa_linux_amd64_static opa_linux_amd64_static.sha256 opa

  node_version=20.20.2
  node_archive="node-v${node_version}-linux-x64.tar.xz"
  curl -fsSL "https://nodejs.org/dist/v${node_version}/$node_archive" -o "$tool_root/downloads/$node_archive"
  curl -fsSL "https://nodejs.org/dist/v${node_version}/SHASUMS256.txt" -o "$tool_root/downloads/node-checksums.txt"
  node_hash="$(awk -v name="$node_archive" '$2 == name {print $1}' "$tool_root/downloads/node-checksums.txt")"
  [[ "$node_hash" =~ ^[a-f0-9]{64}$ ]]
  printf '%s  %s\n' "$node_hash" "$tool_root/downloads/$node_archive" | sha256sum --check --status
  mkdir -p "$tool_root/node" "$tool_root/dotnet"
  tar -xJf "$tool_root/downloads/$node_archive" --strip-components=1 -C "$tool_root/node"

  sdk_archive="$tool_root/downloads/dotnet-sdk-8.0.425-linux-x64.tar.gz"
  curl -fsSL 'https://builds.dotnet.microsoft.com/dotnet/Sdk/8.0.425/dotnet-sdk-8.0.425-linux-x64.tar.gz' -o "$sdk_archive"
  printf '%s  %s\n' '934b8060a7190e5909ad1fd0785db542f487b3bbf6cdd14826b02095fdd0d0394298b1634085eff302928fccc33f7c1a7253e9b87df555fc36fce819bcd2e798' "$sdk_archive" | sha512sum --check --status
  tar -xzf "$sdk_archive" -C "$tool_root/dotnet"

  python3 -m venv "$tool_root/python"
  "$tool_root/python/bin/python" -m pip install 'PyYAML==6.0.2'
  python3 -m venv "$tool_root/semgrep"
  "$tool_root/semgrep/bin/python" -m pip install 'semgrep==1.86.0' 'setuptools==81.0.0'
  ln -sf "$tool_root/semgrep/bin/semgrep" "$tool_root/bin/semgrep"
  ln -sf "$tool_root/semgrep/bin/pysemgrep" "$tool_root/bin/pysemgrep"
  python3 -m venv "$tool_root/checkov"
  "$tool_root/checkov/bin/python" -m pip install 'checkov==3.2.255'
  ln -sf "$tool_root/checkov/bin/checkov" "$tool_root/bin/checkov"

  if [[ "${RUN_DEPENDENCY_CHECK:-false}" == "true" ]]; then
    dc_archive="$tool_root/downloads/dependency-check-10.0.4.zip"
    curl -fsSL 'https://github.com/dependency-check/DependencyCheck/releases/download/v10.0.4/dependency-check-10.0.4-release.zip' -o "$dc_archive"
    printf '%s  %s\n' '0ea8345571b90cf418142b3a7c918d244be2d5101c99260794e8da84d5ee7f33' "$dc_archive" | sha256sum --check --status
    unzip -oq "$dc_archive" -d "$tool_root"
    ln -sf "$tool_root/dependency-check/bin/dependency-check.sh" "$tool_root/bin/dependency-check"
  fi
fi

download_checked 'https://github.com/sigstore/cosign/releases/download/v2.4.0' \
  cosign-linux-amd64 cosign_checksums.txt cosign

if [[ -n "${GITHUB_PATH:-}" ]]; then
  printf '%s\n' "$tool_root/bin" "$tool_root/node/bin" "$tool_root/dotnet" "$tool_root/python/bin" >> "$GITHUB_PATH"
  printf 'DOTNET_ROOT=%s\n' "$tool_root/dotnet" >> "$GITHUB_ENV"
fi