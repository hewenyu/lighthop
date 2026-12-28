#!/usr/bin/env bash
# SPDX-License-Identifier: LicenseRef-MITNC-1.0
set -euo pipefail

NSH_VERSION="${NSH_VERSION:-v0.6.1}"
if [[ "${NSH_VERSION}" != "v0.6.1" ]]; then
  echo "Unsupported NSH_VERSION=${NSH_VERSION}; pinned SHA-256 digests exist only for v0.6.1" >&2
  exit 1
fi

install_dir="${1:-${NSH_INSTALL_DIR:-${HOME}/.local/nsh}}"

case "$(uname -s)" in
  Linux) os="linux" ;;
  Darwin) os="macos" ;;
  *)
    echo "Unsupported OS for install-nsh.sh: $(uname -s)" >&2
    exit 1
    ;;
esac

case "$(uname -m)" in
  x86_64|amd64) arch="x86_64" ;;
  aarch64|arm64) arch="arm64" ;;
  *)
    echo "Unsupported architecture for install-nsh.sh: $(uname -m)" >&2
    exit 1
    ;;
esac

target="${os}-${arch}"
case "${target}" in
  linux-x86_64)
    asset="nsh-linux-x86_64.tar.gz"
    expected_sha256="9a7ac692f1c229df476be8ff83a3c5912d271453b644e313f02cb19d18696070"
    ;;
  linux-arm64)
    asset="nsh-linux-arm64.tar.gz"
    expected_sha256="d7d54b8a62aa8bd4a9fb73fcc0abce8cc565185926f226aa90f48622f3e410a3"
    ;;
  macos-arm64)
    asset="nsh-macos-arm64.tar.gz"
    expected_sha256="ee1aed2a4d111fe90e6cceca4b9d5f834c9e11cfda525f8be984261a329c06de"
    ;;
  macos-x86_64)
    asset="nsh-macos-x86_64.tar.gz"
    expected_sha256="23ccbfa71f50eb312e57862b7b843a15b23c1b9a9464cfc30735b1c07a18e324"
    ;;
  *)
    echo "Unsupported target platform for NSH ${NSH_VERSION}: ${target}" >&2
    exit 1
    ;;
esac

url="https://github.com/longbridge/nsh/releases/download/${NSH_VERSION}/${asset}"
tmp_dir="$(mktemp -d)"
cleanup() {
  rm -rf "${tmp_dir}"
}
trap cleanup EXIT INT TERM

archive="${tmp_dir}/${asset}"
extract_dir="${tmp_dir}/extract"
mkdir -p "${extract_dir}"

curl --retry 3 -fSL -o "${archive}" "${url}"

if command -v sha256sum >/dev/null 2>&1; then
  actual_sha256="$(sha256sum "${archive}" | awk '{print tolower($1)}')"
elif command -v shasum >/dev/null 2>&1; then
  actual_sha256="$(shasum -a 256 "${archive}" | awk '{print tolower($1)}')"
else
  echo "Neither sha256sum nor shasum is available to verify ${asset}" >&2
  exit 1
fi

if [[ "${actual_sha256}" != "${expected_sha256}" ]]; then
  echo "SHA-256 mismatch for ${asset}: got ${actual_sha256}, expected ${expected_sha256}" >&2
  exit 1
fi

tar -xzf "${archive}" -C "${extract_dir}"

src_dir=""
if [[ -f "${extract_dir}/bin/nsh" ]]; then
  src_dir="${extract_dir}"
else
  for candidate in "${extract_dir}"/*; do
    if [[ -d "${candidate}" && -f "${candidate}/bin/nsh" ]]; then
      src_dir="${candidate}"
      break
    fi
  done
fi

if [[ -z "${src_dir}" ]]; then
  echo "Extracted ${asset} does not contain bin/nsh" >&2
  exit 1
fi

chmod +x "${src_dir}/bin/nsh"
mkdir -p "$(dirname "${install_dir}")"
stage_dir="${install_dir}.tmp.$$"
rm -rf "${stage_dir}"
mv "${src_dir}" "${stage_dir}"
rm -rf "${install_dir}"
mv "${stage_dir}" "${install_dir}"

"${install_dir}/bin/nsh" --version
