#!/usr/bin/env bash
# Install Parcelot release binaries for Linux/macOS amd64/arm64.
# Environment overrides:
#   PARCELOT_VERSION       release tag (default: latest)
#   PARCELOT_INSTALL_DIR   destination directory (default: ~/.local/bin)
#   PARCELOT_DOWNLOAD_BASE GitHub releases base URL (default: https://github.com/Dvorinka/parcelot)
#   PARCELOT_INSTALL_ALL   set to 1 to install every binary in the archive
set -euo pipefail

os="$(uname -s | tr '[:upper:]' '[:lower:]')"
case "$os" in
  linux) os="linux" ;;
  darwin) os="darwin" ;;
  *) echo "unsupported operating system: $os (supported: linux, darwin)" >&2; exit 1 ;;
esac
arch="$(uname -m)"
case "$arch" in
  x86_64|amd64) arch="amd64" ;;
  arm64|aarch64) arch="arm64" ;;
  *) echo "unsupported architecture: $arch (supported: amd64, arm64)" >&2; exit 1 ;;
esac

version="${PARCELOT_VERSION:-latest}"
base="${PARCELOT_DOWNLOAD_BASE:-https://github.com/Dvorinka/parcelot}"
base="${base%/}"
if [ "$version" = "latest" ]; then
  download_base="${base}/releases/latest/download"
else
  case "$version" in v*) ;; *) version="v${version}" ;; esac
  download_base="${base}/releases/download/${version}"
fi
install_dir="${PARCELOT_INSTALL_DIR:-${HOME}/.local/bin}"
asset="parcelot_${os}_${arch}.tar.gz"

workdir="$(mktemp -d "${TMPDIR:-/tmp}/parcelot-install.XXXXXX")"
trap 'rm -rf "$workdir"' EXIT

curl -fsSL "${download_base}/${asset}" -o "${workdir}/${asset}"
curl -fsSL "${download_base}/SHA256SUMS" -o "${workdir}/SHA256SUMS"
expected="$(awk -v file="$asset" '$2 == file { print $1 }' "${workdir}/SHA256SUMS")"
if [ -z "$expected" ]; then
  echo "release checksum for ${asset} not found" >&2
  exit 1
fi
if command -v sha256sum >/dev/null 2>&1; then
  printf '%s  %s\n' "$expected" "${workdir}/${asset}" | sha256sum -c -
else
  actual="$(shasum -a 256 "${workdir}/${asset}" | awk '{ print $1 }')"
  if [ "$actual" != "$expected" ]; then
    echo "checksum mismatch for ${asset}" >&2
    exit 1
  fi
  echo "${asset}: OK"
fi

mkdir -p "$install_dir"
if [ "${PARCELOT_INSTALL_ALL:-0}" = "1" ]; then
  tar -xzf "${workdir}/${asset}" -C "$install_dir"
  echo "Installed Parcelot binaries into ${install_dir}"
else
  member="parcelot"
  if tar -tzf "${workdir}/${asset}" | grep -x './parcelot' >/dev/null; then
    member="./parcelot"
  fi
  tar -xzf "${workdir}/${asset}" -C "$install_dir" "$member"
  chmod 0755 "${install_dir}/parcelot"
  echo "Installed ${install_dir}/parcelot"
  case ":${PATH}:" in
    *":${install_dir}:"*) ;;
    *) echo "Add ${install_dir} to PATH to run parcelot from anywhere." ;;
  esac
fi
