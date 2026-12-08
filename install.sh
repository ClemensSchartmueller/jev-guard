#!/usr/bin/env bash
# jev-guard installer for Linux and macOS.
#
# Installs to ~/.jevguard/bin. From a jev-guard source checkout with Go available, it builds
# from source; otherwise it downloads a release binary and verifies its SHA-256 against the
# release's checksums.txt before installing it.
#
# Environment:
#   JEV_GUARD_REPO     GitHub repository to download from, as owner/name
#                      (default: ClemensSchartmueller/jev-guard).
#   JEV_GUARD_VERSION  Release tag to install, such as v0.6.0 (default: latest).
set -euo pipefail
export LC_ALL=C

fail() {
  echo "Error: $*" >&2
  exit 1
}

echo "Installing jev-guard..."

REPO="${JEV_GUARD_REPO:-ClemensSchartmueller/jev-guard}"
REPO_PATTERN='^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$'
DOT_COMPONENT='(^|/)\.\.?(/|$)'
if [[ ! "${REPO}" =~ ${REPO_PATTERN} || "${REPO}" =~ ${DOT_COMPONENT} ]]; then
  fail "JEV_GUARD_REPO must be a GitHub repository in the form owner/name."
fi

VERSION="${JEV_GUARD_VERSION:-latest}"
VERSION_PATTERN='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'
if [ "${VERSION}" != "latest" ] && ! [[ "${VERSION}" =~ ${VERSION_PATTERN} ]]; then
  fail "JEV_GUARD_VERSION must be 'latest' or a release tag such as v0.6.0."
fi

INSTALL_DIR="${HOME}/.jevguard/bin"
mkdir -p "${INSTALL_DIR}"
TARGET="${INSTALL_DIR}/jev-guard"

# Everything is staged next to the target and renamed into place, so an interrupted or failed
# install never leaves a partial binary at TARGET.
STAGED=""
CHECKSUMS=""
cleanup() {
  if [ -n "${STAGED}" ]; then rm -f "${STAGED}"; fi
  if [ -n "${CHECKSUMS}" ]; then rm -f "${CHECKSUMS}"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

stage_file() {
  mktemp "${INSTALL_DIR}/.jev-guard.XXXXXX"
}

sha256_tool() {
  if command -v sha256sum >/dev/null 2>&1; then
    echo "sha256sum"
  elif command -v shasum >/dev/null 2>&1; then
    echo "shasum"
  fi
}

sha256_of() {
  case "$(sha256_tool)" in
    sha256sum) sha256sum < "$1" | awk '{ print $1 }' ;;
    shasum) shasum -a 256 < "$1" | awk '{ print $1 }' ;;
    *) return 1 ;;
  esac
}

if command -v go >/dev/null 2>&1 && [ -f "./main.go" ] && [ -f "./go.mod" ] && grep -qE '^module[[:space:]]+jev-guard' ./go.mod; then
  echo "Building jev-guard locally from source..."
  GIT_COMMIT="$(git rev-parse --short HEAD 2>/dev/null || echo 'none')"
  GIT_DATE="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  GIT_TAG="$(git describe --tags --exact-match 2>/dev/null || echo 'dev')"
  LDFLAGS="-s -w -X jev-guard/pkg/cli.Version=${GIT_TAG} -X jev-guard/pkg/cli.Commit=${GIT_COMMIT} -X jev-guard/pkg/cli.Date=${GIT_DATE}"
  STAGED="$(stage_file)"
  go build -ldflags="${LDFLAGS}" -o "${STAGED}" .
else
  OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
  ARCH="$(uname -m)"
  case "${OS}" in
    linux|darwin) ;;
    *) fail "Unsupported operating system: ${OS}" ;;
  esac
  case "${ARCH}" in
    x86_64|amd64) ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    *) fail "Unsupported architecture: ${ARCH}" ;;
  esac

  if [ -z "$(sha256_tool)" ]; then
    fail "No SHA-256 tool found (need sha256sum or shasum); refusing to install an unverified binary."
  fi

  ASSET="jev-guard-${OS}-${ARCH}"
  if [ "${VERSION}" = "latest" ]; then
    BASE_URL="https://github.com/${REPO}/releases/latest/download"
  else
    BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
  fi

  CHECKSUMS="$(mktemp "${INSTALL_DIR}/.checksums.XXXXXX")"
  echo "Downloading ${BASE_URL}/checksums.txt..."
  curl --proto '=https' --proto-redir '=https' -fsSL "${BASE_URL}/checksums.txt" -o "${CHECKSUMS}"

  STAGED="$(stage_file)"
  echo "Downloading ${BASE_URL}/${ASSET}..."
  curl --proto '=https' --proto-redir '=https' -fsSL "${BASE_URL}/${ASSET}" -o "${STAGED}"

  EXPECTED="$(awk -v name="${ASSET}" '
    { sub(/\r$/, "") }
    NF == 2 && ($2 == name || $2 == "*" name) { print tolower($1) }
  ' "${CHECKSUMS}")"
  if ! [[ "${EXPECTED}" =~ ^[0-9a-f]{64}$ ]]; then
    fail "checksums.txt has no single SHA-256 entry for ${ASSET}; refusing to install."
  fi
  ACTUAL="$(sha256_of "${STAGED}" | tr '[:upper:]' '[:lower:]')"
  if [ "${ACTUAL}" != "${EXPECTED}" ]; then
    fail "SHA-256 checksum mismatch for ${ASSET} (expected ${EXPECTED}, got ${ACTUAL}); refusing to install."
  fi
  echo "Verified SHA-256 checksum for ${ASSET}."
fi

chmod 755 "${STAGED}"
mv -f "${STAGED}" "${TARGET}"
STAGED=""

if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
  echo "Notice: ${INSTALL_DIR} is not in your PATH."
  echo "Add 'export PATH=\"\$HOME/.jevguard/bin:\$PATH\"' to your ~/.bashrc or ~/.zshrc."
fi

echo "jev-guard successfully installed at ${TARGET}"
