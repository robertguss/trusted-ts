#!/bin/sh
set -eu

# POSIX installer for trusted-ts (tts + tts-box).
# Strictly verifies SHA-256 against SHA256SUMS before extracting or installing binaries.

REPO="${TTS_REPO:-robertguss/trusted-ts}"
VERSION="${TTS_VERSION:-}"
INSTALL_DIR="${TTS_INSTALL_DIR:-${HOME}/.local/bin}"
BASE_URL="${TTS_RELEASE_BASE_URL:-}"

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version=<tag>     Release tag to install (e.g. v1.0.0-rc.1). Defaults to latest GitHub release.
  --dir=<path>        Installation directory (default: ~/.local/bin or $TTS_INSTALL_DIR).
  --base-url=<url>    Override download base URL (supports file:///path for offline verification).
  --repo=<owner/repo> GitHub repository (default: robertguss/trusted-ts).
  -h, --help          Show this help message.
EOF
}

for arg in "$@"; do
  case "$arg" in
    --version=*) VERSION="${arg#--version=}" ;;
    --dir=*) INSTALL_DIR="${arg#--dir=}" ;;
    --base-url=*) BASE_URL="${arg#--base-url=}" ;;
    --repo=*) REPO="${arg#--repo=}" ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'install.sh: unknown argument: %s\n' "$arg" >&2; usage >&2; exit 2 ;;
  esac
done

OS="$(uname -s)"
ARCH="$(uname -m)"
case "${OS}:${ARCH}" in
  Linux:x86_64|Linux:amd64) TARGET="x86_64-unknown-linux-gnu" ;;
  Linux:aarch64|Linux:arm64) TARGET="aarch64-unknown-linux-gnu" ;;
  Darwin:arm64|Darwin:aarch64) TARGET="aarch64-apple-darwin" ;;
  *)
    printf 'install.sh: unsupported platform %s/%s (supported: linux-x86_64, linux-aarch64, darwin-arm64)\n' "$OS" "$ARCH" >&2
    exit 2
    ;;
esac

fetch() {
  src="$1"
  dst="$2"
  case "$src" in
    file://*)
      local_path="${src#file://}"
      cp "$local_path" "$dst"
      ;;
    *)
      if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$src" -o "$dst"
      elif command -v wget >/dev/null 2>&1; then
        wget -qO "$dst" "$src"
      else
        printf 'install.sh: curl or wget is required\n' >&2
        exit 2
      fi
      ;;
  esac
}

if [ -z "$VERSION" ]; then
  if [ -n "$BASE_URL" ]; then
    printf 'install.sh: --version is required when --base-url is set\n' >&2
    exit 2
  fi
  API_URL="https://api.github.com/repos/${REPO}/releases?per_page=1"
  TMP_META="$(mktemp "${TMPDIR:-/tmp}/tts-meta.XXXXXX")"
  trap 'rm -f "$TMP_META"' EXIT
  fetch "$API_URL" "$TMP_META"
  VERSION="$(sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$TMP_META" | head -n 1)"
  rm -f "$TMP_META"
  if [ -z "$VERSION" ]; then
    printf 'install.sh: failed to resolve latest release tag from %s\n' "$API_URL" >&2
    exit 1
  fi
fi

if [ -z "$BASE_URL" ]; then
  BASE_URL="https://github.com/${REPO}/releases/download/${VERSION}"
fi
BASE_URL="${BASE_URL%/}"

PKG_NAME="trusted-ts-${VERSION}-${TARGET}"
ARCHIVE_NAME="${PKG_NAME}.tar.gz"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tts-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

printf 'Downloading %s (%s)...\n' "$ARCHIVE_NAME" "$VERSION"
fetch "${BASE_URL}/${ARCHIVE_NAME}" "${TMP_DIR}/${ARCHIVE_NAME}"
fetch "${BASE_URL}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"

EXPECTED="$(awk -v name="$ARCHIVE_NAME" '$2 == name || $2 == "*" name { print $1; exit }' "${TMP_DIR}/SHA256SUMS")"
if [ -z "$EXPECTED" ]; then
  printf 'install.sh: %s not found in SHA256SUMS\n' "$ARCHIVE_NAME" >&2
  exit 1
fi

if command -v sha256sum >/dev/null 2>&1; then
  ACTUAL="$(sha256sum "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
elif command -v shasum >/dev/null 2>&1; then
  ACTUAL="$(shasum -a 256 "${TMP_DIR}/${ARCHIVE_NAME}" | awk '{ print $1 }')"
else
  printf 'install.sh: sha256sum or shasum is required to verify download integrity\n' >&2
  exit 2
fi

if [ "$ACTUAL" != "$EXPECTED" ]; then
  printf 'install.sh: SHA-256 mismatch for %s\n  expected: %s\n  actual:   %s\n' "$ARCHIVE_NAME" "$EXPECTED" "$ACTUAL" >&2
  exit 1
fi
printf 'Verified SHA-256: %s\n' "$ACTUAL"

tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "$TMP_DIR"
mkdir -p "$INSTALL_DIR"

for bin in tts tts-box; do
  SRC_BIN="${TMP_DIR}/${PKG_NAME}/${bin}"
  if [ ! -f "$SRC_BIN" ]; then
    printf 'install.sh: archive missing binary %s\n' "$bin" >&2
    exit 1
  fi
  STAGE_BIN="${INSTALL_DIR}/.${bin}.new.$$"
  cp "$SRC_BIN" "$STAGE_BIN"
  chmod 0755 "$STAGE_BIN"
  mv -f "$STAGE_BIN" "${INSTALL_DIR}/${bin}"
done

printf 'Installed to %s:\n' "$INSTALL_DIR"
"${INSTALL_DIR}/tts" --version
"${INSTALL_DIR}/tts-box" --version

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\nAdd %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
