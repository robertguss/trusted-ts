#!/bin/sh
set -eu

# POSIX installer for trusted-ts (tts + tts-box).
# Strictly verifies SHA-256 against SHA256SUMS before extracting or installing binaries.

REPO="${TTS_REPO:-robertguss/trusted-ts}"
VERSION="${TTS_VERSION:-}"
INSTALL_DIR="${TTS_INSTALL_DIR:-${HOME}/.local/bin}"
BASE_URL="${TTS_RELEASE_BASE_URL:-}"
WITH_TOOLCHAIN=auto
TOOLCHAIN_DIR="${TTS_TOOLCHAIN_DIR:-${HOME}/.local/share/trusted-ts/toolchain/bin}"
TOOLCHAIN_BASE_URL=""

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version=<tag>              Release tag to install (e.g. v0.27.0). Defaults to latest GitHub release.
  --dir=<path>                 Installation directory (default: ~/.local/bin or $TTS_INSTALL_DIR).
  --base-url=<url>             Override download base URL (supports file:///path for offline verification).
  --repo=<owner/repo>          GitHub repository (default: robertguss/trusted-ts).
  --with-toolchain             Install SHA-256-verified Z3 (default except for legacy releases through v0.26.0).
  --no-toolchain               Do not download Z3.
  --toolchain-dir=<path>       Toolchain installation directory (default: ~/.local/share/trusted-ts/toolchain/bin).
  --toolchain-base-url=<url>   Override toolchain download base URL (supports file:///path).
  -h, --help                   Show this help message.
EOF
}

for arg in "$@"; do
  case "$arg" in
    --version=*) VERSION="${arg#--version=}" ;;
    --dir=*) INSTALL_DIR="${arg#--dir=}" ;;
    --base-url=*) BASE_URL="${arg#--base-url=}" ;;
    --repo=*) REPO="${arg#--repo=}" ;;
    --with-toolchain) WITH_TOOLCHAIN=1 ;;
    --no-toolchain) WITH_TOOLCHAIN=0 ;;
    --toolchain-dir=*) TOOLCHAIN_DIR="${arg#--toolchain-dir=}" ;;
    --toolchain-base-url=*) TOOLCHAIN_BASE_URL="${arg#--toolchain-base-url=}" ;;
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

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{ print $1 }'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{ print $1 }'
  else
    printf 'install.sh: sha256sum or shasum is required to verify download integrity\n' >&2
    exit 2
  fi
}

checksum_for() {
  sums_file="$1"
  artifact="$2"
  plain="$3"
  expected="$(awk -v name="$artifact" '$2 == name || $2 == "*" name { print $1; exit }' "$sums_file")"
  if [ -z "$expected" ] && [ "$plain" != "$artifact" ]; then
    expected="$(awk -v name="$plain" '$2 == name || $2 == "*" name { print $1; exit }' "$sums_file")"
  fi
  if [ -z "$expected" ]; then
    printf 'install.sh: %s not found in %s\n' "$artifact" "$sums_file" >&2
    exit 1
  fi
  printf '%s\n' "$expected"
}

verify_file() {
  file="$1"
  expected="$2"
  label="$3"
  actual="$(sha256_file "$file")"
  if [ "$actual" != "$expected" ]; then
    printf 'install.sh: SHA-256 mismatch for %s\n  expected: %s\n  actual:   %s\n' "$label" "$expected" "$actual" >&2
    exit 1
  fi
  printf 'Verified SHA-256 for %s: %s\n' "$label" "$actual"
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
if [ "$WITH_TOOLCHAIN" = auto ]; then
  # Only these published tags predate the solver assets. Never interpret a
  # missing manifest or digest on a new release as an optional toolchain.
  case "$VERSION:$TOOLCHAIN_BASE_URL" in
    v0.[4-9].0:|v0.1[0-9].0:|v0.2[0-6].0:) WITH_TOOLCHAIN=0 ;;
    *) WITH_TOOLCHAIN=1 ;;
  esac
fi
BASE_URL="${BASE_URL%/}"
if [ -z "$TOOLCHAIN_BASE_URL" ]; then
  TOOLCHAIN_BASE_URL="$BASE_URL"
else
  TOOLCHAIN_BASE_URL="${TOOLCHAIN_BASE_URL%/}"
fi

PKG_NAME="trusted-ts-${VERSION}-${TARGET}"
ARCHIVE_NAME="${PKG_NAME}.tar.gz"

TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/tts-install.XXXXXX")"
trap 'rm -rf "$TMP_DIR"' EXIT

printf 'Downloading %s (%s)...\n' "$ARCHIVE_NAME" "$VERSION"
fetch "${BASE_URL}/${ARCHIVE_NAME}" "${TMP_DIR}/${ARCHIVE_NAME}"
fetch "${BASE_URL}/SHA256SUMS" "${TMP_DIR}/SHA256SUMS"

EXPECTED="$(checksum_for "${TMP_DIR}/SHA256SUMS" "$ARCHIVE_NAME" "$ARCHIVE_NAME")"
verify_file "${TMP_DIR}/${ARCHIVE_NAME}" "$EXPECTED" "$ARCHIVE_NAME"

if [ "$WITH_TOOLCHAIN" -eq 1 ]; then
  fetch "${TOOLCHAIN_BASE_URL}/TOOLCHAIN_SHA256SUMS" "${TMP_DIR}/TOOLCHAIN_SHA256SUMS"
  for tool in z3; do
    artifact="${tool}-${TARGET}"
    fetch "${TOOLCHAIN_BASE_URL}/${artifact}" "${TMP_DIR}/${artifact}"
    expected="$(checksum_for "${TMP_DIR}/TOOLCHAIN_SHA256SUMS" "$artifact" "$tool")"
    verify_file "${TMP_DIR}/${artifact}" "$expected" "$artifact"
  done
fi

tar -xzf "${TMP_DIR}/${ARCHIVE_NAME}" -C "$TMP_DIR"
if [ "$WITH_TOOLCHAIN" -eq 1 ] && [ ! -s "${TMP_DIR}/${PKG_NAME}/LICENSE-Z3.txt" ]; then
  printf 'install.sh: archive missing Z3 license\n' >&2
  exit 1
fi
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

if [ "$WITH_TOOLCHAIN" -eq 1 ]; then
  mkdir -p "$TOOLCHAIN_DIR"
  stage="${TOOLCHAIN_DIR}/.LICENSE-Z3.txt.new.$$"
  cp "${TMP_DIR}/${PKG_NAME}/LICENSE-Z3.txt" "$stage"
  mv -f "$stage" "${TOOLCHAIN_DIR}/LICENSE-Z3.txt"
  for tool in z3; do
    artifact="${tool}-${TARGET}"
    stage="${TOOLCHAIN_DIR}/.${tool}.new.$$"
    cp "${TMP_DIR}/${artifact}" "$stage"
    chmod 0755 "$stage"
    mv -f "$stage" "${TOOLCHAIN_DIR}/${tool}"
  done
  printf 'Installed toolchain to %s:\n' "$TOOLCHAIN_DIR"
  printf '  z3\n'
elif ! command -v z3 >/dev/null 2>&1 \
  && [ ! -f "${TOOLCHAIN_DIR}/z3" ] \
  && [ ! -f "${TOOLCHAIN_DIR}/bin/z3" ]; then
  printf 'note: tts prove requires Z3; install Z3 separately when using an archive without a bundled toolchain\n'
fi

case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *)
    printf '\nAdd %s to your PATH:\n  export PATH="%s:$PATH"\n' "$INSTALL_DIR" "$INSTALL_DIR"
    ;;
esac
