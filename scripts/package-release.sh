#!/usr/bin/env bash
set -euo pipefail

# Reproducible release packager for trusted-ts (tts + tts-box + tts-dx + tts-studio).
# Works identically in CI (.github/workflows/release.yml) and locally for `gh release upload`.

usage() {
  cat <<'EOF'
Usage: scripts/package-release.sh [options]

Options:
  --tag=<tag>        Release tag name (e.g. v1.0.0-rc.1). Defaults to git tag or Cargo version.
  --target=<triple>  Rust target triple. Defaults to host triple from `rustc -vV`.
  --out=<dir>        Output directory for archive, SBOM, and SHA256SUMS (default: dist).
  --bin-dir=<dir>    Directory containing prebuilt tts, tts-box, tts-dx, and tts-studio binaries.
  --skip-build       Skip `cargo build` and package already-built release binaries.
  -h, --help         Show this help message.
EOF
}

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

HOST_TRIPLE="$(rustc -vV | awk '/^host:/ { print $2 }')"
TAG=""
TARGET="$HOST_TRIPLE"
OUT_DIR="dist"
BIN_DIR=""
SKIP_BUILD=0

for arg in "$@"; do
  case "$arg" in
    --tag=*) TAG="${arg#--tag=}" ;;
    --target=*) TARGET="${arg#--target=}" ;;
    --out=*) OUT_DIR="${arg#--out=}" ;;
    --bin-dir=*) BIN_DIR="${arg#--bin-dir=}" ;;
    --skip-build) SKIP_BUILD=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "package-release.sh: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if [ -z "$TAG" ]; then
  if git describe --tags --exact-match >/dev/null 2>&1; then
    TAG="$(git describe --tags --exact-match)"
  else
    CARGO_VER="$(awk -F'"' '/^version = / { print $2; exit }' Cargo.toml)"
    TAG="v${CARGO_VER}"
  fi
fi

if [ -z "$TARGET" ]; then
  echo "package-release.sh: could not determine Rust target triple" >&2
  exit 2
fi

HEAD_SHA="$(git rev-parse HEAD)"
HEAD_EPOCH="$(git show -s --format=%ct HEAD)"
IS_NATIVE=0
if [ "$TARGET" = "$HOST_TRIPLE" ]; then
  IS_NATIVE=1
fi

if [ "$SKIP_BUILD" -eq 0 ]; then
  if [ "$IS_NATIVE" -eq 1 ]; then
    cargo build --locked --release --bin tts --bin tts-box --bin tts-dx --bin tts-studio
  else
    cargo build --locked --release --target "$TARGET" --bin tts --bin tts-box --bin tts-dx --bin tts-studio
  fi
fi

if [ -n "$BIN_DIR" ]; then
  if [ ! -x "${BIN_DIR}/tts" ] || [ ! -x "${BIN_DIR}/tts-box" ] || [ ! -x "${BIN_DIR}/tts-dx" ] || [ ! -x "${BIN_DIR}/tts-studio" ]; then
    echo "package-release.sh: executable tts, tts-box, tts-dx, and tts-studio not found in ${BIN_DIR}" >&2
    exit 1
  fi
elif [ "$IS_NATIVE" -eq 1 ] && [ -x "target/release/tts" ] && [ -x "target/release/tts-box" ] && [ -x "target/release/tts-dx" ] && [ -x "target/release/tts-studio" ]; then
  BIN_DIR="target/release"
elif [ -x "target/${TARGET}/release/tts" ] && [ -x "target/${TARGET}/release/tts-box" ] && [ -x "target/${TARGET}/release/tts-dx" ] && [ -x "target/${TARGET}/release/tts-studio" ]; then
  BIN_DIR="target/${TARGET}/release"
else
  echo "package-release.sh: release binaries not found for target ${TARGET}" >&2
  exit 1
fi

TTS_BIN="${BIN_DIR}/tts"
BOX_BIN="${BIN_DIR}/tts-box"
DX_BIN="${BIN_DIR}/tts-dx"
STUDIO_BIN="${BIN_DIR}/tts-studio"

if [ "$IS_NATIVE" -eq 1 ]; then
  TTS_VER="$("$TTS_BIN" --version)"
  BOX_VER="$("$BOX_BIN" --version)"
  DX_VER="$("$DX_BIN" --version)"
  STUDIO_VER="$("$STUDIO_BIN" --version)"
  echo "package-release: ${TTS_VER}"
  echo "package-release: ${BOX_VER}"
  echo "package-release: ${DX_VER}"
  echo "package-release: ${STUDIO_VER}"
  case "$TTS_VER" in
    *"$HEAD_SHA"*) ;;
    *) echo "package-release.sh: tts --version does not match HEAD ${HEAD_SHA}" >&2; exit 1 ;;
  esac
  case "$BOX_VER" in
    *"$HEAD_SHA"*) ;;
    *) echo "package-release.sh: tts-box --version does not match HEAD ${HEAD_SHA}" >&2; exit 1 ;;
  esac
  case "$DX_VER" in
    *"$HEAD_SHA"*) ;;
    *) echo "package-release.sh: tts-dx --version does not match HEAD ${HEAD_SHA}" >&2; exit 1 ;;
  esac
  case "$STUDIO_VER" in
    *"$HEAD_SHA"*) ;;
    *) echo "package-release.sh: tts-studio --version does not match HEAD ${HEAD_SHA}" >&2; exit 1 ;;
  esac
  "$TTS_BIN" --help >/dev/null
  "$BOX_BIN" --help >/dev/null
  "$DX_BIN" --help >/dev/null
  "$STUDIO_BIN" --help >/dev/null
  if command -v node >/dev/null 2>&1 && [ -f "contract/smoke/run.mjs" ]; then
    node contract/smoke/run.mjs "${TTS_BIN} run"
  fi
fi

PKG_NAME="trusted-ts-${TAG}-${TARGET}"
STAGE_ROOT="$(mktemp -d "${TMPDIR:-/tmp}/tts-pkg.XXXXXX")"
trap 'rm -rf "$STAGE_ROOT"' EXIT

PKG_DIR="${STAGE_ROOT}/${PKG_NAME}"
mkdir -p "${PKG_DIR}/contract" "${PKG_DIR}/docs" "${OUT_DIR}"

cp "$TTS_BIN" "${PKG_DIR}/tts"
cp "$BOX_BIN" "${PKG_DIR}/tts-box"
cp "$DX_BIN" "${PKG_DIR}/tts-dx"
cp "$STUDIO_BIN" "${PKG_DIR}/tts-studio"
chmod 0755 "${PKG_DIR}/tts" "${PKG_DIR}/tts-box" "${PKG_DIR}/tts-dx" "${PKG_DIR}/tts-studio"
cp README.md LICENSE-MIT LICENSE-APACHE "${PKG_DIR}/"
cp contract/contract.md contract/boxes.md "${PKG_DIR}/contract/"
[ -f docs/stability.md ] && cp docs/stability.md "${PKG_DIR}/docs/"
[ -f docs/getting-started.md ] && cp docs/getting-started.md "${PKG_DIR}/docs/"

ARCHIVE="${OUT_DIR}/${PKG_NAME}.tar.gz"
if tar --version 2>/dev/null | grep -qi "GNU tar"; then
  tar --sort=name --mtime="@${HEAD_EPOCH}" --owner=0 --group=0 --numeric-owner \
    -C "$STAGE_ROOT" -cf - "$PKG_NAME" | gzip -n -9 > "$ARCHIVE"
else
  COPYFILE_DISABLE=1 tar -C "$STAGE_ROOT" -cf - "$PKG_NAME" | gzip -n -9 > "$ARCHIVE"
fi

# Generate CycloneDX 1.5 SBOM from locked cargo metadata
SBOM="${OUT_DIR}/${PKG_NAME}.sbom.cdx.json"
if command -v python3 >/dev/null 2>&1; then
  META_JSON="${STAGE_ROOT}/cargo-metadata.json"
  cargo metadata --locked --format-version 1 > "$META_JSON"
  python3 - "$META_JSON" "$TAG" "$TARGET" "$HEAD_SHA" "$SBOM" <<'PY'
import json, sys, datetime
meta_path, tag, target, sha, out_path = sys.argv[1:6]
with open(meta_path, "r", encoding="utf-8") as mf:
    meta = json.load(mf)
ws = set(meta.get("workspace_members", []))
components = []
for pkg in sorted(meta.get("packages", []), key=lambda p: (p["name"], p["version"])):
    comp = {
        "type": "library" if pkg["id"] not in ws else "application",
        "name": pkg["name"],
        "version": pkg["version"],
        "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
    }
    if pkg.get("license"):
        comp["licenses"] = [{"expression": pkg["license"]}]
    components.append(comp)
sbom = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.5",
    "version": 1,
    "metadata": {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "component": {
            "type": "application",
            "name": "trusted-ts",
            "version": tag.lstrip("v"),
            "properties": [
                {"name": "trusted-ts:git-commit", "value": sha},
                {"name": "trusted-ts:target", "value": target},
            ],
        },
    },
    "components": components,
}
with open(out_path, "w", encoding="utf-8") as f:
    json.dump(sbom, f, indent=2, sort_keys=False)
    f.write("\n")
PY
fi

# Compute and verify SHA256SUMS inside OUT_DIR
(
  cd "$OUT_DIR"
  FILES=()
  for f in trusted-ts-"${TAG}"-*.tar.gz trusted-ts-"${TAG}"-*.sbom.cdx.json; do
    [ -e "$f" ] && FILES+=("$f")
  done
  if [ "${#FILES[@]}" -eq 0 ]; then
    echo "package-release.sh: no artifacts found in ${OUT_DIR}" >&2
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "${FILES[@]}" | LC_ALL=C sort -k2 > SHA256SUMS
    sha256sum -c SHA256SUMS
  else
    shasum -a 256 "${FILES[@]}" | LC_ALL=C sort -k2 > SHA256SUMS
    shasum -a 256 -c SHA256SUMS
  fi
)

echo "package-release: wrote ${ARCHIVE} and ${OUT_DIR}/SHA256SUMS"
