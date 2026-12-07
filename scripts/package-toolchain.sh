#!/bin/sh
set -eu

target=
out=
archive=
for arg in "$@"; do
  case "$arg" in
    --target=*) target=${arg#--target=} ;;
    --out=*) out=${arg#--out=} ;;
    --z3-zip=*) archive=${arg#--z3-zip=} ;;
    -h|--help) printf '%s\n' 'Usage: package-toolchain.sh --target=<triple> --out=<dir> [--z3-zip=<path>]'; exit 0 ;;
    *) printf 'package-toolchain.sh: unknown argument: %s\n' "$arg" >&2; exit 2 ;;
  esac
done

case "$target" in
  x86_64-unknown-linux-gnu)
    platform=x64-glibc-2.39
    digest=7288c49a5bd6dbafd7b0b0d1f65956b91672da24b08f09242919af159be3418e
    ;;
  aarch64-unknown-linux-gnu)
    platform=arm64-glibc-2.38
    digest=87fcd963d3eecb0f12cf1c3ef0ad74e84a3a7bd3caed5d94445645ef94ae6274
    ;;
  aarch64-apple-darwin)
    platform=arm64-osx-15.7.3
    digest=41828fa07d5cb77bfaee326e8e6dac074f26329c09c633f9e66012bb917cf8ae
    ;;
  *) printf 'package-toolchain.sh: unsupported target: %s\n' "$target" >&2; exit 2 ;;
esac
if [ -z "$out" ]; then
  printf 'package-toolchain.sh: --out is required\n' >&2
  exit 2
fi

package=z3-4.16.0-$platform
mkdir -p "$out"
stage=$(mktemp -d "$out/.z3.XXXXXX")
trap 'rm -rf "$stage"' EXIT
if [ -z "$archive" ]; then
  archive=$stage/$package.zip
  curl -fsSL --retry 3 "https://github.com/Z3Prover/z3/releases/download/z3-4.16.0/$package.zip" -o "$archive"
fi
if command -v sha256sum >/dev/null 2>&1; then
  actual=$(sha256sum "$archive")
else
  actual=$(shasum -a 256 "$archive")
fi
if [ "${actual%% *}" != "$digest" ]; then
  printf 'package-toolchain.sh: SHA-256 mismatch for %s\n' "$archive" >&2
  exit 1
fi
unzip -p "$archive" "$package/bin/z3" > "$stage/z3"
chmod 0755 "$stage/z3"
mv -f "$stage/z3" "$out/z3-$target"
