#!/bin/sh
set -eu

repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$repo"
bin_dir=${1:-$repo/target/release}
target=$(rustc -vV | awk '/^host:/ { print $2 }')
tag=v0.26.0
scratch=$(mktemp -d "${TMPDIR:-/tmp}/tts-clean-room.XXXXXX")
trap 'rm -rf "$scratch"' EXIT
dist=$scratch/dist
clean_home=$scratch/home
system_bin=$scratch/bin
mkdir -p "$clean_home" "$system_bin" "$scratch/package-bin"
for bin in tts tts-box; do
  cp "$bin_dir/$bin" "$scratch/package-bin/$bin"
  strip -S "$scratch/package-bin/$bin"
done
./scripts/package-release.sh --skip-build --bin-dir="$scratch/package-bin" --tag="$tag" --out="$dist"

if [ -n "${TTS_TEST_Z3_ZIP:-}" ]; then
  ./scripts/package-toolchain.sh --target="$target" --out="$dist" --z3-zip="$TTS_TEST_Z3_ZIP"
else
  ./scripts/package-toolchain.sh --target="$target" --out="$dist"
fi

(
  cd "$dist"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "z3-$target" > TOOLCHAIN_SHA256SUMS
  else
    shasum -a 256 "z3-$target" > TOOLCHAIN_SHA256SUMS
  fi
)

for utility in awk chmod cp gzip mkdir mktemp mv rm sh tar uname; do
  ln -s "$(PATH=/usr/bin:/bin command -v "$utility")" "$system_bin/$utility"
done
if checksum=$(PATH=/usr/bin:/bin command -v sha256sum); then
  ln -s "$checksum" "$system_bin/sha256sum"
else
  ln -s "$(PATH=/usr/bin:/bin command -v shasum)" "$system_bin/shasum"
fi

clean() {
  env -i HOME="$clean_home" PATH="$clean_home/.local/bin:$system_bin" "$@"
}
cd "$clean_home"
for tool in node npm tsc tsgo z3; do
  if clean sh -c 'command -v "$1"' _ "$tool"; then
    printf 'unexpected prerequisite on clean-room PATH: %s\n' "$tool" >&2
    exit 1
  fi
done

install() {
  clean sh "$repo/scripts/install.sh" --version="$tag" --base-url="file://$dist"
}
install
clean tts-box init --template=webhook "$clean_home/svc"
clean tts check svc/actor.ts svc/actor.test.ts
clean tts test svc
clean tts sim --seeds=1..5 svc/manifest.json
clean tts prove svc/manifest.json
env -i HOME="$clean_home" PATH="$clean_home/.local/bin:$system_bin" WEBHOOK_SECRET=clean-room-fixture \
  tts-box doctor --json svc/manifest.json > "$scratch/doctor.json"
grep -q '^{"ok":true,' "$scratch/doctor.json"
grep -q '"name":"z3","ok":true,' "$scratch/doctor.json"

printf 'tampered\n' >> "$dist/z3-$target"
if install > "$scratch/tampered.log" 2>&1; then
  printf 'installer accepted a tampered solver\n' >&2
  exit 1
else
  [ "$?" -eq 1 ]
fi
grep -q 'SHA-256 mismatch for z3-' "$scratch/tampered.log"
clean sh -c '"$HOME/.local/share/trusted-ts/toolchain/bin/z3" --version'
