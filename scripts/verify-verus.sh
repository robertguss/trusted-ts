#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERUS_BIN="${VERUS_BIN:-}"
if [ -z "$VERUS_BIN" ]; then
  if command -v verus >/dev/null 2>&1; then
    VERUS_BIN="$(command -v verus)"
  elif [ -x "$HOME/.verus/verus-x86-linux/verus" ]; then
    VERUS_BIN="$HOME/.verus/verus-x86-linux/verus"
  else
    echo "verus binary not found (expected on PATH or ~/.verus/verus-x86-linux/verus)" >&2
    exit 1
  fi
fi

TOOLCHAIN="1.99.1-x86_64-unknown-linux-gnu"
cargo +"$TOOLCHAIN" build -p tts-kernel --target-dir target/verus-deps --quiet
LIBC_RLIB="$(ls target/verus-deps/debug/deps/liblibc-*.rlib | head -n 1)"

CMD=(
  env "RUSTUP_TOOLCHAIN=$TOOLCHAIN"
  "$VERUS_BIN"
  --crate-type=lib
  --edition=2024
  -L dependency=target/verus-deps/debug/deps
  --extern "libc=$LIBC_RLIB"
  --triggers-mode silent
  crates/tts-kernel/src/lib.rs
)

if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true >/dev/null 2>&1; then
  exec systemd-run --user --scope --quiet -p MemoryMax=4G -p MemorySwapMax=0 "${CMD[@]}"
else
  exec "${CMD[@]}"
fi
