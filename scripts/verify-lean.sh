#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT/lean"

LAKE_BIN="${LAKE_BIN:-}"
if [ -z "$LAKE_BIN" ]; then
  if command -v lake >/dev/null 2>&1; then
    LAKE_BIN="$(command -v lake)"
  elif [ -x "$HOME/.elan/bin/lake" ]; then
    export PATH="$HOME/.elan/bin:$PATH"
    LAKE_BIN="$HOME/.elan/bin/lake"
  else
    echo "lake binary not found (expected on PATH or ~/.elan/bin/lake)" >&2
    exit 1
  fi
fi

run_bounded() {
  if command -v systemd-run >/dev/null 2>&1 && systemd-run --user --scope --quiet true >/dev/null 2>&1; then
    systemd-run --user --scope --quiet -p MemoryMax=4G -p MemorySwapMax=0 "$@"
  else
    "$@"
  fi
}

run_bounded "$LAKE_BIN" build

AXIOM_OUT="$(run_bounded "$LAKE_BIN" env lean AxiomAudit.lean 2>&1)"
printf '%s\n' "$AXIOM_OUT"
if grep -q "sorryAx" <<<"$AXIOM_OUT"; then
  echo "ERROR: sorryAx axiom detected in Lean 4 proof bundle" >&2
  exit 1
fi

run_bounded ./.lake/build/bin/tts-lean-check
