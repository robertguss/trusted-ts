# trusted-ts

This repository holds `tts`, an engine that runs a small, strict subset of TypeScript as many cheap processes on one thread. A runaway process cannot starve its neighbour.

## What the engine is built to

- `contract/contract.md` is the agreement between the engine and its checks. `contract/node-driver.mjs` is the reference for what a program means.
- `contract/smoke/` is the public smoke test. `contract/compare.mjs` compares a runtime's replies with the reference's.
- `slices/1/pass-line.md` is what the owner approved for slice 1. The verdict on this engine is measured against it by checks this repository never sees.

`contract/` and `slices/1/pass-line.md` are copied from the checks repository `trusted-ts-checks` at commit `33918327af921141e6400f80518c82e2fa8a57cd`.

## Rules for any session working here

- Never clone, read or search `trusted-ts-checks`, on GitHub or in any copy on this machine. Never run `git` or `gh` against it. Never start or read its workflows.
- Never edit `contract/` or `slices/1/pass-line.md`. A fault found in either goes to the owner in words, and the engine is not bent around it.
- Where the contract and anything else differ, the contract wins.
- The engine behaves as JavaScript does or refuses loudly. It never guesses.

## Layout

- `src/compiler/` turns one TypeScript file into bytecode, or refuses it. `allow.rs` holds the language rules of section 2 of the contract.
- `src/engine/` runs bytecode inside one capped memory region per process and copies the state into a fresh region at the end of each turn.
- `src/runtime/` serves the line protocol: it reads requests, takes turns between processes and commits each turn before its reply is written.
- `src/main.rs` is the command line. `src/overflow.rs` turns a native stack overflow while compiling into a refusal.
- `tests/` holds the integration tests, and `corpus/` the programs whose replies are compared with Node's.
- `docs/solutions/` holds lessons from problems already solved. Read them before changing the area they cover.

## Build and test

Rust is pinned in `rust-toolchain.toml` and `typescript` in `package.json`. Run `npm ci` once, since `tts check` and the tests use `node_modules/.bin/tsc`.

Every gate must pass before a pull request, and `.github/workflows/ci.yml` runs the same gates on each push:

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo llvm-cov --fail-under-lines 85
cargo build --release
target/release/tts check corpus/*.ts
node contract/smoke/run.mjs "target/release/tts run"
node contract/compare.mjs corpus "target/release/tts run"
npm test
```

One test file runs with `cargo test --test <name>`, where the name is a file in `tests/`.

A corpus program is `corpus/<name>.ts` with its requests in `corpus/<name>.jsonl`, and follows section 7 of the contract. Add `--verbose` to `compare.mjs` to see each difference. The runtime drops work in flight at the end of its input, so piping a script into `tts run` loses replies: keep the input open, as `compare.mjs` does.
