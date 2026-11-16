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
