# trusted-ts (express template)

Generated files:
- `policy.ts`: strict TypeScript gatekeeper actor (`start`, `invariant`, `handle`)
- `policy.test.ts`: strict TypeScript unit tests (`test_*`)
- `manifest.json`: capability and HTTP listener manifest (`grant.net: false`)
- `box/bridge.json`: built-in zero-glue Node HTTP bridge config (zero `adapter.mjs`)
- `box/app/package.json`: ESM module declaration
- `box/app/server.ts`: native TypeScript framework routes
- `README.md`: verification, box install, and runtime commands

## Verify

```sh
tts check {{DIR}}/policy.ts {{DIR}}/policy.test.ts
tts test --compare-node {{DIR}}/policy.test.ts
tts prove {{DIR}}/policy.ts
```

## Pin & Install Box

Linux uses Landlock and seccomp-BPF. macOS uses the local `macos-seatbelt` sandbox.

```sh
tts-box add {{DIR}}/box express marked --manifest={{DIR}}/manifest.json --box=web
tts-box install {{DIR}}/box {{DIR}}/box/installed
```

## Run

```sh
tts-box dev {{DIR}}/manifest.json
tts-box serve {{DIR}}/manifest.json
```
