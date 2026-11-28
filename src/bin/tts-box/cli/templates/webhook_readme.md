# trusted-ts (webhook template)

Generated files:
- `actor.ts`: strict TypeScript actor (`start`, `invariant`, `handle`)
- `actor.test.ts`: strict TypeScript unit tests (`test_*`)
- `manifest.json`: capability and listener manifest
- `README.md`: verification and runtime commands

## Verify

```sh
tts check {{DIR}}/actor.ts {{DIR}}/actor.test.ts
tts test {{DIR}}/actor.test.ts
tts sim --seeds=1..20 {{DIR}}/manifest.json
tts prove {{DIR}}/manifest.json
```

## Run

```sh
WEBHOOK_SECRET=change-me tts-box serve --db={{DIR}}/state.db {{DIR}}/manifest.json
```
