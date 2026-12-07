#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
repo="$(pwd -P)"
framework_tests="$(cargo test --release --locked --no-run --test slice22_frameworks_and_box_v22 --message-format=json-render-diagnostics |
  jq -rs '.[] | select(.reason == "compiler-artifact" and .target.name == "slice22_frameworks_and_box_v22") | .executable')"

extra_mounts=()
target_dir="$(cargo metadata --format-version 1 --no-deps | jq -er .target_directory)"
target="$(realpath "$target_dir")"
if [[ "$target" != "$repo" && "$target" != "$repo/"* ]]; then
  extra_mounts=(--mount "type=bind,src=$target,dst=$target,readonly")
fi

docker run --rm --user 1000:1000 --cap-drop=ALL --security-opt=no-new-privileges --memory=3g --pids-limit=256 "${extra_mounts[@]}" \
  --mount "type=bind,src=$repo,dst=$repo,readonly" --workdir "$repo" \
  --env HOME=/tmp --env TTS_BOX_V30="$target/release/tts-box" --env TTS_EXPECT_CONTAINER=1 \
  node:24.20.0-trixie sh -eu -c '
    unset XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS
    "$TTS_BOX_V30" doctor --json | node -e "
      const assert = require(\"node:assert/strict\");
      const report = JSON.parse(require(\"node:fs\").readFileSync(0, \"utf8\"));
      assert.equal(report.ok, true, JSON.stringify(report));
      const sandbox = report.checks.find(c => c.name === \"sandbox\");
      assert.equal(sandbox.ok, true, sandbox.detail);
      assert.match(sandbox.detail, /abi=[1-6], seccomp=ok, mode=container/);
      console.log(sandbox.detail);
    "
    node --test contract/box-v30-linux.test.mjs
    for case_name in hono_fetch_bridge_and_shai_hulud_confinement_e2e express_stream_bridge_and_shai_hulud_confinement_e2e; do
      "$1" --list --exact "$case_name" | grep -Fx "$case_name: test"
      "$1" --exact "$case_name"
    done

    temp=$(mktemp -d)
    child=""
    cleanup() {
      if [ -n "$child" ]; then kill "$child" 2>/dev/null || true; wait "$child" || true; fi
      rm -rf "$temp"
    }
    trap cleanup EXIT
    for name in hono-api express-app; do
      cp -R "examples/$name" "$temp/$name"
      project="$temp/$name"
      case "$name" in
        hono-api) framework=hono-fetch-bridge; set -- hono zod ;;
        express-app) framework=express-stream-bridge; set -- express marked ;;
      esac
      stamp=$("$TTS_BOX_V30" add "$project/box" "$@" --adapter="$project/box/adapter.mjs")
      "$TTS_BOX_V30" install "$project/box" "$project/box/installed"
      node -e "
        const fs = require(\"node:fs\");
        const [file, stamp] = process.argv.slice(1);
        const manifest = JSON.parse(fs.readFileSync(file));
        manifest.boxes[0].lockfile = stamp;
        manifest.listen[0].bind = \"127.0.0.1:0\";
        fs.writeFileSync(file, JSON.stringify(manifest));
      " "$project/manifest.json" "$stamp"
      TTS_BOX_LISTEN_FILE="$project/listen.json" "$TTS_BOX_V30" serve "$project/manifest.json" &
      child=$!
      node --input-type=module -e "
        import { readFile } from \"node:fs/promises\";
        import { setTimeout } from \"node:timers/promises\";
        let last;
        for (let attempt = 0; attempt < 80; attempt++) {
          try {
            const { edge } = JSON.parse(await readFile(process.argv[1], \"utf8\"));
            const response = await fetch(\"http://\" + edge + \"/health\", { signal: AbortSignal.timeout(1000) });
            if (response.status !== 200) throw new Error(\"health returned \" + response.status);
            const body = await response.json();
            if (body.ok !== true || body.framework !== process.argv[3]) throw new Error(JSON.stringify(body));
            console.log(process.argv[2] + \" /health \" + response.status);
            process.exit(0);
          } catch (err) {
            last = err;
            await setTimeout(100);
          }
        }
        throw last;
      " "$project/listen.json" "$name" "$framework"
      kill "$child"
      wait "$child"
      child=""
    done
  ' sh "$framework_tests"
