#!/bin/sh
set -eu

repo=$(CDPATH='' cd -- "$(dirname "$0")/.." && pwd)
cd "$repo"
bin_dir=${1:-$repo/target/release}
target=$(rustc -vV | awk '/^host:/ { print $2 }')
tag=v0.27.0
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
cmp "$repo/packaging/LICENSE-Z3.txt" "$clean_home/.local/share/trusted-ts/toolchain/bin/LICENSE-Z3.txt"
clean tts-box init --template=webhook "$clean_home/svc"
clean tts check svc/actor.ts svc/actor.test.ts
clean tts test svc
clean tts sim --seeds=1..5 svc/manifest.json
clean tts prove svc/manifest.json
env -i HOME="$clean_home" PATH="$clean_home/.local/bin:$system_bin" WEBHOOK_SECRET=clean-room-fixture \
  tts-box doctor --json svc/manifest.json > "$scratch/doctor.json"
grep -q '^{"ok":true,' "$scratch/doctor.json"
grep -q '"name":"z3","ok":true,' "$scratch/doctor.json"

# Drive the installed supervisor from outside the clean environment. Bind
# ephemeral loopback ports and bound both startup and graceful shutdown.
python3 - "$clean_home" "$system_bin" <<'PY'
import http.client, json, os, pathlib, signal, subprocess, sys, time

home = pathlib.Path(sys.argv[1])
manifest = home / "svc/manifest.json"
config = json.loads(manifest.read_text())
for listener in config["listen"]:
    listener["bind"] = "127.0.0.1:0"
manifest.write_text(json.dumps(config))
ready = home / "listeners.json"
env = {"HOME": str(home), "PATH": f"{home}/.local/bin:{sys.argv[2]}",
       "WEBHOOK_SECRET": "clean-room-fixture", "TTS_BOX_LISTEN_FILE": str(ready)}
dev = subprocess.Popen(["tts-box", "dev", str(manifest)], env=env, start_new_session=True)
try:
    deadline = time.monotonic() + 10
    while not ready.exists() or not ready.stat().st_size:
        if dev.poll() is not None or time.monotonic() >= deadline:
            raise RuntimeError("installed tts-box dev did not start its listeners")
        time.sleep(0.05)
    admin = json.loads(ready.read_text())["admin"]
    conn = http.client.HTTPConnection(admin, timeout=3)
    conn.request("GET", "/healthz")
    if conn.getresponse().status != 200:
        raise RuntimeError("installed dev server failed /healthz")
    conn.close()
    dev.terminate()
    if dev.wait(timeout=10) != 0:
        raise RuntimeError("installed dev supervisor did not exit cleanly")
finally:
    try:
        os.killpg(dev.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    dev.wait(timeout=3)
PY

printf 'tampered\n' >> "$dist/z3-$target"
if install > "$scratch/tampered.log" 2>&1; then
  printf 'installer accepted a tampered solver\n' >&2
  exit 1
else
  [ "$?" -eq 1 ]
fi
grep -q 'SHA-256 mismatch for z3-' "$scratch/tampered.log"
clean sh -c '"$HOME/.local/share/trusted-ts/toolchain/bin/z3" --version'
