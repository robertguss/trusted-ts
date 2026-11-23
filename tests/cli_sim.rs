use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("tts-cli-sim-{}-{stamp}-{id}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        TempDir(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tts_bin() -> &'static str {
    env!("CARGO_BIN_EXE_tts")
}

#[test]
fn cli_sim_passes_healthy_actor_and_manifest_across_200_seeds() {
    let dir = TempDir::new();
    let escrow = dir.path().join("escrow.ts");
    fs::write(
        &escrow,
        r#"
        type State = { available: number; locked: number; ops: number };
        type Msg =
          | { op: "deposit"; amount: number }
          | { op: "lock"; amount: number }
          | { op: "release"; amount: number }
          | { op: "status" };

        export const start: State = { available: 100, locked: 0, ops: 0 };

        export function invariant(state: State): boolean {
          return state.available >= 0 && state.locked >= 0 && state.ops >= 0;
        }

        export function handle(state: State, msg: Msg): [State, number] {
          state.ops += 1;
          if (msg.op === "deposit") {
            if (msg.amount > 0 && msg.amount <= 10000) {
              state.available += msg.amount;
            }
            return [state, state.available];
          }
          if (msg.op === "lock") {
            if (msg.amount > 0 && msg.amount <= state.available) {
              state.available -= msg.amount;
              state.locked += msg.amount;
            }
            return [state, state.locked];
          }
          if (msg.op === "release") {
            if (msg.amount > 0 && msg.amount <= state.locked) {
              state.locked -= msg.amount;
              state.available += msg.amount;
            }
            return [state, state.available];
          }
          return [state, state.available + state.locked];
        }
        "#,
    )
    .unwrap();

    let out = Command::new(tts_bin())
        .args([
            "sim",
            "--seeds=1..200",
            "--steps=30",
            escrow.to_str().unwrap(),
        ])
        .output()
        .expect("run tts sim on escrow.ts");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("tts sim: PASS (200 seeds,"),
        "unexpected stdout: {stdout}"
    );

    // Also test `tts sim <manifest.json>` with box + http + timer + pool actors!
    let worker = dir.path().join("worker.ts");
    fs::write(
        &worker,
        r#"
        type State = { steps: number };
        type In =
          | { from: "caller"; msg: { action: "fetch" | "compute" | "wait"; key: string } }
          | { from: "box"; tag: number; ok: number | null }
          | { from: "box"; tag: number; error: string; code?: string; text?: string }
          | { from: "http"; tag: number; ok: { status: number; headers: [string, string][]; body: string } }
          | { from: "http"; tag: number; error: string }
          | { from: "timer"; tag: number }
          | { from: "timer"; tag: number; error: string };

        export const start: State = { steps: 0 };

        export function invariant(state: State): boolean {
          return state.steps >= 0;
        }

        export function handle(state: State, msg: In) {
          state.steps += 1;
          if (msg.from === "caller") {
            if (msg.msg.action === "compute") {
              return [state, { ask: { box: "calc", fn: "run", args: [msg.msg.key], tag: state.steps } }];
            }
            if (msg.msg.action === "fetch") {
              return [state, { http: { origin: "api", method: "GET", path: "/v1", tag: state.steps } }];
            }
            return [state, { timer: { afterMs: 10, tag: state.steps } }];
          }
          return [state, { reply: state.steps }];
        }
        "#,
    )
    .unwrap();

    let manifest = dir.path().join("manifest.json");
    fs::write(
        &manifest,
        r#"{
          "flags": ["--cap=262144"],
          "processes": [
            { "name": "worker", "program": "worker.ts", "boxes": ["calc"], "http": ["api"], "timer": true }
          ],
          "pools": [
            { "name": "tenant", "program": "escrow.ts", "cap": 65536 }
          ],
          "boxes": [
            {
              "name": "calc",
              "folder": "boxes/calc",
              "lockfile": "0000000000000000000000000000000000000000000000000000000000000000",
              "grant": { "read": [], "write": [], "env": [], "net": false }
            }
          ],
          "http": [
            { "name": "api", "origin": "https://api.example.com" }
          ]
        }"#,
    )
    .unwrap();

    let m_out = Command::new(tts_bin())
        .args([
            "sim",
            "--seeds=1..80",
            "--steps=20",
            manifest.to_str().unwrap(),
        ])
        .output()
        .expect("run tts sim on manifest.json");
    assert_eq!(
        m_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&m_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&m_out.stdout).contains("tts sim: PASS (80 seeds,"),
        "stdout: {}",
        String::from_utf8_lossy(&m_out.stdout)
    );
}

#[test]
fn cli_sim_catches_multi_branch_invariant_bug_and_reproduces_deterministically() {
    let dir = TempDir::new();
    let buggy = dir.path().join("buggy_machine.ts");
    // Requires hitting 3 distinct union branches (`arm` -> `stage` -> `commit`) in sequence to violate `invariant`!
    fs::write(
        &buggy,
        r#"
        type State = { phase: number; credits: number };
        type Msg =
          | { kind: "arm" }
          | { kind: "stage" }
          | { kind: "commit" }
          | { kind: "noop"; n: number };

        export const start: State = { phase: 0, credits: 10 };

        export function invariant(state: State): boolean {
          return state.credits >= 0;
        }

        export function handle(state: State, msg: Msg): [State, number] {
          if (msg.kind === "arm" && state.phase === 0) {
            state.phase = 1;
            return [state, 1];
          }
          if (msg.kind === "stage" && state.phase === 1) {
            state.phase = 2;
            return [state, 2];
          }
          if (msg.kind === "commit" && state.phase === 2) {
            // Subtle multi-step bug: forgets guard and drops credits negative!
            state.credits = -1;
            return [state, state.credits];
          }
          return [state, state.credits];
        }
        "#,
    )
    .unwrap();

    let out = Command::new(tts_bin())
        .args([
            "sim",
            "--seeds=1..50",
            "--steps=25",
            buggy.to_str().unwrap(),
        ])
        .output()
        .expect("run tts sim on buggy_machine.ts");
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1 on invariant bug"
    );
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("invariant_violated") && stderr.contains("reproduce: tts sim --seed="),
        "unexpected stderr: {stderr}"
    );

    // Extract `--seed=<n>` from the printed `reproduce:` line and verify exact deterministic reproduction!
    let seed_flag = stderr
        .lines()
        .find_map(|line| {
            line.strip_prefix("reproduce: tts sim ")?
                .split_whitespace()
                .next()
        })
        .expect("reproduce --seed=<n> flag")
        .to_string();

    let repro = Command::new(tts_bin())
        .args(["sim", &seed_flag, "--steps=25", buggy.to_str().unwrap()])
        .output()
        .expect("re-run failing seed");
    assert_eq!(repro.status.code(), Some(1));
    assert_eq!(String::from_utf8(repro.stderr).unwrap(), stderr);

    // Verify invalid CLI flags / bad TS exit with status 2:
    let bad_flag = Command::new(tts_bin())
        .args(["sim", "--seeds=10..2", buggy.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_flag.status.code(), Some(2));
}
