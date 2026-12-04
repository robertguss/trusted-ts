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
            std::env::temp_dir().join(format!("tts-prove-{}-{stamp}-{id}", std::process::id()));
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
fn prove_verifies_reference_escrow_and_emits_audit_certificate() {
    let dir = TempDir::new();
    let cert = dir.path().join("escrow-cert.md");

    let out = Command::new(tts_bin())
        .args([
            "prove",
            &format!("--cert={}", cert.display()),
            "corpus/verified_escrow.ts",
        ])
        .output()
        .expect("run tts prove on corpus/verified_escrow.ts");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(
        stdout.contains("tts prove: VERIFIED (1 actors, 3 obligations proved"),
        "unexpected stdout: {stdout}"
    );

    let md = fs::read_to_string(&cert).expect("certificate written");
    assert!(md.contains("- **Verdict**: **VERIFIED**"), "md:\n{md}");
    assert!(md.contains("## 1. Source & Lockfile Digests (SHA-256)"));
    assert!(md.contains("## 2. Least-Privilege Capability Matrix"));
    assert!(md.contains("## 3. Crossing Taint & Sanitizer Audit"));
    assert!(md.contains("redactMemo@L"), "sanitizer site missing:\n{md}");
    assert!(md.contains("(-secret)"), "stripped label missing:\n{md}");
    assert!(md.contains("| `verified_escrow` | `init_invariant` |"));
    assert!(md.contains("| `verified_escrow` | `handle_no_panic` |"));
    assert!(md.contains("| `verified_escrow` | `inductive_invariant` |"));
    assert!(md.contains("## 5. Bounded Adversarial Simulation (`tts sim`)"));
}

#[test]
fn prove_falsifies_invariant_bug_and_null_deref_with_vm_confirmed_counterexamples() {
    let dir = TempDir::new();

    // 1. Subtle conservation bug: forgets `msg.amount <= state.locked` on release!
    let buggy_escrow = dir.path().join("buggy_escrow.ts");
    fs::write(
        &buggy_escrow,
        r#"
        type State = { available: number; locked: number; settled: number };
        type Msg =
          | { op: "lock"; amount: number }
          | { op: "release"; amount: number };

        export const start: State = { available: 50, locked: 0, settled: 0 };

        export function invariant(state: State): boolean {
          return (
            state.available >= 0 &&
            state.locked >= 0 &&
            state.settled >= 0 &&
            state.available + state.locked + state.settled === 50
          );
        }

        export function handle(state: State, msg: Msg): [State, number] {
          if (msg.op === "lock") {
            if (msg.amount > 0 && msg.amount <= state.available) {
              state.available -= msg.amount;
              state.locked += msg.amount;
            }
            return [state, state.locked];
          }
          if (msg.amount > 0 && msg.amount <= 50) {
            state.locked -= msg.amount;
            state.settled += msg.amount;
          }
          return [state, state.settled];
        }
        "#,
    )
    .unwrap();

    let out = Command::new(tts_bin())
        .args(["prove", buggy_escrow.to_str().unwrap()])
        .output()
        .expect("run tts prove on buggy_escrow.ts");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("FALSIFIED obligation inductive_invariant"),
        "stderr:\n{stderr}"
    );
    assert!(
        stderr.contains("state:") && stderr.contains("msg:"),
        "missing counterexample JSON:\n{stderr}"
    );
    assert!(
        stderr.contains(r#"vm confirm: {"id":2,"error":"invariant_violated"}"#),
        "missing VM confirmation:\n{stderr}"
    );

    // 2. Null dereference in `contract/smoke/counter.ts` (`msg.box.value < 0` when `box === null`)!
    let counter_out = Command::new(tts_bin())
        .args(["prove", "contract/smoke/counter.ts"])
        .output()
        .expect("run tts prove on counter.ts");
    assert_eq!(counter_out.status.code(), Some(1));
    let c_stderr = String::from_utf8(counter_out.stderr).unwrap();
    assert!(
        c_stderr.contains("FALSIFIED obligation handle_no_panic"),
        "stderr:\n{c_stderr}"
    );
    assert!(
        c_stderr.contains(r#"vm confirm: {"id":2,"error":"ended","reason":"error"}"#),
        "stderr:\n{c_stderr}"
    );
}

#[test]
fn prove_rejects_unbounded_loop_with_unproved_verdict() {
    let dir = TempDir::new();
    let loopy = dir.path().join("loopy.ts");
    fs::write(
        &loopy,
        r#"
        export const start: number = 0;

        export function handle(state: number, msg: { n: number }): [number, number] {
          let i = 0;
          let acc = state;
          while (i < msg.n) {
            acc += 1;
            i += 1;
          }
          return [acc, i];
        }
        "#,
    )
    .unwrap();

    let out = Command::new(tts_bin())
        .args(["prove", "--unwind=3", loopy.to_str().unwrap()])
        .output()
        .expect("run tts prove on unbounded loop");
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(
        stderr.contains("UNPROVED obligation handle_no_panic"),
        "expected UNPROVED on unbounded loop, got:\n{stderr}"
    );
}

#[test]
fn prove_enforces_crossing_taint_labels_and_manifest_allow_labels() {
    let dir = TempDir::new();

    // 1. Standalone actor leaking `Secret` directly to caller reply -> REFUSED (exit 1)!
    let leak_standalone = dir.path().join("leak.ts");
    fs::write(
        &leak_standalone,
        r#"
        type Secret = string & { readonly __label?: "secret" };
        export const start: number = 0;
        export function handle(state: number, msg: { token: Secret }): [number, string] {
          return [state + 1, `bearer:${msg.token}`];
        }
        "#,
    )
    .unwrap();

    let leak_out = Command::new(tts_bin())
        .args(["prove", leak_standalone.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(leak_out.status.code(), Some(1));
    let leak_err = String::from_utf8(leak_out.stderr).unwrap();
    assert!(
        leak_err.contains(r#"TAINT VIOLATION on leak"#)
            && leak_err.contains(r#"label "secret" reaches unapproved crossing sink reply"#),
        "stderr:\n{leak_err}"
    );

    // 2. Manifest actor routing `Secret` to an unapproved HTTP origin ("public") vs approved ("vault")!
    let router = dir.path().join("router.ts");
    fs::write(
        &router,
        r#"
        type Secret = string & { readonly __label?: "secret" };
        type State = { sent: number };
        type In =
          | { from: "caller"; msg: { secretKey: Secret; mode: "vault" | "public" } }
          | { from: "http"; tag: number; ok: { status: number; headers: [string, string][]; body: string } }
          | { from: "http"; tag: number; error: string };

        /** @sanitizer */
        function scrub(s: Secret): string {
          return s.length > 0 ? "[masked]" : "";
        }

        export const start: State = { sent: 0 };

        export function invariant(state: State): boolean {
          return state.sent >= 0 && state.sent <= 1000000;
        }

        export function handle(state: State, msg: In) {
          if (state.sent + 1 <= 1000000) {
            state.sent += 1;
          }
          if (msg.from === "caller") {
            if (msg.msg.mode === "vault") {
              return [
                state,
                { http: { origin: "vault", method: "POST", path: "/store", body: msg.msg.secretKey, tag: 1 } },
              ];
            }
            return [
              state,
              { http: { origin: "public", method: "POST", path: "/audit", body: msg.msg.secretKey, tag: 2 } },
            ];
          }
          return [state, { reply: state.sent }];
        }
        "#,
    )
    .unwrap();

    let bad_manifest = dir.path().join("bad_manifest.json");
    fs::write(
        &bad_manifest,
        r#"{
          "processes": [
            { "name": "router", "program": "router.ts", "http": ["vault", "public"], "allowLabels": ["secret"] }
          ],
          "boxes": [],
          "http": [
            { "name": "vault", "origin": "https://vault.example.com", "allowLabels": ["secret"] },
            { "name": "public", "origin": "https://public.example.com" }
          ]
        }"#,
    )
    .unwrap();

    let bad_m_out = Command::new(tts_bin())
        .args(["prove", bad_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bad_m_out.status.code(), Some(1));
    let bad_m_err = String::from_utf8(bad_m_out.stderr).unwrap();
    assert!(
        bad_m_err.contains("unapproved crossing sink http:public"),
        "stderr:\n{bad_m_err}"
    );

    // 3. Fix `router.ts` to sanitize via `scrub(msg.msg.secretKey)` before sending to `http:public` -> VERIFIED!
    let safe_router = fs::read_to_string(&router).unwrap().replace(
        r#"path: "/audit", body: msg.msg.secretKey"#,
        r#"path: "/audit", body: scrub(msg.msg.secretKey)"#,
    );
    fs::write(&router, safe_router).unwrap();

    let cert_path = dir.path().join("manifest-cert.md");
    let ok_m_out = Command::new(tts_bin())
        .args([
            "prove",
            &format!("--cert={}", cert_path.display()),
            bad_manifest.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ok_m_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&ok_m_out.stderr)
    );
    let m_md = fs::read_to_string(&cert_path).unwrap();
    assert!(m_md.contains("- **Verdict**: **VERIFIED**"), "md:\n{m_md}");
    assert!(m_md.contains("scrub@L"), "md:\n{m_md}");
    assert!(m_md.contains("in:[secret] out:[]"), "md:\n{m_md}");
}

#[test]
fn prove_covers_opcode_families_state_taint_box_peer_and_cli_flags() {
    let dir = TempDir::new();

    // 1. CLI flag validation (exit 2):
    for bad_args in [
        vec!["prove"],
        vec!["prove", "--unwind=0", "corpus/verified_escrow.ts"],
        vec!["prove", "--timeout=10", "corpus/verified_escrow.ts"],
        vec!["prove", "--cert=", "corpus/verified_escrow.ts"],
        vec!["prove", "--bogus", "corpus/verified_escrow.ts"],
        vec![
            "prove",
            "corpus/verified_escrow.ts",
            "corpus/guarded_ledger.ts",
        ],
    ] {
        let res = Command::new(tts_bin()).args(&bad_args).output().unwrap();
        assert_eq!(res.status.code(), Some(2), "args: {bad_args:?}");
    }

    // 2. `init_invariant` falsification (`start` violates `invariant`):
    let bad_init = dir.path().join("bad_init.ts");
    fs::write(
        &bad_init,
        r#"
        export const start: { count: number } = { count: -5 };
        export function invariant(s: { count: number }): boolean {
          return s.count >= 0;
        }
        export function handle(s: { count: number }, m: number): [{ count: number }, number] {
          return [s, m];
        }
        "#,
    )
    .unwrap();
    let bi_out = Command::new(tts_bin())
        .args(["prove", bad_init.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(bi_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&bi_out.stderr).contains("FALSIFIED obligation init_invariant")
    );

    // 3. State persistence taint leak + box/peer/stop/timer manifest crossings + rich opcodes:
    let state_leak = dir.path().join("state_leak.ts");
    fs::write(
        &state_leak,
        r#"
        type Secret = string & { readonly __label?: "secret" };
        type State = { auditLog: string };
        export const start: State = { auditLog: "init" };
        export function handle(state: State, msg: { sec: Secret }): [State, number] {
          state.auditLog = msg.sec;
          return [state, 1];
        }
        "#,
    )
    .unwrap();
    let sl_out = Command::new(tts_bin())
        .args(["prove", state_leak.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(sl_out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&sl_out.stderr).contains("sink state.auditLog"),
        "stderr: {}",
        String::from_utf8_lossy(&sl_out.stderr)
    );

    // 4. Rich opcode + Map + Array + Tuple + String builtins + Box/Peer/Pool manifest proof:
    let rich_worker = dir.path().join("rich_worker.ts");
    fs::write(
        &rich_worker,
        r#"
        type TenantData = string & { readonly __label?: "tenant_a" };
        type State = { hits: number; tag: string | null };
        type In =
          | { from: "caller"; msg: { mode: "box" | "peer" | "timer" | "local"; payload: TenantData; pair: [number, boolean]; items: number[] } }
          | { from: "box"; tag: number; ok: string }
          | { from: "box"; tag: number; error: string }
          | { from: "timer"; tag: number };

        function digest(x: TenantData, n: number): string {
          const m = new Map<string, number>([["seed", 2]]);
          m.set("k", n);
          const hasK = m.has("k");
          const got = m.get("k") ?? 0;
          m.delete("missing");
          const arr: [number, number] = [1, 2];
          arr[0] = -arr[0] + (got * 2) / 2 + (7 % 3);
          arr.push(3);
          arr.pop();
          const sub = x.slice(0, 2);
          const ok = x.startsWith("a") || x.endsWith("z") || x.indexOf("b") >= 0 || x.charCodeAt(0) >= 0;
          if (hasK && ok && m.size >= 0 && sub.length >= 0) {
            return "clean:" + arr.length;
          }
          return "clean:0";
        }

        export const start: State = { hits: 0, tag: null };

        export function invariant(s: State): boolean {
          return s.hits >= 0 && s.hits <= 100000;
        }

        export function handle(state: State, msg: In) {
          if (state.hits + 1 <= 100000) {
            state.hits += 1;
          }
          if (msg.from === "caller") {
            switch (msg.msg.mode) {
              case "box":
                return [state, { ask: { box: "enclave", fn: "seal", args: [msg.msg.payload], tag: 1 } }];
              case "peer":
                return [state, { peer: { to: "sink:p1", msg: msg.msg.payload } }];
              case "timer":
                return [state, { timer: { afterMs: 5, tag: 2 } }];
              default: {
                let bounded = 0;
                if (msg.msg.items.length >= 2) {
                  bounded = (msg.msg.items[0] ?? 0) + msg.msg.pair[0];
                }
                const summary = digest(msg.msg.payload, bounded);
                state.tag = summary;
                return [state, { reply: summary }];
              }
            }
          }
          return [state, { stop: "done" }];
        }
        "#,
    )
    .unwrap();

    let sink_pool = dir.path().join("sink_pool.ts");
    fs::write(
        &sink_pool,
        r#"
        type TenantData = string & { readonly __label?: "tenant_a" };
        export const start: { count: number } = { count: 0 };
        export function handle(s: { count: number }, m: { from: "peer"; fromName: string; msg: TenantData }) {
          if (s.count + 1 <= 100000) {
            s.count += 1;
          }
          return [s, { reply: s.count }];
        }
        "#,
    )
    .unwrap();

    let rich_manifest = dir.path().join("rich_manifest.json");
    fs::write(
        &rich_manifest,
        r#"{
          "processes": [
            {
              "name": "worker",
              "program": "rich_worker.ts",
              "boxes": ["enclave"],
              "peers": ["sink:*"],
              "timer": true,
              "allowLabels": ["tenant_a"]
            }
          ],
          "pools": [
            {
              "name": "sink",
              "program": "sink_pool.ts",
              "cap": 65536,
              "allowLabels": ["tenant_a"]
            }
          ],
          "boxes": [
            {
              "name": "enclave",
              "folder": "boxes/enclave",
              "lockfile": "1111111111111111111111111111111111111111111111111111111111111111",
              "allowLabels": ["tenant_a"],
              "grant": { "read": [], "write": [], "env": [], "net": false }
            }
          ]
        }"#,
    )
    .unwrap();

    let rm_out = Command::new(tts_bin())
        .args(["prove", "--unwind=6", rich_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        rm_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rm_out.stderr)
    );
}

#[test]
fn prove_exercises_maps_symbolic_arrays_floats_unicode_and_dynamic_sinks() {
    let dir = TempDir::new();

    // 1. Invalid TTS_Z3 env var fails cleanly (exit 2):
    let bad_z3 = Command::new(tts_bin())
        .env("TTS_Z3", "/nonexistent/z3")
        .args(["prove", "corpus/verified_escrow.ts"])
        .output()
        .unwrap();
    assert_eq!(bad_z3.status.code(), Some(2));

    // 2. Scalar state taint leak (`export const start: string`):
    let scalar_leak = dir.path().join("scalar_leak.ts");
    fs::write(
        &scalar_leak,
        r#"
        type Secret = string & { readonly __label?: "secret" };
        export const start: string = "init";
        export function handle(_state: string, msg: Secret): [string, number] {
          return [msg, 0];
        }
        "#,
    )
    .unwrap();
    let sl = Command::new(tts_bin())
        .args(["prove", scalar_leak.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(sl.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&sl.stderr).contains("sink state"));

    // 3. Rich start Image (`Map`, `Array`, floats, Unicode/quote strings, optional state, for..of, symbolic array set_index):
    let deep_ops = dir.path().join("deep_ops.ts");
    fs::write(
        &deep_ops,
        r#"
        type State = {
          bag: Map<string, number>;
          hist: number[];
          pair: [number, boolean];
          mode: "on" | "off" | null;
          note?: string;
        };
        type Msg =
          | { op: "arr"; xs: number[]; s: string; flag: boolean }
          | { op: "str"; a: string; b: string; k: -1 | 0.25 };

        export const start: State = {
          bag: new Map<string, number>([["a", 1.25], ["b", -2.5]]),
          hist: [10, 20],
          pair: [0.5, true],
          mode: "on",
        };

        export function invariant(s: State): boolean {
          return s.hist.length >= 0 && s.pair[0] === s.pair[0];
        }

        export function handle(state: State, msg: Msg): [State, string] {
          const localMap = new Map<string, number>();
          localMap.set("x", 1);
          localMap.set("y", 2);
          let sum = 0;
          for (const entry of localMap) {
            sum += entry[1];
          }
          if (msg.op === "arr") {
            if (state.hist.length >= 1) {
              state.hist[0] = sum + 0.125;
            } else {
              state.hist[0] = 1;
            }
            state.hist.push(sum);
            const sliceArr = msg.xs.slice(0, 1);
            const idxArr = msg.xs.indexOf(5, 0);
            const sw = msg.s.startsWith("hi", 0) && msg.s.endsWith("!", 2) && msg.s.indexOf("i", 0) >= -1;
            const prefix = sum + ":\"café\"\n" + (sw ? "1" : "0") + sliceArr.length + idxArr;
            state.mode = msg.flag ? "off" : null;
            return [state, prefix];
          }
          const ord = (msg.a < msg.b || msg.a <= msg.b || msg.a > msg.b || msg.a >= msg.b) ? "cmp" : "eq";
          const objWithSize = { size: 3, length: 4 };
          return [state, ord + objWithSize.size + objWithSize.length + msg.k];
        }
        "#,
    )
    .unwrap();
    let do_out = Command::new(tts_bin())
        .args(["prove", "--unwind=6", deep_ops.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        do_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&do_out.stderr)
    );

    // 4. Counterexample materializing tuple, array, boolean, optional, fractional & +Infinity (`1e400`):
    let inf_bug = dir.path().join("inf_bug.ts");
    fs::write(
        &inf_bug,
        r#"
        type State = { ok: boolean; tup: [number, string]; opt?: number };
        type Msg = { xs: number[]; x: number; tag?: string };
        export const start: State = { ok: true, tup: [1, "a"] };
        export function invariant(s: State): boolean {
          return s.tup[0] <= 1000;
        }
        export function handle(s: State, m: Msg): [State, number] {
          if (m.xs.length === 2 && m.x > 1e308) {
            s.tup = [m.x, m.tag ?? "none"];
          } else if (m.x === 0.5) {
            s.tup = [2000.5, "frac"];
          }
          return [s, s.tup[0]];
        }
        "#,
    )
    .unwrap();
    let ib_out = Command::new(tts_bin())
        .args(["prove", inf_bug.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(ib_out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&ib_out.stderr);
    assert!(stderr.contains("FALSIFIED"), "{stderr}");

    // 5. Dynamic box/http/peer targets exercising `intersect_labels` in `taint.rs`:
    let dyn_actor = dir.path().join("dyn_actor.ts");
    fs::write(
        &dyn_actor,
        r#"
        type Lbl = string & { readonly __label?: "l1" };
        export const start: number = 0;
        export function handle(s: number, m: { from: "caller"; msg: { pick: boolean; v: Lbl } }) {
          const b = m.msg.pick ? "b1" : "b2";
          const h = m.msg.pick ? "h1" : "h2";
          const p = m.msg.pick ? "sink:1" : "sink:2";
          if (s === 0) {
            return [s, { ask: { box: b, fn: "f", args: [m.msg.v], tag: 1 } }];
          }
          if (s === 1) {
            return [s, { http: { origin: h, method: "POST", path: "/", body: m.msg.v, tag: 2 } }];
          }
          return [s, { peer: { to: p, msg: m.msg.v } }];
        }
        "#,
    )
    .unwrap();
    let dyn_sink = dir.path().join("dyn_sink.ts");
    fs::write(
        &dyn_sink,
        r#"
        export const start: number = 0;
        export function handle(s: number, _m: { from: "peer"; fromName: string; msg: string }) {
          return [s, { reply: 0 }];
        }
        "#,
    )
    .unwrap();
    let dyn_manifest = dir.path().join("dyn_manifest.json");
    fs::write(
        &dyn_manifest,
        r#"{
          "processes": [
            { "name": "dyn", "program": "dyn_actor.ts", "boxes": ["b1", "b2"], "http": ["h1", "h2"], "peers": ["sink:*"], "allowLabels": ["l1"] }
          ],
          "pools": [
            { "name": "sink", "program": "dyn_sink.ts" }
          ],
          "boxes": [
            { "name": "b1", "folder": "boxes/b1", "lockfile": "0000000000000000000000000000000000000000000000000000000000000000", "allowLabels": ["l1"] },
            { "name": "b2", "folder": "boxes/b2", "lockfile": "0000000000000000000000000000000000000000000000000000000000000000" }
          ],
          "http": [
            { "name": "h1", "origin": "https://h1.example.com", "allowLabels": ["l1"] },
            { "name": "h2", "origin": "https://h2.example.com" }
          ]
        }"#,
    )
    .unwrap();
    let dm_out = Command::new(tts_bin())
        .args(["prove", dyn_manifest.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(dm_out.status.code(), Some(1));
    let dm_err = String::from_utf8_lossy(&dm_out.stderr);
    assert!(dm_err.contains("box:*") && dm_err.contains("http:*") && dm_err.contains("peer:*"));
}
