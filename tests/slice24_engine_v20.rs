//! Integration tests for `v0.24.0` PR 24.1 (Slice 24 — Engine Contract v20):
//! `Caps.kv` and `Caps.crypto` typechecking, CPS lowering, line-protocol execution,
//! compile-time refusals, `__label` crossing taint (async & sync, standalone & manifest),
//! `tts sim` continuation envelopes, `tts prove --cert --sarif --cache` (`tts-prove-cache-v12`),
//! and manifest `kv[]`/`crypto[]` parsing.

mod common;

use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::Session;
use tts::compiler::compile;
use tts_kernel::names::Names;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s24-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts"))
}

fn run_tts(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(tts_bin())
        .args(args)
        .env_remove("TTS_PROVE_CACHE")
        .output()
        .expect("spawn tts");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn compile_err(src: &str) -> String {
    match compile(src, &mut Names::default()) {
        Ok(_) => panic!("expected compile refusal for:\n{src}"),
        Err(msg) => msg.message,
    }
}

const KV_CRYPTO_ACTOR: &str = r#"
type KvAns =
  | { readonly ok: { readonly value?: string | null; readonly existed?: boolean; readonly keys?: string[] } }
  | { readonly error: string };

type CryptoAns =
  | { readonly ok: { readonly hex?: string; readonly base64?: string; readonly valid?: boolean } }
  | { readonly error: string };

interface Caps {
  kv(req:
    | { readonly store: string; readonly op: "get"; readonly key: string }
    | { readonly store: string; readonly op: "put"; readonly key: string; readonly value: string }
    | { readonly store: string; readonly op: "delete"; readonly key: string }
    | { readonly store: string; readonly op: "list"; readonly prefix?: string; readonly limit?: number }
  ): Promise<KvAns>;
  crypto(req:
    | { readonly op: "sha256"; readonly data: string }
    | { readonly op: "ctEqual"; readonly a: string; readonly b: string }
    | { readonly op: "hmacSign"; readonly key: string; readonly data: string }
    | { readonly op: "hmacVerify"; readonly key: string; readonly data: string; readonly signature: string; readonly encoding?: "hex" | "base64" }
  ): Promise<CryptoAns>;
}

export interface State { readonly count: number; }
export const start: State = { count: 0 };

export function invariant(s: State): boolean {
  return Number.isInteger(s.count) && s.count >= 0;
}

export type Msg = { readonly from: "caller"; readonly msg: { readonly k: string; readonly v: string } };

export async function handle(state: State, env: Msg, caps: Caps): Promise<[State, { readonly reply: unknown }]> {
  const hashed = await caps.crypto({ op: "sha256", data: env.msg.v });
  if ("error" in hashed) {
    return [state, { reply: { err: hashed.error } }];
  }
  const digest = hashed.ok.hex ?? "";
  const stored = await caps.kv({ store: "main", op: "put", key: env.msg.k, value: digest });
  if ("error" in stored) {
    return [state, { reply: { err: stored.error } }];
  }
  return [{ count: state.count + 1 }, { reply: { digest, existed: stored.ok.existed === true } }];
}
"#;

#[test]
fn caps_kv_and_crypto_check_cps_execution_and_error_envelopes() {
    let tmp = TempDir::new("cps");
    let actor = tmp.0.join("kv_crypto.ts");
    fs::write(&actor, KV_CRYPTO_ACTOR).unwrap();

    // 1. tts check --json passes
    let (code, stdout, stderr) = run_tts(&["check", "--json", actor.to_str().unwrap()]);
    assert_eq!(code, 0, "tts check failed: {stdout} {stderr}");
    assert!(stdout.contains(r#""ok":true"#), "stdout: {stdout}");

    // 2. Multi-step CPS line protocol execution + error envelope + tag counter reset
    let mut sess = Session::start(&[], &[&actor]);
    assert_eq!(
        sess.ask(r#"{"id":1,"op":"spawn","kind":"kv_crypto","name":"a"}"#),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        sess.ask(
            r#"{"id":2,"op":"send","to":"a","msg":{"from":"caller","msg":{"k":"k1","v":"abc"}}}"#
        ),
        r#"{"id":2,"reply":{"crypto":{"op":"sha256","data":"abc","tag":"__k1"}}}"#
    );
    assert_eq!(
        sess.ask(r#"{"id":3,"op":"send","to":"a","msg":{"from":"crypto","tag":"__k1","ok":{"hex":"ba78","base64":"ung="}}}"#),
        r#"{"id":3,"reply":{"kv":{"store":"main","op":"put","key":"k1","value":"ba78","tag":"__k2"}}}"#
    );
    assert_eq!(
        sess.ask(r#"{"id":4,"op":"send","to":"a","msg":{"from":"kv","tag":"__k2","ok":{"existed":false}}}"#),
        r#"{"id":4,"reply":{"reply":{"digest":"ba78","existed":false}}}"#
    );
    // Idle snapshot is unwrapped State
    assert_eq!(
        sess.ask(r#"{"id":5,"op":"snapshot","name":"a"}"#),
        r#"{"id":5,"state":{"count":1}}"#
    );
    // Next workflow resets tag counter to "__k1" and handles kv error envelope
    assert_eq!(
        sess.ask(
            r#"{"id":6,"op":"send","to":"a","msg":{"from":"caller","msg":{"k":"k2","v":"xyz"}}}"#
        ),
        r#"{"id":6,"reply":{"crypto":{"op":"sha256","data":"xyz","tag":"__k1"}}}"#
    );
    assert_eq!(
        sess.ask(
            r#"{"id":7,"op":"send","to":"a","msg":{"from":"crypto","tag":"__k1","error":"denied"}}"#
        ),
        r#"{"id":7,"reply":{"reply":{"err":"denied"}}}"#
    );
    // Bad envelope (unknown field on from:"kv") is rejected as bad_message
    assert_eq!(
        sess.ask(r#"{"id":8,"op":"send","to":"a","msg":{"from":"kv","tag":"__k1","ok":{"value":"x"},"extra":1}}"#),
        r#"{"id":8,"error":"bad_message","at":[]}"#
    );
}

#[test]
fn caps_kv_and_crypto_compile_time_refusals() {
    // Unknown field in Caps.kv req
    let err = compile_err(
        r#"
        interface Caps {
          kv(req: { readonly store: string; readonly op: "get"; readonly bogus: string }): Promise<{ readonly ok: { readonly value: string | null } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller"; msg: string }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.kv({ store: "x", op: "get", bogus: m.msg });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(err.contains("bogus"), "unexpected err: {err}");

    // Missing required store in Caps.kv req
    let err = compile_err(
        r#"
        interface Caps {
          kv(req: { readonly op: "get"; readonly key: string }): Promise<{ readonly ok: { readonly value: string | null } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.kv({ op: "get", key: "a" });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(err.contains("store"), "unexpected err: {err}");

    // Missing required op in Caps.kv req
    let err = compile_err(
        r#"
        interface Caps {
          kv(req: { readonly store: string; readonly key: string }): Promise<{ readonly ok: { readonly value: string | null } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.kv({ store: "s", key: "a" });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(err.contains("op"), "unexpected err: {err}");

    // Unknown field in Caps.crypto req
    let err = compile_err(
        r#"
        interface Caps {
          crypto(req: { readonly op: "sha256"; readonly data: string; readonly salt: string }): Promise<{ readonly ok: { readonly hex: string } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.crypto({ op: "sha256", data: "x", salt: "y" });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(err.contains("salt"), "unexpected err: {err}");

    // Missing required op in Caps.crypto req
    let err = compile_err(
        r#"
        interface Caps {
          crypto(req: { readonly data: string }): Promise<{ readonly ok: { readonly hex: string } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.crypto({ data: "x" });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(err.contains("op"), "unexpected err: {err}");

    // Wrong arity on Caps.kv / Caps.crypto
    let err = compile_err(
        r#"
        interface Caps {
          kv(store: string, key: string): Promise<{ readonly ok: { readonly value: string | null } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.kv("a", "b");
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(
        err.contains("Caps.kv must take (req)"),
        "unexpected err: {err}"
    );

    // Undeclared caps.crypto call
    let err = compile_err(
        r#"
        interface Caps {
          kv(req: { readonly store: string; readonly op: "get"; readonly key: string }): Promise<{ readonly ok: { readonly value: string | null } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.crypto({ op: "sha256", data: "x" });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(
        err.contains("not declared in Caps"),
        "unexpected err: {err}"
    );

    // Invalid error key (code is only for ask, not kv/crypto)
    let err = compile_err(
        r#"
        interface Caps {
          crypto(req: { readonly op: "sha256"; readonly data: string }): Promise<{ readonly ok: { readonly hex: string } } | { readonly error: string; readonly code: string }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller" }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.crypto({ op: "sha256", data: "x" });
          return [s, { reply: r }];
        }
        "#,
    );
    assert!(err.contains("invalid key code"), "unexpected err: {err}");

    // CLI tts run exits 2 on unknown Caps.kv field
    let tmp = TempDir::new("refuse-cli");
    let bad = tmp.0.join("bad_kv.ts");
    fs::write(
        &bad,
        r#"
        interface Caps {
          kv(req: { readonly store: string; readonly op: "get"; readonly bogus: string }): Promise<{ readonly ok: { readonly value: string | null } }>;
        }
        export const start = { n: 0 };
        export async function handle(s: { n: number }, m: { from: "caller"; msg: string }, caps: Caps): Promise<[{ n: number }, { reply: unknown }]> {
          const r = await caps.kv({ store: "x", op: "get", bogus: m.msg });
          return [s, { reply: r }];
        }
        "#,
    )
    .unwrap();
    let (code, _, _) = run_tts(&["run", bad.to_str().unwrap()]);
    assert_eq!(code, 2, "expected exit 2 on unknown Caps.kv field");
}

#[test]
fn crossing_taint_enforces_kv_and_crypto_allow_labels() {
    let tmp = TempDir::new("taint");
    let actor = tmp.0.join("tainted_kv_crypto.ts");
    fs::write(
        &actor,
        r#"
        type TenantStr = string & { readonly __label?: "tenant" };
        type KvAns = { readonly ok: { readonly existed?: boolean } } | { readonly error: string };
        type CryptoAns = { readonly ok: { readonly hex?: string } } | { readonly error: string };

        interface Caps {
          kv(req: { readonly store: string; readonly op: "put"; readonly key: string; readonly value: string }): Promise<KvAns>;
          crypto(req: { readonly op: "hmacSign"; readonly key: string; readonly data: string }): Promise<CryptoAns>;
        }

        export interface State { readonly n: number; }
        export const start: State = { n: 0 };
        export function invariant(s: State): boolean { return Number.isInteger(s.n) && s.n >= 0; }

        export type Msg = { readonly from: "caller"; readonly secret: TenantStr };

        export async function handle(s: State, m: Msg, caps: Caps): Promise<[State, { readonly reply: unknown }]> {
          const sig = await caps.crypto({ op: "hmacSign", key: "jwt", data: m.secret });
          if ("error" in sig) {
            return [s, { reply: { err: sig.error } }];
          }
          const kv = await caps.kv({ store: "sessions", op: "put", key: "k", value: m.secret });
          if ("error" in kv) {
            return [s, { reply: { err: kv.error } }];
          }
          return [{ n: s.n + 1 }, { reply: { ok: true } }];
        }
        "#,
    )
    .unwrap();

    // 1. Standalone mode refuses unstripped __label into caps.kv / caps.crypto
    let (code, stdout, _stderr) = run_tts(&["prove", "--json", actor.to_str().unwrap()]);
    assert_eq!(code, 1, "expected standalone TAINT_REFUSED: {stdout}");
    assert!(stdout.contains("TAINT_REFUSED"), "stdout: {stdout}");

    // 2. Manifest granting allowLabels:["tenant"] to both kv:sessions and crypto:jwt passes!
    let ok_manifest = tmp.0.join("ok_manifest.json");
    fs::write(
        &ok_manifest,
        r#"{
          "kv": [{ "name": "sessions", "maxKeys": 100, "allowLabels": ["tenant"] }],
          "crypto": [{ "name": "jwt", "alg": "hmac-sha256", "env": "JWT_SECRET", "prevEnv": "JWT_PREV", "allowLabels": ["tenant"] }],
          "processes": [{ "name": "svc", "program": "tainted_kv_crypto.ts", "kv": ["sessions"], "crypto": ["jwt"] }],
          "pools": [{ "name": "workers", "program": "tainted_kv_crypto.ts", "kv": ["sessions"], "crypto": ["jwt"] }],
          "boxes": []
        }"#,
    )
    .unwrap();
    let cert_path = tmp.0.join("cert.md");
    let cache_dir = tmp.0.join("cache");
    let (code, stdout, stderr) = run_tts(&[
        "prove",
        &format!("--cert={}", cert_path.display()),
        &format!("--cache={}", cache_dir.display()),
        "--json",
        ok_manifest.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "manifest prove failed: {stdout} {stderr}");
    assert!(stdout.contains(r#""ok":true"#), "stdout: {stdout}");
    assert!(stdout.contains(r#""cached":0"#), "stdout: {stdout}");

    // Verify certificate includes KV and Crypto columns and grants
    let cert = fs::read_to_string(&cert_path).unwrap();
    assert!(
        cert.contains("| Actor | Kind | Boxes | HTTP Origins | Peers | KV | Crypto | Timer | Allowed / Reply Labels |"),
        "cert missing KV/Crypto matrix header:\n{cert}"
    );
    assert!(
        cert.contains("| `svc` | `tainted_kv_crypto` | `none` | `none` | `none` | `sessions` | `jwt` | `false` |"),
        "cert missing svc kv/crypto grants:\n{cert}"
    );
    assert!(
        cert.contains("| `workers:* (pool)` | `tainted_kv_crypto` | `none` | `none` | `none` | `sessions` | `jwt` | `false` |"),
        "cert missing pool kv/crypto grants:\n{cert}"
    );

    // Verify cache format v10 written and warm run hits cache
    let cache_files: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .filter_map(Result::ok)
        .collect();
    assert!(!cache_files.is_empty(), "expected cache files");
    let cache_raw = fs::read_to_string(cache_files[0].path()).unwrap();
    assert!(
        cache_raw.contains(r#""format":"tts-prove-cache-v12""#),
        "expected tts-prove-cache-v12: {cache_raw}"
    );
    let (code2, stdout2, stderr2) = run_tts(&[
        "prove",
        &format!("--cache={}", cache_dir.display()),
        "--json",
        ok_manifest.to_str().unwrap(),
    ]);
    assert_eq!(code2, 0, "warm prove failed: {stdout2} {stderr2}");
    assert!(
        stdout2.contains(r#""cached":2"#),
        "expected 2 cache hits: {stdout2}"
    );

    // Mutating crypto prevEnv invalidates cache key
    let rot_manifest = tmp.0.join("rot_manifest.json");
    fs::write(
        &rot_manifest,
        r#"{
          "kv": [{ "name": "sessions", "maxKeys": 100, "allowLabels": ["tenant"] }],
          "crypto": [{ "name": "jwt", "alg": "hmac-sha256", "env": "JWT_SECRET", "prevEnv": "JWT_PREV_2", "allowLabels": ["tenant"] }],
          "processes": [{ "name": "svc", "program": "tainted_kv_crypto.ts", "kv": ["sessions"], "crypto": ["jwt"] }],
          "boxes": []
        }"#,
    )
    .unwrap();
    let (code3, stdout3, stderr3) = run_tts(&[
        "prove",
        &format!("--cache={}", cache_dir.display()),
        "--json",
        rot_manifest.to_str().unwrap(),
    ]);
    assert_eq!(code3, 0, "rotated prove failed: {stdout3} {stderr3}");
    assert!(
        stdout3.contains(r#""cached":0"#),
        "expected cache miss after crypto prevEnv change: {stdout3}"
    );

    // 3. Manifest omitting allowLabels on kv:sessions refuses with SARIF referencing kv:sessions
    let deny_kv = tmp.0.join("deny_kv.json");
    fs::write(
        &deny_kv,
        r#"{
          "kv": [{ "name": "sessions" }],
          "crypto": [{ "name": "jwt", "alg": "hmac-sha256", "env": "JWT_SECRET", "allowLabels": ["tenant"] }],
          "processes": [{ "name": "svc", "program": "tainted_kv_crypto.ts", "kv": ["sessions"], "crypto": ["jwt"] }],
          "boxes": []
        }"#,
    )
    .unwrap();
    let sarif_path = tmp.0.join("deny.sarif");
    let (dcode, dstdout, _dstderr) = run_tts(&[
        "prove",
        &format!("--sarif={}", sarif_path.display()),
        "--json",
        deny_kv.to_str().unwrap(),
    ]);
    assert_eq!(
        dcode, 1,
        "expected TAINT_REFUSED for kv:sessions: {dstdout}"
    );
    assert!(dstdout.contains("TAINT_REFUSED"), "dstdout: {dstdout}");
    let sarif = fs::read_to_string(&sarif_path).unwrap();
    assert!(
        sarif.contains("kv:sessions"),
        "sarif missing kv:sessions:\n{sarif}"
    );

    // 4. Sync object-effect `{ kv: ... }` and `{ crypto: ... }` taint enforcement
    let sync_actor = tmp.0.join("sync_taint.ts");
    fs::write(
        &sync_actor,
        r#"
        type Secret = string & { readonly __label?: "pii" };
        export const start: number = 0;
        export type Msg = { readonly op: "k" | "c"; readonly v: Secret };
        export function handle(s: number, m: Msg): [number, unknown] {
          if (m.op === "k") {
            return [s + 1, { kv: { store: "s1", op: "put", key: "k", value: m.v, tag: "t1" } }];
          }
          return [s + 1, { crypto: { op: "hmacSign", key: "k1", data: m.v, tag: "t2" } }];
        }
        "#,
    )
    .unwrap();
    let sync_deny = tmp.0.join("sync_deny.json");
    fs::write(
        &sync_deny,
        r#"{
          "kv": [{ "name": "s1" }],
          "crypto": [{ "name": "k1", "alg": "hmac-sha256", "env": "E1" }],
          "processes": [{ "name": "sync_p", "program": "sync_taint.ts", "kv": ["s1"], "crypto": ["k1"] }],
          "boxes": []
        }"#,
    )
    .unwrap();
    let sync_sarif = tmp.0.join("sync.sarif");
    let (scode, sstdout, _sstderr) = run_tts(&[
        "prove",
        &format!("--sarif={}", sync_sarif.display()),
        "--json",
        sync_deny.to_str().unwrap(),
    ]);
    assert_eq!(scode, 1, "expected sync TAINT_REFUSED: {sstdout}");
    let s_sarif = fs::read_to_string(&sync_sarif).unwrap();
    assert!(s_sarif.contains("kv:s1"), "missing kv:s1:\n{s_sarif}");
    assert!(
        s_sarif.contains("crypto:k1"),
        "missing crypto:k1:\n{s_sarif}"
    );
}

#[test]
fn sim_and_prove_handle_kv_and_crypto_continuations_and_manifest_validation() {
    let tmp = TempDir::new("sim");
    let actor = tmp.0.join("kv_crypto.ts");
    fs::write(&actor, KV_CRYPTO_ACTOR).unwrap();

    // 1. Standalone tts sim drives Caps.kv + Caps.crypto continuations cleanly
    let (code, stdout, stderr) =
        run_tts(&["sim", "--seeds=1..5", "--steps=10", actor.to_str().unwrap()]);
    assert_eq!(code, 0, "standalone sim failed: {stdout} {stderr}");

    // 2. Standalone tts prove --cert passes on Caps.kv + Caps.crypto
    let cert = tmp.0.join("standalone-cert.md");
    let (pcode, pstdout, pstderr) = run_tts(&[
        "prove",
        &format!("--cert={}", cert.display()),
        actor.to_str().unwrap(),
    ]);
    assert_eq!(pcode, 0, "standalone prove failed: {pstdout} {pstderr}");
    assert!(cert.exists(), "certificate not written");

    // 3. Manifest tts sim (async + sync fallback continuation envelopes)
    let sync_actor = tmp.0.join("sync_kv_crypto.ts");
    fs::write(
        &sync_actor,
        r#"
        export const start: number = 0;
        export function invariant(s: number): boolean { return Number.isInteger(s) && s >= 0; }
        export type Msg =
          | { readonly from: "caller"; readonly kind: "kv" | "crypto" }
          | { readonly from: "kv"; readonly tag: string; readonly ok?: { readonly value: string | null }; readonly error?: string }
          | { readonly from: "crypto"; readonly tag: string; readonly ok?: { readonly valid: boolean }; readonly error?: string };
        export function handle(s: number, m: Msg): [number, unknown] {
          if (m.from === "caller") {
            if (m.kind === "kv") {
              return [s + 1, { kv: { store: "main", op: "get", key: "k", tag: "t1" } }];
            }
            return [s + 1, { crypto: { op: "ctEqual", a: "x", b: "x", tag: "t2" } }];
          }
          return [s + 1, { reply: { done: true } }];
        }
        "#,
    )
    .unwrap();
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
          "kv": [{ "name": "main", "maxKeys": 100 }],
          "crypto": [{ "name": "jwt", "alg": "hmac-sha256", "env": "JWT_SECRET" }],
          "processes": [
            { "name": "async_p", "program": "kv_crypto.ts", "kv": ["main"], "crypto": ["jwt"] },
            { "name": "sync_p", "program": "sync_kv_crypto.ts", "kv": ["main"] }
          ],
          "pools": [
            { "name": "kv_pool", "program": "kv_crypto.ts", "kv": ["main"] }
          ],
          "boxes": []
        }"#,
    )
    .unwrap();
    let (mcode, mstdout, mstderr) = run_tts(&[
        "sim",
        "--seeds=1..5",
        "--steps=12",
        manifest.to_str().unwrap(),
    ]);
    assert_eq!(mcode, 0, "manifest sim failed: {mstdout} {mstderr}");

    // 4. Invalid manifest referencing undeclared kv store is refused (exit 2)
    let bad_manifest = tmp.0.join("bad_manifest.json");
    fs::write(
        &bad_manifest,
        r#"{
          "kv": [{ "name": "main" }],
          "processes": [{ "name": "p", "program": "kv_crypto.ts", "kv": ["missing_store"] }],
          "boxes": []
        }"#,
    )
    .unwrap();
    let (bcode, _, bstderr) = run_tts(&[
        "sim",
        "--seeds=1..1",
        "--steps=1",
        bad_manifest.to_str().unwrap(),
    ]);
    assert_eq!(bcode, 2, "expected exit 2 for unknown kv store: {bstderr}");
    assert!(bstderr.contains("missing_store"), "bstderr: {bstderr}");
}
