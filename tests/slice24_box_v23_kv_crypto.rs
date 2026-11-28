//! Integration tests for Slice 24 (PR 24.2) — Box Contract v23:
//! - Manifest `kv[]`, `crypto[]`, per-process/pool `kv`/`crypto` allowlists, and `tts-box doctor`
//!   validation with zero secret leakage.
//! - Durable SQLite WAL `wal_kv` CRUD (`get`/`put`/`delete`/`list`), quotas (`maxKeys`,
//!   `maxValueBytes`, `maxTotalBytes`), error codes, `SIGKILL` persistence across restart,
//!   `wal backup`, `wal verify --json`, `wal compact`, `replay`, and in-memory fallback without `--db`.
//! - Edge-isolated `crypto` (`sha256`, `ctEqual`, `hmacSign`, `hmacVerify` hex/base64 + `prevEnv`
//!   rotation + `denied`), process env scrubbing from `tts run` and Node box children, and
//!   26-family Prometheus `/metrics` (`tts_box_kv_ops_total`, `tts_box_kv_bytes`,
//!   `tts_box_crypto_ops_total`).
//! - Boxed Node app persisting session state through a strict `kv`+`crypto` actor gatekeeper
//!   with zero box filesystem grants and zero secret env visibility.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tts_kernel::crypto::{encode_base64, hmac_sha256, sha256_hex, sha256_pair};

const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const EXPECTED_26_METRICS: [(&str, &str); 26] = [
    ("tts_box_http_requests_total", "counter"),
    ("tts_box_http_auth_failures_total", "counter"),
    ("tts_box_http_ip_denied_total", "counter"),
    ("tts_box_http_rate_limited_total", "counter"),
    ("tts_box_http_request_duration_seconds", "histogram"),
    ("tts_box_http_outbound_requests_total", "counter"),
    ("tts_box_http_outbound_errors_total", "counter"),
    ("tts_box_http_outbound_pool_reuses_total", "counter"),
    ("tts_box_http_outbound_retries_total", "counter"),
    ("tts_box_http_outbound_circuit_open_total", "counter"),
    ("tts_box_http_outbound_circuits_open", "gauge"),
    ("tts_box_mcp_calls_total", "counter"),
    ("tts_box_schedule_ticks_total", "counter"),
    ("tts_box_kv_ops_total", "counter"),
    ("tts_box_kv_bytes", "gauge"),
    ("tts_box_crypto_ops_total", "counter"),
    ("tts_box_actors_live", "gauge"),
    ("tts_box_actors_ended", "gauge"),
    ("tts_box_box_restarts_total", "counter"),
    ("tts_box_pending_workflows", "gauge"),
    ("tts_box_wal_turns", "gauge"),
    ("tts_box_wal_snapshots", "gauge"),
    ("tts_box_wal_bytes", "gauge"),
    ("tts_box_wal_compactions_total", "counter"),
    ("tts_box_reloads_total", "counter"),
    ("tts_box_reload_failures_total", "counter"),
];

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s24-v23-{tag}-{}-{id}", std::process::id()));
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

struct ChildGuard(Option<Child>);

impl ChildGuard {
    fn new(child: Child) -> Self {
        Self(Some(child))
    }

    #[cfg(target_os = "linux")]
    fn pid(&self) -> u32 {
        self.0.as_ref().expect("active child").id()
    }

    fn finish_sigterm(mut self) -> (Option<i32>, String, String) {
        let child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live child process; `SIGTERM` initiates graceful shutdown.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let out = child.wait_with_output().expect("wait child");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stdout).to_string(),
            String::from_utf8_lossy(&out.stderr).to_string(),
        )
    }

    fn kill_sigkill(mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

struct HttpResp {
    status: u16,
    body: String,
}

fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> HttpResp {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(8)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let wire = match body {
        Some(b) => format!(
            "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ),
        None => format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n"),
    };
    stream.write_all(wire.as_bytes()).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("HTTP header separator");
    let head = std::str::from_utf8(&raw[..split]).unwrap();
    let status: u16 = head
        .split("\r\n")
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    let body = String::from_utf8_lossy(&raw[split + 4..]).to_string();
    HttpResp { status, body }
}

fn post_json(addr: SocketAddr, body: &str) -> HttpResp {
    http_req(addr, "POST", "/", Some(body))
}

fn wait_listen_file(path: &Path) -> HashMap<String, SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && let Some(inner) = raw
                .trim()
                .strip_prefix('{')
                .and_then(|s| s.strip_suffix('}'))
            && !inner.is_empty()
        {
            let mut out = HashMap::new();
            for pair in inner.split(',').filter(|s| !s.is_empty()) {
                let (k, v) = pair.split_once(':').unwrap();
                let name = k.trim().trim_matches('"').to_string();
                let addr: SocketAddr = v.trim().trim_matches('"').parse().unwrap();
                out.insert(name, addr);
            }
            if !out.is_empty() {
                return out;
            }
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn parse_metrics(text: &str) -> (HashMap<String, String>, HashMap<String, u64>) {
    let mut types = HashMap::new();
    let mut vals = HashMap::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if let Some(rest) = line.strip_prefix("# TYPE ") {
            let mut parts = rest.split_whitespace();
            if let (Some(name), Some(kind)) = (parts.next(), parts.next()) {
                types.insert(name.to_string(), kind.to_string());
            }
            continue;
        }
        if line.starts_with('#') || line.contains('{') {
            continue;
        }
        let mut parts = line.split_whitespace();
        if let (Some(name), Some(v)) = (parts.next(), parts.next())
            && let Ok(n) = v.parse::<u64>()
        {
            vals.insert(name.to_string(), n);
        }
    }
    (types, vals)
}

fn hex_lower(bytes: &[u8; 32]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Strict sync actor forwarding `{ kv: ... }` (and optional peer pool calls) directly via Engine
/// Contract v19 raw effects, tracking `ops` in state for deterministic `replay` verification.
const KV_ACTOR_TS: &str = r#"
type ReqBody = {
  readonly viaPool?: boolean;
  readonly badEffect?: boolean;
  readonly badExtraField?: boolean;
  readonly store?: string;
  readonly op: string;
  readonly key?: string;
  readonly value?: string;
  readonly prefix?: string;
  readonly limit?: number;
};

type KvOk = {
  readonly value?: string | null;
  readonly existed?: boolean;
  readonly keys?: string[];
};

type PeerAns = { readonly ok?: KvOk; readonly error?: string };

type In =
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: ReqBody | null;
    }
  | { readonly from: "kv"; readonly tag: string; readonly ok?: KvOk; readonly error?: string }
  | { readonly from: "peer"; readonly tag: string; readonly ok?: PeerAns; readonly error?: string };

interface State {
  readonly ops: number;
}

export const start: State = { ops: 0 };

export function handle(state: State, msg: In) {
  if (msg.from === "listen") {
    const b = msg.body;
    if (b === null) {
      return [state, { reply: { status: 400, json: { error: "null_body" } } }];
    }
    if (b.badEffect === true) {
      return [state, { kv: { store: "sessions", op: "get", key: "a", bogus: 1, tag: "bad" } }];
    }
    if (b.viaPool === true) {
      return [state, { peer: { to: "workers:w1", msg: b, tag: "p1" } }];
    }
    const store = b.store ?? "sessions";
    if (b.op === "get") {
      if (b.badExtraField === true) {
        return [state, { kv: { store, op: "get", key: b.key ?? "k", value: "x", tag: "t" } }];
      }
      return [state, { kv: { store, op: "get", key: b.key ?? "", tag: "t" } }];
    }
    if (b.op === "put") {
      return [state, { kv: { store, op: "put", key: b.key ?? "", value: b.value ?? "", tag: "t" } }];
    }
    if (b.op === "delete") {
      return [state, { kv: { store, op: "delete", key: b.key ?? "", tag: "t" } }];
    }
    if (b.op === "list") {
      if (b.prefix !== undefined && b.limit !== undefined) {
        return [state, { kv: { store, op: "list", prefix: b.prefix, limit: b.limit, tag: "t" } }];
      }
      if (b.prefix !== undefined) {
        return [state, { kv: { store, op: "list", prefix: b.prefix, tag: "t" } }];
      }
      if (b.limit !== undefined) {
        return [state, { kv: { store, op: "list", limit: b.limit, tag: "t" } }];
      }
      return [state, { kv: { store, op: "list", tag: "t" } }];
    }
    return [state, { kv: { store, op: b.op, key: "k", tag: "t" } }];
  }
  if (msg.from === "peer") {
    const ans = msg.error !== undefined ? { error: msg.error } : { ok: msg.ok };
    return [{ ops: state.ops + 1 }, { reply: { status: 200, json: { ops: state.ops + 1, ans } } }];
  }
  const ans = msg.error !== undefined ? { error: msg.error } : { ok: msg.ok };
  return [{ ops: state.ops + 1 }, { reply: { status: 200, json: { ops: state.ops + 1, ans } } }];
}
"#;

const KV_POOL_TS: &str = r#"
type Req = { readonly viaPool?: boolean; readonly store?: string; readonly op: string; readonly key?: string; readonly value?: string };

type KvOk = {
  readonly value?: string | null;
  readonly existed?: boolean;
  readonly keys?: string[];
};

type In =
  | { readonly from: "peer"; readonly peer: string; readonly msg: Req }
  | { readonly from: "kv"; readonly tag: string; readonly ok?: KvOk; readonly error?: string };

interface State { readonly count: number }
export const start: State = { count: 0 };

export function handle(state: State, msg: In) {
  if (msg.from === "peer") {
    const r = msg.msg;
    const store = r.store ?? "sessions";
    if (r.op === "put") {
      return [state, { kv: { store, op: "put", key: r.key ?? "", value: r.value ?? "", tag: "pk" } }];
    }
    return [state, { kv: { store, op: "get", key: r.key ?? "", tag: "pk" } }];
  }
  const out = msg.error !== undefined ? { error: msg.error } : { ok: msg.ok };
  return [{ count: state.count + 1 }, { reply: out }];
}
"#;

const CRYPTO_ACTOR_TS: &str = r#"
type ReqBody = {
  readonly op: string;
  readonly badEffect?: boolean;
  readonly badExtra?: boolean;
  readonly data?: string;
  readonly a?: string;
  readonly b?: string;
  readonly key?: string;
  readonly signature?: string;
  readonly encoding?: string;
};

type CryptoOk = {
  readonly hex?: string;
  readonly base64?: string;
  readonly valid?: boolean;
};

type KvOk = {
  readonly existed?: boolean;
};

type In =
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: ReqBody | null;
    }
  | { readonly from: "crypto"; readonly tag: string; readonly ok?: CryptoOk; readonly error?: string }
  | { readonly from: "kv"; readonly tag: string; readonly ok?: KvOk; readonly error?: string };

interface State { readonly calls: number }
export const start: State = { calls: 0 };

export function handle(state: State, msg: In) {
  if (msg.from === "listen") {
    const b = msg.body;
    if (b === null) {
      return [state, { reply: { status: 400, json: { error: "null" } } }];
    }
    if (b.badEffect === true) {
      return [state, { crypto: { op: "sha256", data: "x", bogus: 1, tag: "c" } }];
    }
    if (b.op === "kvPut") {
      return [state, { kv: { store: "s", op: "put", key: b.key ?? "k", value: b.data ?? "v", tag: "k" } }];
    }
    if (b.op === "sha256") {
      if (b.badExtra === true) {
        return [state, { crypto: { op: "sha256", data: b.data ?? "", key: "x", tag: "c" } }];
      }
      return [state, { crypto: { op: "sha256", data: b.data ?? "", tag: "c" } }];
    }
    if (b.op === "ctEqual") {
      return [state, { crypto: { op: "ctEqual", a: b.a ?? "", b: b.b ?? "", tag: "c" } }];
    }
    if (b.op === "hmacSign") {
      return [state, { crypto: { op: "hmacSign", key: b.key ?? "", data: b.data ?? "", tag: "c" } }];
    }
    if (b.op === "hmacVerify") {
      if (b.encoding !== undefined) {
        return [
          state,
          {
            crypto: {
              op: "hmacVerify",
              key: b.key ?? "",
              data: b.data ?? "",
              signature: b.signature ?? "",
              encoding: b.encoding,
              tag: "c",
            },
          },
        ];
      }
      return [
        state,
        {
          crypto: {
            op: "hmacVerify",
            key: b.key ?? "",
            data: b.data ?? "",
            signature: b.signature ?? "",
            tag: "c",
          },
        },
      ];
    }
    return [state, { crypto: { op: b.op, data: "x", tag: "c" } }];
  }
  const ans = msg.error !== undefined ? { error: msg.error } : { ok: msg.ok };
  return [{ calls: state.calls + 1 }, { reply: { status: 200, json: ans } }];
}
"#;

#[test]
fn manifest_validation_and_doctor_redacts_crypto_secrets() {
    let tmp = TempDir::new("doctor");
    fs::write(tmp.0.join("actor.ts"), CRYPTO_ACTOR_TS).unwrap();

    let sec_now = "s24-doctor-primary-secret-never-print";
    let sec_prev = "s24-doctor-prev-secret-never-print";

    // Valid manifest with kv[], crypto[] (env + prevEnv + allowLabels), process & pool grants
    let ok_manifest = tmp.0.join("ok.json");
    fs::write(
        &ok_manifest,
        r#"{
  "kv": [
    { "name": "s", "maxKeys": 100, "maxValueBytes": 1024, "maxTotalBytes": 65536, "allowLabels": ["public"] }
  ],
  "crypto": [
    { "name": "jwt", "alg": "hmac-sha256", "env": "S24_DOC_NOW", "prevEnv": "S24_DOC_PREV", "allowLabels": ["auth"] }
  ],
  "processes": [
    { "name": "a", "program": "actor.ts", "kv": ["s"], "crypto": ["jwt"] }
  ],
  "pools": [
    { "name": "p", "program": "actor.ts", "kv": ["s"], "crypto": ["jwt"] }
  ],
  "boxes": []
}"#,
    )
    .unwrap();

    for flag in [Some("--json"), None] {
        let mut cmd = Command::new(TTS_BOX);
        cmd.arg("doctor");
        if let Some(f) = flag {
            cmd.arg(f);
        }
        cmd.arg(&ok_manifest)
            .env("S24_DOC_NOW", sec_now)
            .env("S24_DOC_PREV", sec_prev);
        let out = cmd.output().unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.code(),
            Some(0),
            "doctor failed: {stdout}{stderr}"
        );
        assert!(
            stdout.contains("secrets"),
            "expected secrets check: {stdout}"
        );
        assert!(!stdout.contains(sec_now) && !stderr.contains(sec_now));
        assert!(!stdout.contains(sec_prev) && !stderr.contains(sec_prev));
    }

    // Missing / empty / control-char crypto env vars refused without leaking secrets
    let bad_env = Command::new(TTS_BOX)
        .args(["doctor", "--json", ok_manifest.to_str().unwrap()])
        .env_remove("S24_DOC_NOW")
        .env("S24_DOC_PREV", sec_prev)
        .output()
        .unwrap();
    assert_eq!(bad_env.status.code(), Some(1));
    let bad_out = String::from_utf8_lossy(&bad_env.stdout);
    assert!(bad_out.contains("S24_DOC_NOW"));
    assert!(!bad_out.contains(sec_prev));

    let ctrl_secret = "bad\nsecret-value";
    let bad_ctrl = Command::new(TTS_BOX)
        .args(["doctor", "--json", ok_manifest.to_str().unwrap()])
        .env("S24_DOC_NOW", ctrl_secret)
        .env("S24_DOC_PREV", sec_prev)
        .output()
        .unwrap();
    assert_eq!(bad_ctrl.status.code(), Some(1));
    assert!(!String::from_utf8_lossy(&bad_ctrl.stdout).contains("secret-value"));

    // Invalid manifest schemas for kv[] and crypto[]
    let too_many_kv: Vec<String> = (0..65).map(|i| format!(r#"{{"name":"s{i}"}}"#)).collect();
    let too_many_crypto: Vec<String> = (0..65)
        .map(|i| format!(r#"{{"name":"c{i}","alg":"hmac-sha256","env":"S24_DOC_NOW"}}"#))
        .collect();
    let bad_manifests = [
        format!(r#"{{"kv":[{}],"processes":[{{"name":"a","program":"actor.ts"}}]}}"#, too_many_kv.join(",")),
        r#"{"kv":[{"name":""}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"a\nb"}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"s"},{"name":"s"}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"s","maxKeys":0}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"s","maxValueBytes":1048577}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"s","maxTotalBytes":0}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"s","extra":true}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        format!(r#"{{"crypto":[{}],"processes":[{{"name":"a","program":"actor.ts"}}]}}"#, too_many_crypto.join(",")),
        r#"{"crypto":[{"name":"k","alg":"sha256","env":"S24_DOC_NOW"}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"crypto":[{"name":"k","alg":"hmac-sha256","env":""}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"crypto":[{"name":"k","alg":"hmac-sha256","env":"S24_DOC_NOW","prevEnv":"S24_DOC_NOW"}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"crypto":[{"name":"k","alg":"hmac-sha256","env":"S24_DOC_NOW","prevEnv":""}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"crypto":[{"name":"k","alg":"hmac-sha256","env":"S24_DOC_NOW"},{"name":"k","alg":"hmac-sha256","env":"S24_DOC_PREV"}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
        r#"{"kv":[{"name":"s"}],"processes":[{"name":"a","program":"actor.ts","kv":["missing"]}]}"#.to_string(),
        r#"{"kv":[{"name":"s"}],"processes":[{"name":"a","program":"actor.ts","kv":["s","s"]}]}"#.to_string(),
        r#"{"crypto":[{"name":"k","alg":"hmac-sha256","env":"S24_DOC_NOW"}],"processes":[{"name":"a","program":"actor.ts","crypto":["missing"]}]}"#.to_string(),
        r#"{"crypto":[{"name":"k","alg":"hmac-sha256","env":"S24_DOC_NOW"}],"pools":[{"name":"p","program":"actor.ts","crypto":["k","k"]}],"processes":[{"name":"a","program":"actor.ts"}]}"#.to_string(),
    ];

    for (idx, body) in bad_manifests.iter().enumerate() {
        let p = tmp.0.join(format!("bad-{idx}.json"));
        fs::write(&p, body).unwrap();
        let out = Command::new(TTS_BOX)
            .args(["doctor", "--json", p.to_str().unwrap()])
            .env("S24_DOC_NOW", sec_now)
            .env("S24_DOC_PREV", sec_prev)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected doctor failure for bad manifest #{idx}: {body}"
        );
    }
}

#[test]
fn wal_kv_crud_quotas_errors_sigkill_backup_compact_verify_replay() {
    let tmp = TempDir::new("wal-kv");
    fs::write(tmp.0.join("kv_actor.ts"), KV_ACTOR_TS).unwrap();
    fs::write(tmp.0.join("kv_pool.ts"), KV_POOL_TS).unwrap();
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "kv": [
    { "name": "sessions", "maxKeys": 3, "maxValueBytes": 32, "maxTotalBytes": 64 },
    { "name": "secret_store", "maxKeys": 10 }
  ],
  "processes": [
    { "name": "kv_actor", "program": "kv_actor.ts", "kv": ["sessions"], "peers": ["workers:*"] }
  ],
  "pools": [
    { "name": "workers", "program": "kv_pool.ts", "kv": ["sessions"] }
  ],
  "boxes": [],
  "listen": [
    { "name": "api", "bind": "127.0.0.1:0", "mode": "http", "to": "kv_actor", "parse": "json" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ]
}"#,
    )
    .unwrap();

    let db_path = tmp.0.join("state.db");
    let listen1 = tmp.0.join("listen1.json");
    let g1 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen1)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs1 = wait_listen_file(&listen1);
    let api1 = addrs1["api"];

    // 1. CRUD + UTF-8 keys + LIKE-metachar prefix + overwrite without inflating key count
    let r = post_json(api1, r#"{"op":"put","key":"u%2","value":"bob"}"#);
    assert_eq!(r.status, 200);
    assert!(r.body.contains(r#""existed":false"#), "{}", r.body);

    let r = post_json(api1, r#"{"op":"put","key":"u%1","value":"alice"}"#);
    assert!(r.body.contains(r#""existed":false"#), "{}", r.body);

    // Overwrite existing key: existed=true, does not consume a 3rd key slot
    let r = post_json(api1, r#"{"op":"put","key":"u%1","value":"al"}"#);
    assert!(r.body.contains(r#""existed":true"#), "{}", r.body);

    // Pool actor writes 3rd key with multi-byte UTF-8 ("é" is 2 UTF-8 bytes)
    let r = post_json(
        api1,
        r#"{"viaPool":true,"op":"put","key":"é:1","value":"ok"}"#,
    );
    assert_eq!(r.status, 200);
    assert!(r.body.contains(r#""existed":false"#), "{}", r.body);

    // Pool actor denied unauthorized store
    let r = post_json(
        api1,
        r#"{"viaPool":true,"store":"secret_store","op":"get","key":"x"}"#,
    );
    assert!(r.body.contains(r#""error":"denied""#), "{}", r.body);

    // Get existing & missing
    let r = post_json(api1, r#"{"op":"get","key":"u%1"}"#);
    assert!(r.body.contains(r#""value":"al""#), "{}", r.body);
    let r = post_json(api1, r#"{"op":"get","key":"missing"}"#);
    assert!(r.body.contains(r#""value":null"#), "{}", r.body);

    // List all, prefix with `%` (must NOT act as SQLite LIKE wildcard), and limit
    let r = post_json(api1, r#"{"op":"list"}"#);
    assert!(
        r.body.contains(r#""keys":["u%1","u%2","é:1"]"#),
        "{}",
        r.body
    );
    let r = post_json(api1, r#"{"op":"list","prefix":"u%","limit":1}"#);
    assert!(r.body.contains(r#""keys":["u%1"]"#), "{}", r.body);
    let r = post_json(api1, r#"{"op":"list","prefix":"é:"}"#);
    assert!(r.body.contains(r#""keys":["é:1"]"#), "{}", r.body);

    // Quotas & errors: maxKeys=3 blocks 4th key
    let r = post_json(api1, r#"{"op":"put","key":"u%4","value":"z"}"#);
    assert!(r.body.contains(r#""error":"quota_exceeded""#), "{}", r.body);

    // maxValueBytes=32 blocks 33-byte value
    let r = post_json(
        api1,
        &format!(r#"{{"op":"put","key":"u%1","value":"{}"}}"#, "v".repeat(33)),
    );
    assert!(
        r.body.contains(r#""error":"value_too_large""#),
        "{}",
        r.body
    );

    // Overwrite that exceeds maxTotalBytes=64 (currently u%1(5)+u%2(6)+é:1(6)=17 bytes; replacing u%1 value with 32 bytes -> 47 ok; let's push past 64 with two 32-byte values)
    let r = post_json(
        api1,
        &format!(r#"{{"op":"put","key":"u%1","value":"{}"}}"#, "a".repeat(30)),
    );
    assert!(r.body.contains(r#""existed":true"#), "{}", r.body);
    // Now total bytes = (3+30) + (3+3) + (4+2) = 45. Replacing u%2 value with 30 bytes would make 33 + 33 + 6 = 72 > 64!
    let r = post_json(
        api1,
        &format!(r#"{{"op":"put","key":"u%2","value":"{}"}}"#, "b".repeat(30)),
    );
    assert!(r.body.contains(r#""error":"quota_exceeded""#), "{}", r.body);
    // Verify u%2 was NOT mutated on quota failure
    let r = post_json(api1, r#"{"op":"get","key":"u%2"}"#);
    assert!(r.body.contains(r#""value":"bob""#), "{}", r.body);

    // key_too_long (> 512 bytes) on get & list prefix
    let r = post_json(
        api1,
        &format!(r#"{{"op":"get","key":"{}"}}"#, "k".repeat(513)),
    );
    assert!(r.body.contains(r#""error":"key_too_long""#), "{}", r.body);
    let r = post_json(
        api1,
        &format!(r#"{{"op":"list","prefix":"{}"}}"#, "p".repeat(513)),
    );
    assert!(r.body.contains(r#""error":"key_too_long""#), "{}", r.body);

    // bad_request: empty key, bad limit, unknown op, extra op field
    for payload in [
        r#"{"op":"get","key":""}"#,
        r#"{"op":"list","limit":0}"#,
        r#"{"op":"list","limit":1001}"#,
        r#"{"op":"bogus"}"#,
        r#"{"op":"get","key":"u%1","badExtraField":true}"#,
    ] {
        let r = post_json(api1, payload);
        assert!(
            r.body.contains(r#""error":"bad_request""#),
            "payload={payload} got {}",
            r.body
        );
    }

    // Unauthorized store -> denied
    let r = post_json(api1, r#"{"store":"secret_store","op":"get","key":"x"}"#);
    assert!(r.body.contains(r#""error":"denied""#), "{}", r.body);

    // Unknown outer effect key -> bad_return (HTTP 502)
    let r = post_json(api1, r#"{"op":"get","badEffect":true}"#);
    assert_eq!(r.status, 502);

    // Verify kv_bytes == 45 on /metrics before SIGKILL
    let m1 = http_req(addrs1["admin"], "GET", "/metrics", None);
    let (_, vals1) = parse_metrics(&m1.body);
    assert_eq!(vals1["tts_box_kv_bytes"], 45);
    assert!(vals1["tts_box_kv_ops_total"] >= 20);

    // Crash with SIGKILL!
    g1.kill_sigkill();

    // 2. Restart against same DB: verify kv_bytes initialized from persisted wal_kv + data survived!
    let listen2 = tmp.0.join("listen2.json");
    let g2 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen2)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs2 = wait_listen_file(&listen2);
    let m2 = http_req(addrs2["admin"], "GET", "/metrics", None);
    let (_, vals2) = parse_metrics(&m2.body);
    assert_eq!(
        vals2["tts_box_kv_bytes"], 45,
        "kv_bytes must initialize from persisted wal_kv on startup"
    );

    let api2 = addrs2["api"];
    let r = post_json(api2, r#"{"op":"get","key":"u%2"}"#);
    assert!(r.body.contains(r#""value":"bob""#), "{}", r.body);
    let r = post_json(api2, r#"{"op":"get","key":"é:1"}"#);
    assert!(r.body.contains(r#""value":"ok""#), "{}", r.body);

    // Delete existing & non-existing key
    let r = post_json(api2, r#"{"op":"delete","key":"u%2"}"#);
    assert!(r.body.contains(r#""existed":true"#), "{}", r.body);
    let r = post_json(api2, r#"{"op":"delete","key":"u%2"}"#);
    assert!(r.body.contains(r#""existed":false"#), "{}", r.body);
    let r = post_json(api2, r#"{"op":"get","key":"u%2"}"#);
    assert!(r.body.contains(r#""value":null"#), "{}", r.body);

    // Online backup while server is live
    let backup = tmp.0.join("backup.db");
    let bkp = Command::new(TTS_BOX)
        .args([
            "wal",
            "backup",
            db_path.to_str().unwrap(),
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        bkp.status.code(),
        Some(0),
        "wal backup failed: {}",
        String::from_utf8_lossy(&bkp.stderr)
    );

    let (code, _, _) = g2.finish_sigterm();
    assert_eq!(code, Some(0));

    // wal verify --json passes on backup
    let ver = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest.to_str().unwrap(),
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    let ver_out = String::from_utf8_lossy(&ver.stdout);
    assert_eq!(
        ver.status.code(),
        Some(0),
        "wal verify failed: {ver_out}{}",
        String::from_utf8_lossy(&ver.stderr)
    );
    assert!(ver_out.contains(r#""ok":true"#), "{ver_out}");

    // replay reconstructs exact actor state from backup
    let rep = Command::new(TTS_BOX)
        .args([
            "replay",
            manifest.to_str().unwrap(),
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        rep.status.code(),
        Some(0),
        "replay failed: {}",
        String::from_utf8_lossy(&rep.stderr)
    );
    let rep_out = String::from_utf8_lossy(&rep.stdout);
    assert!(rep_out.contains(r#""process":"kv_actor""#), "{rep_out}");
    assert!(rep_out.contains(r#""ops":"#), "{rep_out}");

    // wal compact preserves wal_kv rows untouched!
    let cmp = Command::new(TTS_BOX)
        .args([
            "wal",
            "compact",
            manifest.to_str().unwrap(),
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        cmp.status.code(),
        Some(0),
        "wal compact failed: {}",
        String::from_utf8_lossy(&cmp.stderr)
    );

    let listen3 = tmp.0.join("listen3.json");
    let g3 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", backup.display()),
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen3)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs3 = wait_listen_file(&listen3);
    let r = post_json(addrs3["api"], r#"{"op":"list"}"#);
    assert!(
        r.body.contains(r#""keys":["u%1","é:1"]"#),
        "wal_kv must survive backup + compact: {}",
        r.body
    );
    let (code3, _, _) = g3.finish_sigterm();
    assert_eq!(code3, Some(0));
}

#[test]
fn in_memory_kv_without_db_matches_wal_semantics_and_quotas() {
    let tmp = TempDir::new("mem-kv");
    fs::write(tmp.0.join("kv_actor.ts"), KV_ACTOR_TS).unwrap();
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "kv": [
    { "name": "sessions", "maxKeys": 2, "maxValueBytes": 16, "maxTotalBytes": 24 }
  ],
  "processes": [
    { "name": "kv_actor", "program": "kv_actor.ts", "kv": ["sessions"] }
  ],
  "boxes": [],
  "listen": [
    { "name": "api", "bind": "127.0.0.1:0", "mode": "http", "to": "kv_actor", "parse": "json" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ]
}"#,
    )
    .unwrap();

    let listen = tmp.0.join("listen.json");
    let guard = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_listen_file(&listen);
    let api = addrs["api"];

    // List on empty store
    assert!(
        post_json(api, r#"{"op":"list"}"#)
            .body
            .contains(r#""keys":[]"#)
    );
    assert!(
        post_json(api, r#"{"op":"get","key":"k1"}"#)
            .body
            .contains(r#""value":null"#)
    );
    assert!(
        post_json(api, r#"{"op":"put","key":"b:1","value":"1234"}"#)
            .body
            .contains(r#""existed":false"#)
    );
    assert!(
        post_json(api, r#"{"op":"put","key":"a:1","value":"5678"}"#)
            .body
            .contains(r#""existed":false"#)
    );
    // maxKeys=2 exceeded
    assert!(
        post_json(api, r#"{"op":"put","key":"c:1","value":"9"}"#)
            .body
            .contains(r#""error":"quota_exceeded""#)
    );
    // maxTotalBytes=24 exceeded on overwrite (currently 7+7=14; replacing b:1 value with 15 bytes -> 18+7=25 > 24)
    assert!(
        post_json(api, r#"{"op":"put","key":"b:1","value":"123456789012345"}"#)
            .body
            .contains(r#""error":"quota_exceeded""#)
    );
    // Sorted list + prefix + limit
    assert!(
        post_json(api, r#"{"op":"list"}"#)
            .body
            .contains(r#""keys":["a:1","b:1"]"#)
    );
    assert!(
        post_json(api, r#"{"op":"list","prefix":"b:"}"#)
            .body
            .contains(r#""keys":["b:1"]"#)
    );
    assert!(
        post_json(api, r#"{"op":"list","prefix":"\uDBFF\uDFFF"}"#)
            .body
            .contains(r#""keys":[]"#)
    );
    // Delete & metrics check
    assert!(
        post_json(api, r#"{"op":"delete","key":"a:1"}"#)
            .body
            .contains(r#""existed":true"#)
    );
    assert!(
        post_json(api, r#"{"op":"delete","key":"a:1"}"#)
            .body
            .contains(r#""existed":false"#)
    );
    assert!(
        post_json(api, r#"{"op":"get","key":"b:1"}"#)
            .body
            .contains(r#""value":"1234""#)
    );

    let m = http_req(addrs["admin"], "GET", "/metrics", None);
    let (_, vals) = parse_metrics(&m.body);
    assert_eq!(vals["tts_box_kv_bytes"], 7);
    assert!(vals["tts_box_kv_ops_total"] >= 11);

    let (code, _, _) = guard.finish_sigterm();
    assert_eq!(code, Some(0));
}

#[test]
fn edge_crypto_hmac_rotation_scrubbing_and_26_metrics() {
    let tmp = TempDir::new("crypto");
    fs::write(tmp.0.join("crypto_actor.ts"), CRYPTO_ACTOR_TS).unwrap();
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        r#"{
  "kv": [{ "name": "s" }],
  "crypto": [
    { "name": "jwt", "alg": "hmac-sha256", "env": "S24_CRYPTO_NOW", "prevEnv": "S24_CRYPTO_PREV" },
    { "name": "other", "alg": "hmac-sha256", "env": "S24_CRYPTO_OTHER" }
  ],
  "processes": [
    { "name": "crypto_actor", "program": "crypto_actor.ts", "kv": ["s"], "crypto": ["jwt"] }
  ],
  "boxes": [],
  "listen": [
    { "name": "api", "bind": "127.0.0.1:0", "mode": "http", "to": "crypto_actor", "parse": "json" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ]
}"#,
    )
    .unwrap();

    let sec_now = "s24-primary-edge-secret-do-not-leak";
    let sec_prev = "s24-previous-edge-secret-do-not-leak";
    let sec_other = "s24-other-edge-secret-do-not-leak";

    let listen = tmp.0.join("listen.json");
    let guard = ChildGuard::new(
        Command::new(TTS_BOX)
            .args(["serve", "--log-format=json", manifest.to_str().unwrap()])
            .env("TTS_BOX_LISTEN_FILE", &listen)
            .env("S24_CRYPTO_NOW", sec_now)
            .env("S24_CRYPTO_PREV", sec_prev)
            .env("S24_CRYPTO_OTHER", sec_other)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs = wait_listen_file(&listen);
    let api = addrs["api"];

    // 1. Verify on Linux that the child `tts run` process has ZERO crypto secret env vars!
    #[cfg(target_os = "linux")]
    {
        let parent_pid = guard.pid();
        let mut child_pids: Vec<u32> = Vec::new();
        if let Ok(tasks) = fs::read_dir(format!("/proc/{parent_pid}/task")) {
            for entry in tasks.flatten() {
                if let Ok(s) = fs::read_to_string(entry.path().join("children")) {
                    child_pids.extend(s.split_whitespace().filter_map(|p| p.parse::<u32>().ok()));
                }
            }
        }
        if child_pids.is_empty()
            && let Ok(procs) = fs::read_dir("/proc")
        {
            let needle = format!("PPid:\t{parent_pid}");
            for entry in procs.flatten() {
                if let Ok(pid) = entry.file_name().to_string_lossy().parse::<u32>()
                    && let Ok(status) = fs::read_to_string(entry.path().join("status"))
                    && status.lines().any(|l| l == needle)
                {
                    child_pids.push(pid);
                }
            }
        }
        assert!(
            !child_pids.is_empty(),
            "expected live tts run child under tts-box pid {parent_pid}"
        );
        for cpid in child_pids {
            let env_bytes = fs::read(format!("/proc/{cpid}/environ")).unwrap();
            let env_text = String::from_utf8_lossy(&env_bytes);
            for forbidden in [
                "S24_CRYPTO_NOW",
                "S24_CRYPTO_PREV",
                "S24_CRYPTO_OTHER",
                sec_now,
                sec_prev,
                sec_other,
            ] {
                assert!(
                    !env_text.contains(forbidden),
                    "tts run child {cpid} leaked {forbidden} in /proc/{cpid}/environ!"
                );
            }
        }
    }

    // 2. sha256 & ctEqual
    let want_sha_hex = sha256_hex(b"hello");
    let want_sha_b64 = encode_base64(&sha256_pair(b"hello", &[]));
    let r = post_json(api, r#"{"op":"sha256","data":"hello"}"#);
    assert_eq!(
        r.body,
        format!(r#"{{"ok":{{"hex":"{want_sha_hex}","base64":"{want_sha_b64}"}}}}"#)
    );
    assert_eq!(
        post_json(api, r#"{"op":"ctEqual","a":"same","b":"same"}"#).body,
        r#"{"ok":{"valid":true}}"#
    );
    assert_eq!(
        post_json(api, r#"{"op":"ctEqual","a":"same","b":"diff"}"#).body,
        r#"{"ok":{"valid":false}}"#
    );

    // 3. hmacSign + hmacVerify (primary hex/default/base64, prevEnv hex/base64, wrong/malformed sig, denied)
    let mac_now = hmac_sha256(sec_now.as_bytes(), b"payload-1");
    let now_hex = hex_lower(&mac_now);
    let now_b64 = encode_base64(&mac_now);
    let mac_prev = hmac_sha256(sec_prev.as_bytes(), b"payload-1");
    let prev_hex = hex_lower(&mac_prev);
    let prev_b64 = encode_base64(&mac_prev);

    assert_eq!(
        post_json(api, r#"{"op":"hmacSign","key":"jwt","data":"payload-1"}"#).body,
        format!(r#"{{"ok":{{"hex":"{now_hex}","base64":"{now_b64}"}}}}"#)
    );
    // Default encoding = hex
    assert_eq!(
        post_json(
            api,
            &format!(
                r#"{{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"{now_hex}"}}"#
            )
        )
        .body,
        r#"{"ok":{"valid":true}}"#
    );
    assert_eq!(
        post_json(
            api,
            &format!(
                r#"{{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"{now_b64}","encoding":"base64"}}"#
            )
        )
        .body,
        r#"{"ok":{"valid":true}}"#
    );
    // prevEnv rotation in hex & base64
    assert_eq!(
        post_json(
            api,
            &format!(
                r#"{{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"{prev_hex}","encoding":"hex"}}"#
            )
        )
        .body,
        r#"{"ok":{"valid":true}}"#
    );
    assert_eq!(
        post_json(
            api,
            &format!(
                r#"{{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"{prev_b64}","encoding":"base64"}}"#
            )
        )
        .body,
        r#"{"ok":{"valid":true}}"#
    );
    // Wrong & malformed signatures -> valid: false
    for bad_sig_req in [
        format!(
            r#"{{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"{}","encoding":"hex"}}"#,
            "00".repeat(32)
        ),
        r#"{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"not-hex","encoding":"hex"}"#
            .to_string(),
        r#"{"op":"hmacVerify","key":"jwt","data":"payload-1","signature":"!!!=","encoding":"base64"}"#
            .to_string(),
    ] {
        assert_eq!(
            post_json(api, &bad_sig_req).body,
            r#"{"ok":{"valid":false}}"#
        );
    }

    // Denied key & bad_request & bad_return
    assert_eq!(
        post_json(api, r#"{"op":"hmacSign","key":"other","data":"x"}"#).body,
        r#"{"error":"denied"}"#
    );
    assert_eq!(
        post_json(
            api,
            &format!(r#"{{"op":"hmacVerify","key":"other","data":"x","signature":"{now_hex}"}}"#)
        )
        .body,
        r#"{"error":"denied"}"#
    );
    assert_eq!(
        post_json(
            api,
            r#"{"op":"hmacVerify","key":"jwt","data":"x","signature":"aa","encoding":"raw"}"#
        )
        .body,
        r#"{"error":"bad_request"}"#
    );
    assert_eq!(
        post_json(api, r#"{"op":"bogus"}"#).body,
        r#"{"error":"bad_request"}"#
    );
    assert_eq!(
        post_json(api, r#"{"op":"sha256","data":"x","badExtra":true}"#).body,
        r#"{"error":"bad_request"}"#
    );
    assert_eq!(
        post_json(api, r#"{"op":"sha256","badEffect":true}"#).status,
        502
    );

    // 4. KV put + verify all 26 /metrics families
    assert_eq!(
        post_json(api, r#"{"op":"kvPut","key":"k1","data":"val1"}"#).body,
        r#"{"ok":{"existed":false}}"#
    );

    let m = http_req(addrs["admin"], "GET", "/metrics", None);
    assert_eq!(m.status, 200);
    let (types, vals) = parse_metrics(&m.body);
    for (name, kind) in EXPECTED_26_METRICS {
        assert_eq!(
            types.get(name).map(String::as_str),
            Some(kind),
            "missing or wrong # TYPE for {name} in:\n{}",
            m.body
        );
    }
    assert_eq!(vals["tts_box_kv_ops_total"], 1);
    assert_eq!(vals["tts_box_kv_bytes"], 6);
    assert!(vals["tts_box_crypto_ops_total"] >= 14);

    let (code, _, stderr) = guard.finish_sigterm();
    assert_eq!(code, Some(0));
    assert!(!stderr.contains(sec_now) && !stderr.contains(sec_prev) && !stderr.contains(sec_other));
}

#[cfg(target_os = "linux")]
#[test]
fn boxed_node_app_persists_sessions_via_kv_gatekeeper_with_zero_fs_or_secret_access() {
    let tmp = TempDir::new("box-gatekeeper");
    let src = tmp.0.join("box-src");
    let box_dir = tmp.0.join("box-installed");
    fs::create_dir_all(&src).unwrap();

    // Build a single-package local tarball & install a real sandboxed Node box
    let stage = tmp.0.join(".stage-sess");
    let pkg = stage.join("package");
    fs::create_dir_all(&pkg).unwrap();
    fs::write(
        pkg.join("package.json"),
        r#"{"name":"sess-helper","version":"1.0.0","type":"module","main":"./index.mjs"}"#,
    )
    .unwrap();
    fs::write(
        pkg.join("index.mjs"),
        r#"import fs from "node:fs";
export function makeSession(user) {
  let fsBlocked = false;
  try {
    fs.writeFileSync("/tmp/tts-s24-should-not-write", "nope");
  } catch {
    fsBlocked = true;
  }
  return {
    payload: `user=${user}`,
    fsBlocked,
    sawSecret: process.env.S24_BOX_GATE_SECRET ?? null
  };
}
"#,
    )
    .unwrap();
    let tgz = src.join("sess-helper-1.0.0.tgz");
    let tar = Command::new("tar")
        .args([
            "-czf",
            tgz.to_str().unwrap(),
            "-C",
            stage.to_str().unwrap(),
            "package",
        ])
        .output()
        .unwrap();
    assert!(tar.status.success());

    let add = Command::new(TTS_BOX)
        .args(["add", src.to_str().unwrap(), "file:sess-helper-1.0.0.tgz"])
        .output()
        .unwrap();
    assert_eq!(
        add.status.code(),
        Some(0),
        "tts-box add failed: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let stamp = String::from_utf8_lossy(&add.stdout).trim().to_string();

    let inst = Command::new(TTS_BOX)
        .args(["install", src.to_str().unwrap(), box_dir.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(
        inst.status.code(),
        Some(0),
        "tts-box install failed: {}",
        String::from_utf8_lossy(&inst.stderr)
    );

    // Strict gatekeeper actor: asks box -> stores session in wal_kv -> signs token with crypto
    fs::write(
        tmp.0.join("gatekeeper.ts"),
        r#"
type BoxRes = { readonly payload: string; readonly fsBlocked: boolean; readonly sawSecret: string | null };

type In =
  | {
      readonly from: "listen";
      readonly listener: string;
      readonly method: string;
      readonly path: string;
      readonly headers: [string, string][];
      readonly body: { readonly op: "create" | "read"; readonly user: string } | null;
    }
  | { readonly from: "box"; readonly tag: string; readonly ok?: BoxRes; readonly error?: string }
  | { readonly from: "kv"; readonly tag: string; readonly ok?: { readonly value?: string | null; readonly existed?: boolean }; readonly error?: string }
  | { readonly from: "crypto"; readonly tag: string; readonly ok?: { readonly hex: string; readonly base64: string }; readonly error?: string };

interface State {
  readonly pendingUser: string;
  readonly pendingPayload: string;
  readonly pendingFsBlocked: boolean;
  readonly pendingSawSecret: string | null;
}

export const start: State = {
  pendingUser: "",
  pendingPayload: "",
  pendingFsBlocked: false,
  pendingSawSecret: null,
};

export function handle(state: State, msg: In) {
  if (msg.from === "listen") {
    const b = msg.body;
    if (b === null) return [state, { reply: { status: 400, json: { error: "bad" } } }];
    if (b.op === "read") {
      return [state, { kv: { store: "sessions", op: "get", key: b.user, tag: "read" } }];
    }
    return [
      { ...state, pendingUser: b.user },
      { ask: { box: "helper", fn: "makeSession", args: [b.user], tag: "mk" } },
    ];
  }
  if (msg.from === "box") {
    if (msg.error !== undefined || msg.ok === undefined) {
      return [state, { reply: { status: 500, json: { error: msg.error ?? "box" } } }];
    }
    const next: State = {
      pendingUser: state.pendingUser,
      pendingPayload: msg.ok.payload,
      pendingFsBlocked: msg.ok.fsBlocked,
      pendingSawSecret: msg.ok.sawSecret,
    };
    return [
      next,
      { kv: { store: "sessions", op: "put", key: state.pendingUser, value: msg.ok.payload, tag: "save" } },
    ];
  }
  if (msg.from === "kv") {
    if (msg.tag === "read") {
      return [state, { reply: { status: 200, json: msg.ok ?? { error: msg.error } } }];
    }
    return [state, { crypto: { op: "hmacSign", key: "sess_hmac", data: state.pendingPayload, tag: "sign" } }];
  }
  return [
    state,
    {
      reply: {
        status: 200,
        json: {
          payload: state.pendingPayload,
          fsBlocked: state.pendingFsBlocked,
          sawSecret: state.pendingSawSecret,
          sig: msg.ok?.hex ?? null,
        },
      },
    },
  ];
}
"#,
    )
    .unwrap();

    // Note: even if the box grant maliciously requests S24_BOX_GATE_SECRET in grant.env,
    // tts-box scrubs crypto[].env before spawning the box so sawSecret MUST be null!
    let manifest = tmp.0.join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "kv": [{{ "name": "sessions" }}],
  "crypto": [{{ "name": "sess_hmac", "alg": "hmac-sha256", "env": "S24_BOX_GATE_SECRET" }}],
  "boxes": [
    {{
      "name": "helper",
      "folder": "box-installed",
      "lockfile": "{stamp}",
      "grant": {{ "read": [], "write": [], "env": ["S24_BOX_GATE_SECRET"], "net": false }}
    }}
  ],
  "processes": [
    {{ "name": "gate", "program": "gatekeeper.ts", "boxes": ["helper"], "kv": ["sessions"], "crypto": ["sess_hmac"] }}
  ],
  "listen": [
    {{ "name": "api", "bind": "127.0.0.1:0", "mode": "http", "to": "gate", "parse": "json" }}
  ]
}}"#
        ),
    )
    .unwrap();

    let db = tmp.0.join("gate.db");
    let secret = "s24-gatekeeper-top-secret-key";
    let listen1 = tmp.0.join("l1.json");
    let g1 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db.display()),
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen1)
            .env("S24_BOX_GATE_SECRET", secret)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs1 = wait_listen_file(&listen1);
    let r1 = post_json(addrs1["api"], r#"{"op":"create","user":"alice"}"#);
    assert_eq!(r1.status, 200, "{}", r1.body);
    let expected_sig = hex_lower(&hmac_sha256(secret.as_bytes(), b"user=alice"));
    assert!(r1.body.contains(r#""fsBlocked":true"#), "{}", r1.body);
    assert!(r1.body.contains(r#""sawSecret":null"#), "{}", r1.body);
    assert!(r1.body.contains(&expected_sig), "{}", r1.body);
    g1.kill_sigkill();

    // Restart after SIGKILL and confirm the boxed app's session persisted in wal_kv
    let listen2 = tmp.0.join("l2.json");
    let g2 = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db.display()),
                manifest.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen2)
            .env("S24_BOX_GATE_SECRET", secret)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let addrs2 = wait_listen_file(&listen2);
    let r2 = post_json(addrs2["api"], r#"{"op":"read","user":"alice"}"#);
    assert_eq!(r2.status, 200);
    assert!(r2.body.contains(r#""value":"user=alice""#), "{}", r2.body);
    let (code, _, _) = g2.finish_sigterm();
    assert_eq!(code, Some(0));
}
