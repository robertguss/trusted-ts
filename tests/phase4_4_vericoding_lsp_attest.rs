//! Phase 4.4 integration tests: `--emit-test`, candidate `@invariant` hints, `tts lsp`, and `tts-box attest` / `--require-attest`.

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::crypto::sha256_hex;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let unique = format!(
            "tts-p44-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let dir = std::env::temp_dir().join(unique);
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

    fn as_mut(&mut self) -> &mut Child {
        self.0.as_mut().unwrap()
    }

    fn wait_status(&mut self) -> i32 {
        self.0.take().unwrap().wait().unwrap().code().unwrap_or(-1)
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn lsp_frame(payload: &str) -> Vec<u8> {
    format!("Content-Length: {}\r\n\r\n{payload}", payload.len()).into_bytes()
}

fn read_lsp_msg<R: BufRead>(reader: &mut R) -> JsonVal {
    let mut len: Option<usize> = None;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader.read_line(&mut line).unwrap();
        assert!(n > 0, "unexpected EOF reading LSP headers");
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        if let Some((k, v)) = trimmed.split_once(':')
            && k.trim().eq_ignore_ascii_case("Content-Length")
        {
            len = Some(v.trim().parse().unwrap());
        }
    }
    let body_len = len.expect("Content-Length header");
    let mut buf = vec![0u8; body_len];
    reader.read_exact(&mut buf).unwrap();
    parse_json(&String::from_utf8(buf).unwrap()).unwrap()
}

fn read_lsp_until<R: BufRead>(reader: &mut R, mut pred: impl FnMut(&JsonVal) -> bool) -> JsonVal {
    for _ in 0..32 {
        let msg = read_lsp_msg(reader);
        if pred(&msg) {
            return msg;
        }
    }
    panic!("did not receive expected LSP message within 32 messages");
}

fn path_to_file_uri(path: &Path) -> String {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    format!("file://{}", abs.to_string_lossy().replace('\\', "/"))
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn keygen_pair() -> (String, String) {
    let out = Command::new(TTS_BOX)
        .args(["attest", "--keygen"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let parsed = parse_json(String::from_utf8(out.stdout).unwrap().trim()).unwrap();
    (
        parsed
            .get("signingKey")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string(),
        parsed
            .get("publicKey")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string(),
    )
}

fn install_zero_dep_fetch_box(dir: &Path) -> (PathBuf, String) {
    let src = dir.join("box-src");
    let app = src.join("app");
    fs::create_dir_all(&app).unwrap();
    fs::write(
        src.join("package.json"),
        r#"{"name":"attested-box","version":"1.0.0","private":true}"#,
    )
    .unwrap();
    fs::write(
        src.join("package-lock.json"),
        r#"{"name":"attested-box","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"attested-box","version":"1.0.0"}}}"#,
    )
    .unwrap();
    fs::write(
        src.join("bridge.json"),
        r#"{"kind":"fetch","entry":"app/routes.ts"}"#,
    )
    .unwrap();
    fs::write(app.join("package.json"), r#"{"type":"module"}"#).unwrap();
    fs::write(
        app.join("routes.ts"),
        "export default { fetch(_req: Request): Response { return new Response(\"ok-box\"); } };\n",
    )
    .unwrap();
    let installed = dir.join("box-installed");
    let out = Command::new(TTS_BOX)
        .arg("install")
        .arg(&src)
        .arg(&installed)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "install failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stamp = fs::read_to_string(dir.join("box-installed.stamp"))
        .unwrap()
        .trim()
        .to_string();
    (installed, stamp)
}

#[test]
fn prove_emit_test_covers_inductive_init_migrate_timer_and_skips_unconfirmed_http() {
    let dir = TempDir::new("emit-test");
    let out_dir = dir.0.join("generated-cex");

    let empty_flag = Command::new(TTS)
        .args(["prove", "--emit-test=", "nonexistent.ts"])
        .output()
        .unwrap();
    assert_eq!(empty_flag.status.code(), Some(2));

    let buggy_path = dir.0.join("vault.ts");
    fs::write(
        &buggy_path,
        r#"export interface OldState { balance: number; }
export interface State { balance: number; }
export const start: State = { balance: 10 };
export function invariant(s: State): boolean {
  return Number.isFinite(s.balance) && s.balance >= 0;
}
export function migrate(old: OldState): State {
  return { balance: old.balance };
}
export function handle(s: State, msg: { withdraw: number }): [State, number] {
  const next = s.balance - msg.withdraw;
  return [{ balance: next }, next];
}
"#,
    )
    .unwrap();

    let prove_bad = Command::new(TTS)
        .arg("prove")
        .arg(format!("--emit-test={}", out_dir.display()))
        .arg(&buggy_path)
        .output()
        .unwrap();
    assert_eq!(prove_bad.status.code(), Some(1));
    let ind_test = out_dir.join("vault.inductive_invariant.cex.test.ts");
    let mig_test = out_dir.join("vault.migrate_preserves_invariant.cex.test.ts");
    assert!(
        ind_test.is_file(),
        "expected inductive_invariant emitted test"
    );
    assert!(
        mig_test.is_file(),
        "expected migrate_preserves_invariant emitted test"
    );

    for emitted in [&ind_test, &mig_test] {
        let test_fail = Command::new(TTS).arg("test").arg(emitted).output().unwrap();
        assert_eq!(
            test_fail.status.code(),
            Some(1),
            "expected {} to fail before fix: {}",
            emitted.display(),
            String::from_utf8_lossy(&test_fail.stderr)
        );
    }

    fs::write(
        &buggy_path,
        r#"export interface OldState { balance: number; }
export interface State { balance: number; }
export const start: State = { balance: 10 };
export function invariant(s: State): boolean {
  return Number.isFinite(s.balance) && s.balance >= 0;
}
export function migrate(old: OldState): State {
  return { balance: Number.isFinite(old.balance) && old.balance >= 0 ? old.balance : 0 };
}
export function handle(s: State, msg: { withdraw: number }): [State, number] {
  if (!Number.isFinite(msg.withdraw) || msg.withdraw < 0 || msg.withdraw > s.balance) return [s, s.balance];
  const next = s.balance - msg.withdraw;
  return [{ balance: next }, next];
}
"#,
    )
    .unwrap();

    for emitted in [&ind_test, &mig_test] {
        let test_pass = Command::new(TTS).arg("test").arg(emitted).output().unwrap();
        assert_eq!(
            test_pass.status.code(),
            Some(0),
            "expected {} to pass after fix:\n{}\n{}",
            emitted.display(),
            String::from_utf8_lossy(&test_pass.stdout),
            String::from_utf8_lossy(&test_pass.stderr)
        );
    }
    let prove_ok = Command::new(TTS)
        .arg("prove")
        .arg(&buggy_path)
        .output()
        .unwrap();
    assert_eq!(prove_ok.status.code(), Some(0));

    let init_path = dir.0.join("bad_init.ts");
    fs::write(
        &init_path,
        r#"export interface State { n: number; tags: Set<string>; counts: Map<string, number>; }
export const start: State = { n: -1, tags: new Set(["a"]), counts: new Map([["k", 2]]) };
export function invariant(s: State): boolean {
  return s.n >= 0;
}
export function handle(s: State, _msg: { op: "noop" }): [State, number] {
  return [s, s.n];
}
"#,
    )
    .unwrap();
    let init_dir = dir.0.join("init-cex");
    let prove_init = Command::new(TTS)
        .arg("prove")
        .arg(format!("--emit-test={}", init_dir.display()))
        .arg(&init_path)
        .output()
        .unwrap();
    assert_eq!(prove_init.status.code(), Some(1));
    let init_test = init_dir.join("bad_init.init_invariant.cex.test.ts");
    assert!(init_test.is_file());
    let init_src = fs::read_to_string(&init_test).unwrap();
    assert!(
        !init_src.contains("import { start"),
        "must inline start literal: {init_src}"
    );
    assert!(init_src.contains("new Set([\"a\"])"), "{init_src}");
    assert!(init_src.contains("new Map([[\"k\", 2]])"), "{init_src}");
    let init_fail = Command::new(TTS)
        .arg("test")
        .arg(&init_test)
        .output()
        .unwrap();
    assert_eq!(init_fail.status.code(), Some(1));

    let timer_path = dir.0.join("timer_bug.ts");
    fs::write(
        &timer_path,
        r#"interface Caps { timer(ms: number): Promise<{ ok: true } | { error: "cancelled" }>; }
export const start: { n: number } = { n: 0 };
export function invariant(s: { n: number }): boolean { return s.n >= 0; }
export async function handle(s: { n: number }, msg: { from: "caller"; msg: { d: number } }, caps: Caps): Promise<[{ n: number }, { reply: number }]> {
  await caps.timer(10);
  const next = s.n + msg.msg.d;
  return [{ n: next }, { reply: next }];
}
"#,
    )
    .unwrap();
    let timer_dir = dir.0.join("timer-cex");
    let prove_timer = Command::new(TTS)
        .arg("prove")
        .arg(format!("--emit-test={}", timer_dir.display()))
        .arg(&timer_path)
        .output()
        .unwrap();
    assert_eq!(prove_timer.status.code(), Some(1));
    let timer_test = timer_dir.join("timer_bug.inductive_invariant.cex.test.ts");
    assert!(timer_test.is_file());
    let timer_fail = Command::new(TTS)
        .arg("test")
        .arg(&timer_test)
        .output()
        .unwrap();
    assert_eq!(timer_fail.status.code(), Some(1));

    let http_path = dir.0.join("http_bug.ts");
    fs::write(
        &http_path,
        r#"type HttpAns =
  | { readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: string } }
  | { readonly error: string };
interface Caps {
  http(req: { readonly origin: "api"; readonly method: "GET"; readonly path: string }): Promise<HttpAns>;
}
export const start: { n: number } = { n: 0 };
export async function handle(s: { n: number }, _msg: { from: "caller"; msg: { op: "go" } }, caps: Caps): Promise<[{ n: number }, { reply: number }]> {
  const res = await caps.http({ origin: "api", method: "GET", path: "/" });
  if ("error" in res) throw "upstream failed";
  return [s, { reply: res.ok.status }];
}
"#,
    )
    .unwrap();
    let http_dir = dir.0.join("http-cex");
    let prove_http = Command::new(TTS)
        .arg("prove")
        .arg(format!("--emit-test={}", http_dir.display()))
        .arg(&http_path)
        .output()
        .unwrap();
    let http_stderr = String::from_utf8_lossy(&prove_http.stderr);
    assert_eq!(
        prove_http.status.code(),
        Some(1),
        "http prove stderr: {http_stderr}"
    );
    assert!(
        http_stderr.contains("skipped") && http_stderr.contains("handle_no_panic"),
        "expected explicit skip notice for unconfirmed async HTTP obligation: {http_stderr}"
    );
    assert!(
        !http_dir
            .join("http_bug.handle_no_panic.cex.test.ts")
            .exists()
    );

    let panic_path = dir.0.join("panic_keys.ts");
    fs::write(
        &panic_path,
        r#"export const start: { "x-val": number } = { "x-val": 0 };
export function handle(s: { "x-val": number }, msg: { v: number }): [{ "x-val": number }, number] {
  if (msg.v < 0) throw "neg";
  return [s, msg.v];
}
"#,
    )
    .unwrap();
    let panic_dir = dir.0.join("panic-cex");
    let prove_panic = Command::new(TTS)
        .arg("prove")
        .arg(format!("--emit-test={}", panic_dir.display()))
        .arg(&panic_path)
        .output()
        .unwrap();
    assert_eq!(
        prove_panic.status.code(),
        Some(1),
        "panic_keys stderr: {}",
        String::from_utf8_lossy(&prove_panic.stderr)
    );
    let panic_test = panic_dir.join("panic_keys.handle_no_panic.cex.test.ts");
    assert!(panic_test.is_file());
    let panic_src = fs::read_to_string(&panic_test).unwrap();
    assert!(panic_src.contains("Object.fromEntries"), "{panic_src}");
    assert_eq!(
        Command::new(TTS)
            .arg("test")
            .arg(&panic_test)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );

    let mig_panic_path = dir.0.join("mig_panic.ts");
    fs::write(
        &mig_panic_path,
        r#"export interface OldState { n: number; }
export interface State { n: number; }
export const start: State = { n: 0 };
export function migrate(old: OldState): State {
  if (old.n < 0) throw "bad old";
  return { n: old.n };
}
export function handle(s: State, _msg: { op: "ok" }): [State, number] {
  return [s, s.n];
}
"#,
    )
    .unwrap();
    let mp_dir = dir.0.join("mp-cex");
    assert_eq!(
        Command::new(TTS)
            .arg("prove")
            .arg(format!("--emit-test={}", mp_dir.display()))
            .arg(&mig_panic_path)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let mp_test = mp_dir.join("mig_panic.migrate_no_panic.cex.test.ts");
    assert!(mp_test.is_file());
    assert_eq!(
        Command::new(TTS)
            .arg("test")
            .arg(&mp_test)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );

    let timer_cancel_path = dir.0.join("timer_cancel.ts");
    fs::write(
        &timer_cancel_path,
        r#"interface Caps { timer(ms: number): Promise<{ ok: true } | { error: "cancelled" }>; }
export const start: { n: number } = { n: 0 };
export async function handle(s: { n: number }, _msg: { from: "caller"; msg: { op: "go" } }, caps: Caps): Promise<[{ n: number }, { reply: number }]> {
  const t = await caps.timer(5);
  if ("error" in t) throw "cancelled";
  return [s, { reply: s.n }];
}
"#,
    )
    .unwrap();
    let tc_dir = dir.0.join("tc-cex");
    assert_eq!(
        Command::new(TTS)
            .arg("prove")
            .arg(format!("--emit-test={}", tc_dir.display()))
            .arg(&timer_cancel_path)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
    let tc_test = tc_dir.join("timer_cancel.handle_no_panic.cex.test.ts");
    assert!(tc_test.is_file());
    let tc_src = fs::read_to_string(&tc_test).unwrap();
    assert!(tc_src.contains(r#"{ error: "cancelled" }"#), "{tc_src}");
    assert_eq!(
        Command::new(TTS)
            .arg("test")
            .arg(&tc_test)
            .output()
            .unwrap()
            .status
            .code(),
        Some(1)
    );
}

#[test]
fn prove_candidate_invariant_hints_turn_unknown_loop_into_verified_and_use_cache_v13() {
    let dir = TempDir::new("cand-inv");
    let actor_path = dir.0.join("countdown.ts");
    let base_src = r#"export const start: { total: number } = { total: 0 };
export function invariant(s: { total: number }): boolean {
  return s.total >= 0;
}
export function handle(s: { total: number }, msg: { n: number }): [{ total: number }, number] {
  if (!Number.isInteger(msg.n) || msg.n < 0) return [s, s.total];
  let rem = msg.n;
  let acc = s.total;
  while (rem > 0) {
    acc = acc + 1;
    rem = rem - 1;
  }
  return [{ total: acc }, acc];
}
"#;
    fs::write(&actor_path, base_src).unwrap();

    let out_json = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(&actor_path)
        .output()
        .unwrap();
    assert_eq!(out_json.status.code(), Some(1));
    let parsed = parse_json(String::from_utf8(out_json.stdout).unwrap().trim()).unwrap();
    assert_eq!(parsed.get("ok").and_then(JsonVal::as_bool), Some(false));
    let obs = parsed.get("actors").unwrap().as_arr().unwrap()[0]
        .get("obligations")
        .unwrap()
        .as_arr()
        .unwrap();
    let candidate = obs
        .iter()
        .find_map(|o| {
            o.get("candidateInvariants")
                .and_then(JsonVal::as_arr)
                .and_then(|a| a.first())
                .and_then(JsonVal::as_str)
                .map(str::to_string)
        })
        .expect("expected concrete candidateInvariants on UNKNOWN loop");
    assert!(
        candidate.starts_with("/** @invariant ") && candidate.ends_with(" */"),
        "unexpected candidate format: {candidate}"
    );

    let out_human = Command::new(TTS)
        .arg("prove")
        .arg(&actor_path)
        .output()
        .unwrap();
    assert_eq!(out_human.status.code(), Some(1));
    let human_err = String::from_utf8_lossy(&out_human.stderr);
    assert!(
        human_err.contains(&candidate),
        "missing candidate in human output: {human_err}"
    );

    let patched = base_src.replace(
        "  while (rem > 0) {",
        &format!("  {candidate}\n  while (rem > 0) {{"),
    );
    fs::write(&actor_path, patched).unwrap();
    let cache_dir = dir.0.join("cache");
    let verified_json = Command::new(TTS)
        .args(["prove", "--json"])
        .arg(format!("--cache={}", cache_dir.display()))
        .arg(&actor_path)
        .output()
        .unwrap();
    assert_eq!(
        verified_json.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&verified_json.stderr)
    );
    let verified_str = String::from_utf8(verified_json.stdout).unwrap();
    assert!(
        !verified_str.contains("candidateInvariants"),
        "verified JSON must omit empty candidateInvariants: {verified_str}"
    );
    let cached_files: Vec<_> = fs::read_dir(&cache_dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(cached_files.len(), 1);
    let raw_cache = fs::read_to_string(&cached_files[0]).unwrap();
    assert!(
        raw_cache.contains(r#""format":"tts-prove-cache-v13""#),
        "{raw_cache}"
    );
}

#[test]
fn lsp_end_to_end_fast_diagnostics_code_actions_hover_and_z3_loop_fix() {
    let bad_cli = Command::new(TTS).args(["lsp", "--bogus"]).output().unwrap();
    assert_eq!(bad_cli.status.code(), Some(2));

    let dir = TempDir::new("lsp-e2e");
    let file_path = dir.0.join("actor.ts");
    let uri = path_to_file_uri(&file_path);
    fs::write(&file_path, "export const start = 0;\n").unwrap();

    let mut child = ChildGuard::new(
        Command::new(TTS)
            .arg("lsp")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.as_mut().stdin.take().unwrap();
    let mut reader = BufReader::new(child.as_mut().stdout.take().unwrap());

    stdin
        .write_all(&lsp_frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}"#,
        ))
        .unwrap();
    let init = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(1)
    });
    assert!(
        init.get("result")
            .and_then(|r| r.get("capabilities"))
            .is_some()
    );
    stdin
        .write_all(&lsp_frame(
            r#"{"jsonrpc":"2.0","method":"initialized","params":{}}"#,
        ))
        .unwrap();

    let refusal_src = "export const start: number = 0;\nexport function handle(s: number, msg: number): [number, boolean] {\n  var x = s == msg;\n  return [s, x];\n}\n";
    let t0 = Instant::now();
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":{},"languageId":"typescript","version":1,"text":{}}}}}}}"#,
            json_escape(&uri),
            json_escape(refusal_src),
        )))
        .unwrap();
    let diag1 = read_lsp_until(&mut reader, |m| {
        m.get("method").and_then(JsonVal::as_str) == Some("textDocument/publishDiagnostics")
    });
    let keystroke_ms = t0.elapsed().as_millis();
    assert!(
        keystroke_ms < 100,
        "expected <100ms in-memory keystroke diagnostics, got {keystroke_ms}ms"
    );
    let diags1 = diag1
        .get("params")
        .unwrap()
        .get("diagnostics")
        .unwrap()
        .as_arr()
        .unwrap();
    assert!(!diags1.is_empty(), "expected refusal diagnostics");

    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":{}}},"range":{{"start":{{"line":2,"character":0}},"end":{{"line":2,"character":30}}}},"context":{{"diagnostics":[]}}}}}}"#,
            json_escape(&uri),
        )))
        .unwrap();
    let ca_resp = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(2)
    });
    let actions = ca_resp.get("result").unwrap().as_arr().unwrap();
    assert!(
        actions.iter().any(|a| {
            let t = a.get("title").and_then(JsonVal::as_str).unwrap_or("");
            t.contains("let") || t.contains("===")
        }),
        "expected Quick Fix action for var/== refusal: {ca_resp:?}"
    );

    let taint_src = r#"export type Secret = string & { readonly __label?: "secret" };
/** @sanitizer */
function redact(s: Secret): string { return s.slice(0, 0); }
export const start: number = 0;
export function handle(s: number, msg: { token: Secret }): [number, string] {
  const _ok = redact(msg.token);
  return [s, msg.token];
}
"#;
    let t1 = Instant::now();
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":{},"version":2}},"contentChanges":[{{"text":{}}}]}}}}"#,
            json_escape(&uri),
            json_escape(taint_src),
        )))
        .unwrap();
    let diag2 = read_lsp_until(&mut reader, |m| {
        m.get("method").and_then(JsonVal::as_str) == Some("textDocument/publishDiagnostics")
            && m.get("params")
                .and_then(|p| p.get("diagnostics"))
                .and_then(JsonVal::as_arr)
                .is_some_and(|ds| {
                    ds.iter()
                        .any(|d| d.get("code").and_then(JsonVal::as_str) == Some("TTS005"))
                })
    });
    let taint_ms = t1.elapsed().as_millis();
    eprintln!("[lsp latency] didOpen_refusal={keystroke_ms}ms didChange_taint={taint_ms}ms");
    assert!(
        taint_ms < 100,
        "expected <100ms taint diagnostics, got {taint_ms}ms"
    );
    assert!(diag2.get("params").is_some());

    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/hover","params":{{"textDocument":{{"uri":{}}},"position":{{"line":6,"character":12}}}}}}"#,
            json_escape(&uri),
        )))
        .unwrap();
    let hover_taint = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(3)
    });
    let hover_md = hover_taint
        .get("result")
        .unwrap()
        .get("contents")
        .unwrap()
        .get("value")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(
        hover_md.contains("secret") && hover_md.contains("redact"),
        "hover: {hover_md}"
    );

    let buggy_z3_src = r#"export const start: { n: number } = { n: 0 };
export function invariant(s: { n: number }): boolean { return s.n >= 0; }
export function handle(s: { n: number }, msg: { delta: number }): [{ n: number }, number] {
  const next = s.n + msg.delta;
  return [{ n: next }, next];
}
"#;
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":{},"version":3}},"contentChanges":[{{"text":{}}}]}}}}"#,
            json_escape(&uri),
            json_escape(buggy_z3_src),
        )))
        .unwrap();
    let _z3_diag = read_lsp_until(&mut reader, |m| {
        m.get("method").and_then(JsonVal::as_str) == Some("textDocument/publishDiagnostics")
            && m.get("params")
                .and_then(|p| p.get("diagnostics"))
                .and_then(JsonVal::as_arr)
                .is_some_and(|ds| {
                    ds.iter()
                        .any(|d| d.get("source").and_then(JsonVal::as_str) == Some("tts-prove"))
                })
    });
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{{"textDocument":{{"uri":{}}},"position":{{"line":1,"character":10}}}}}}"#,
            json_escape(&uri),
        )))
        .unwrap();
    let hover_z3 = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(4)
    });
    let hover_z3_md = hover_z3
        .get("result")
        .unwrap()
        .get("contents")
        .unwrap()
        .get("value")
        .unwrap()
        .as_str()
        .unwrap();
    assert!(
        hover_z3_md.contains("FALSIFIED") && hover_z3_md.contains("counterexample state"),
        "expected cached Z3 counterexample in hover: {hover_z3_md}"
    );

    let loop_src = r#"export const start: { total: number } = { total: 0 };
export function invariant(s: { total: number }): boolean { return s.total >= 0; }
export function handle(s: { total: number }, msg: { n: number }): [{ total: number }, number] {
  if (!Number.isInteger(msg.n) || msg.n < 0) return [s, s.total];
  let rem = msg.n;
  let acc = s.total;
  while (rem > 0) {
    acc = acc + 1;
    rem = rem - 1;
  }
  return [{ total: acc }, acc];
}
"#;
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":{},"version":4}},"contentChanges":[{{"text":{}}}]}}}}"#,
            json_escape(&uri),
            json_escape(loop_src),
        )))
        .unwrap();
    let _loop_diag = read_lsp_until(&mut reader, |m| {
        m.get("method").and_then(JsonVal::as_str) == Some("textDocument/publishDiagnostics")
            && m.get("params")
                .and_then(|p| p.get("diagnostics"))
                .and_then(JsonVal::as_arr)
                .is_some_and(|ds| {
                    ds.iter().any(|d| {
                        d.get("source").and_then(JsonVal::as_str) == Some("tts-prove")
                            && d.get("message")
                                .and_then(JsonVal::as_str)
                                .is_some_and(|s| s.contains("@invariant"))
                    })
                })
    });
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","id":5,"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":{}}},"range":{{"start":{{"line":6,"character":0}},"end":{{"line":6,"character":15}}}},"context":{{"diagnostics":[]}}}}}}"#,
            json_escape(&uri),
        )))
        .unwrap();
    let inv_ca = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(5)
    });
    let inv_actions = inv_ca.get("result").unwrap().as_arr().unwrap();
    let insert_text = inv_actions
        .iter()
        .find_map(|a| {
            let t = a.get("title").and_then(JsonVal::as_str)?;
            t.starts_with("Insert /** @invariant ").then(|| {
                a.get("edit")?
                    .get("changes")?
                    .get(&uri)?
                    .as_arr()?
                    .first()?
                    .get("newText")?
                    .as_str()
                    .map(str::to_string)
            })?
        })
        .expect("expected @invariant Quick Fix action");
    assert!(insert_text.starts_with("  /** @invariant ") && insert_text.ends_with(" */\n"));

    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didClose","params":{{"textDocument":{{"uri":{}}}}}}}"#,
            json_escape(&uri),
        )))
        .unwrap();
    let _closed = read_lsp_until(&mut reader, |m| {
        m.get("method").and_then(JsonVal::as_str) == Some("textDocument/publishDiagnostics")
            && m.get("params")
                .and_then(|p| p.get("diagnostics"))
                .and_then(JsonVal::as_arr)
                .is_some_and(<[JsonVal]>::is_empty)
    });

    stdin
        .write_all(&lsp_frame(
            r#"{"jsonrpc":"2.0","id":99,"method":"shutdown","params":null}"#,
        ))
        .unwrap();
    let _shut = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(99)
    });
    stdin
        .write_all(&lsp_frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    drop(stdin);
    assert_eq!(child.wait_status(), 0);
}

#[test]
fn lsp_works_without_z3_present() {
    let dir = TempDir::new("lsp-no-z3");
    let empty_home = dir.0.join("empty-home");
    fs::create_dir_all(&empty_home).unwrap();
    let file_path = dir.0.join("actor.ts");
    let uri = path_to_file_uri(&file_path);
    let src = "export const start = 0;\nexport function handle(s: number, m: number): [number, boolean] { return [s, s == m]; }\n";
    fs::write(&file_path, src).unwrap();

    let mut child = ChildGuard::new(
        Command::new(TTS)
            .arg("lsp")
            .env("PATH", "")
            .env("HOME", &empty_home)
            .env("TTS_Z3", "/nonexistent/z3")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.as_mut().stdin.take().unwrap();
    let mut reader = BufReader::new(child.as_mut().stdout.take().unwrap());

    stdin
        .write_all(&lsp_frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"capabilities":{}}}"#,
        ))
        .unwrap();
    let _ = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(1)
    });
    stdin
        .write_all(&lsp_frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":{},"languageId":"typescript","version":1,"text":{}}}}}}}"#,
            json_escape(&uri),
            json_escape(src),
        )))
        .unwrap();
    let diag = read_lsp_until(&mut reader, |m| {
        m.get("method").and_then(JsonVal::as_str) == Some("textDocument/publishDiagnostics")
    });
    assert!(
        !diag
            .get("params")
            .unwrap()
            .get("diagnostics")
            .unwrap()
            .as_arr()
            .unwrap()
            .is_empty()
    );
    stdin
        .write_all(&lsp_frame(
            r#"{"jsonrpc":"2.0","id":2,"method":"shutdown","params":null}"#,
        ))
        .unwrap();
    let _ = read_lsp_until(&mut reader, |m| {
        m.get("id").and_then(JsonVal::as_u64) == Some(2)
    });
    stdin
        .write_all(&lsp_frame(r#"{"jsonrpc":"2.0","method":"exit"}"#))
        .unwrap();
    drop(stdin);
    assert_eq!(child.wait_status(), 0);
}

#[test]
fn attest_full_lifecycle_rotation_box_tamper_matrix_and_sighup_fail_closed() {
    let dir = TempDir::new("attest-full");
    let (sk1, pk1) = keygen_pair();
    let (_sk2, pk2) = keygen_pair();

    let lib_dir = dir.0.join("lib");
    fs::create_dir_all(&lib_dir).unwrap();
    let calc_path = lib_dir.join("calc.ts");
    fs::write(
        &calc_path,
        "export function safeAdd(a: number, b: number): number { return b >= 0 ? a + b : a; }\n",
    )
    .unwrap();

    let actor_path = dir.0.join("actor.ts");
    fs::write(
        &actor_path,
        r#"import { safeAdd } from "./lib/calc.ts";
export const start: { count: number } = { count: 0 };
export function invariant(s: { count: number }): boolean { return s.count >= 0; }
export function handle(
  s: { count: number },
  input: { from: "caller"; msg: { add: number } } | { from: "http"; method: string; path: string; body: string },
): [{ count: number }, { reply: number } | { reply: { status: number; body: string } }] {
  if (input.from === "http") {
    return [s, { reply: { status: 200, body: "ok" } }];
  }
  const next = safeAdd(s.count, input.msg.add);
  return [{ count: next }, { reply: next }];
}
"#,
    )
    .unwrap();

    let (installed_box, stamp) = install_zero_dep_fetch_box(&dir.0);
    let osv_clean = dir.0.join("osv-clean.json");
    fs::write(&osv_clean, r#"{"results":[]}"#).unwrap();

    let manifest_path = dir.0.join("manifest.json");
    let manifest_text = format!(
        r#"{{"boxes":[{{"name":"web","folder":"box-installed","lockfile":"{stamp}","grant":{{"read":[],"write":[],"env":[],"net":false}}}}],"processes":[{{"name":"actor","program":"actor.ts","boxes":["web"]}}],"listen":[{{"name":"http","bind":"127.0.0.1:0","to":"actor"}},{{"name":"admin","bind":"127.0.0.1:0","mode":"admin"}}]}}"#
    );
    fs::write(&manifest_path, &manifest_text).unwrap();

    let att_path = dir.0.join("proof.att.json");
    let offline_refused = Command::new(TTS_BOX)
        .args(["attest", "--offline"])
        .arg(&manifest_path)
        .arg(format!("--out={}", att_path.display()))
        .env("TTS_ATTEST_SIGNING_KEY", &sk1)
        .output()
        .unwrap();
    assert_eq!(offline_refused.status.code(), Some(2));
    assert!(!att_path.exists());

    let attest_ok = Command::new(TTS_BOX)
        .arg("attest")
        .arg(&manifest_path)
        .arg(format!("--out={}", att_path.display()))
        .arg(format!("--osv-file={}", osv_clean.display()))
        .env("TTS_ATTEST_SIGNING_KEY", &sk1)
        .output()
        .unwrap();
    assert_eq!(
        attest_ok.status.code(),
        Some(0),
        "attest failed: {}",
        String::from_utf8_lossy(&attest_ok.stderr)
    );
    let att_raw = fs::read_to_string(&att_path).unwrap();
    let att_json = parse_json(&att_raw).unwrap();
    assert_eq!(
        att_json.get("format").and_then(JsonVal::as_str),
        Some("tts-proof-attestation-v1")
    );
    assert_eq!(
        att_json.get("verdict").and_then(JsonVal::as_str),
        Some("VERIFIED")
    );
    assert!(att_json.get("modules").unwrap().get("actor.ts").is_some());
    assert!(
        att_json
            .get("modules")
            .unwrap()
            .get("lib/calc.ts")
            .is_some()
    );

    let pk1_file = dir.0.join("pub1.key");
    fs::write(&pk1_file, format!("{pk1}\n")).unwrap();
    let db_ok = dir.0.join("ok.db");
    let ok_host = Command::new(TTS_BOX)
        .arg("host")
        .arg(format!("--db={}", db_ok.display()))
        .arg(format!("--require-attest={}", att_path.display()))
        .arg(format!("--attest-pubkey={}", pk1_file.display()))
        .arg(&manifest_path)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ok_guard = ChildGuard::new(ok_host);
    ok_guard
        .as_mut()
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"id\":1,\"op\":\"send\",\"to\":\"actor\",\"msg\":{\"add\":7}}\n")
        .unwrap();
    let mut ok_out = String::new();
    ok_guard
        .as_mut()
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut ok_out)
        .unwrap();
    assert_eq!(ok_guard.wait_status(), 0);
    assert_eq!(
        parse_json(ok_out.trim())
            .unwrap()
            .get("reply")
            .and_then(JsonVal::as_u64),
        Some(7)
    );

    let db_rot = dir.0.join("rot.db");
    let rot_child = Command::new(TTS_BOX)
        .arg("host")
        .arg(format!("--db={}", db_rot.display()))
        .arg(format!("--require-attest={}", att_path.display()))
        .arg(&manifest_path)
        .env("TTS_ATTEST_PUBKEY", &pk2)
        .env("TTS_ATTEST_PREV_PUBKEY", &pk1)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut rot_guard = ChildGuard::new(rot_child);
    rot_guard
        .as_mut()
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"id\":1,\"op\":\"send\",\"to\":\"actor\",\"msg\":{\"add\":3}}\n")
        .unwrap();
    let mut rot_out = String::new();
    rot_guard
        .as_mut()
        .stdout
        .take()
        .unwrap()
        .read_to_string(&mut rot_out)
        .unwrap();
    assert_eq!(rot_guard.wait_status(), 0);
    assert_eq!(
        parse_json(rot_out.trim())
            .unwrap()
            .get("reply")
            .and_then(JsonVal::as_u64),
        Some(3)
    );

    let assert_fail_closed = |label: &str, att: &Path, pub_env: Option<&str>| {
        let db = dir.0.join(format!("tamper-{label}.db"));
        let lf = dir.0.join(format!("tamper-{label}.listen"));
        let mut cmd = Command::new(TTS_BOX);
        cmd.arg("serve")
            .arg(format!("--db={}", db.display()))
            .arg(format!("--require-attest={}", att.display()))
            .arg(&manifest_path)
            .env("TTS_BOX_LISTEN_FILE", &lf)
            .env_remove("TTS_ATTEST_PUBKEY")
            .env_remove("TTS_ATTEST_PREV_PUBKEY")
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        if let Some(pk) = pub_env {
            cmd.env("TTS_ATTEST_PUBKEY", pk);
        }
        let mut child = ChildGuard::new(cmd.spawn().unwrap());
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(st) = child.as_mut().try_wait().unwrap() {
                break Some(st);
            }
            if Instant::now() >= deadline {
                break None;
            }
            thread::sleep(Duration::from_millis(15));
        };
        let Some(st) = status else {
            panic!(
                "tamper case {label} booted instead of failing closed (db={}, listen={})",
                db.exists(),
                lf.exists()
            );
        };
        let mut stderr = String::new();
        let _ = child
            .as_mut()
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr);
        assert_eq!(
            st.code(),
            Some(2),
            "tamper case {label} must fail closed with exit 2; stderr={stderr}"
        );
        assert!(!db.exists(), "tamper case {label} must not create WAL DB");
        assert!(!lf.exists(), "tamper case {label} must not bind listener");
    };

    assert_fail_closed("missing-pubkey", &att_path, None);
    assert_fail_closed("wrong-pubkey", &att_path, Some(&pk2));

    let bad_att = dir.0.join("bad.att.json");
    let orig_sig = att_json.get("signature").unwrap().as_str().unwrap();
    let mut flipped_sig = orig_sig.as_bytes().to_vec();
    flipped_sig[0] = if flipped_sig[0] == b'A' { b'B' } else { b'A' };
    let bad_att_raw = att_raw.replacen(orig_sig, std::str::from_utf8(&flipped_sig).unwrap(), 1);
    fs::write(&bad_att, bad_att_raw).unwrap();
    assert_fail_closed("sig-flip", &bad_att, Some(&pk1));

    let orig_calc = fs::read_to_string(&calc_path).unwrap();
    fs::write(&calc_path, format!("{orig_calc} ")).unwrap();
    assert_fail_closed("transitive-module-flip", &att_path, Some(&pk1));
    fs::write(&calc_path, &orig_calc).unwrap();

    let box_route = installed_box.join("app/routes.ts");
    let orig_route = fs::read_to_string(&box_route).unwrap();
    fs::write(&box_route, format!("{orig_route} ")).unwrap();
    assert_fail_closed("box-app-flip", &att_path, Some(&pk1));
    fs::write(&box_route, &orig_route).unwrap();

    fs::write(&manifest_path, format!("{manifest_text}\n")).unwrap();
    assert_fail_closed("manifest-flip", &att_path, Some(&pk1));
    fs::write(&manifest_path, &manifest_text).unwrap();

    let vuln_box = dir.0.join("vuln-box");
    fs::create_dir_all(&vuln_box).unwrap();
    fs::write(
        vuln_box.join("package.json"),
        r#"{"name":"vuln-box","version":"1.0.0","private":true,"dependencies":{"demo-lib":"1.0.0"}}"#,
    )
    .unwrap();
    let vuln_lock = r#"{"name":"vuln-box","version":"1.0.0","lockfileVersion":3,"requires":true,"packages":{"":{"name":"vuln-box","version":"1.0.0","dependencies":{"demo-lib":"1.0.0"}},"node_modules/demo-lib":{"version":"1.0.0","resolved":"https://registry.npmjs.org/demo-lib/-/demo-lib-1.0.0.tgz","integrity":"sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="}}}"#;
    fs::write(vuln_box.join("package-lock.json"), vuln_lock).unwrap();
    let vuln_stamp = sha256_hex(vuln_lock.as_bytes());
    fs::write(dir.0.join("vuln-box.stamp"), format!("{vuln_stamp}\n")).unwrap();
    let vuln_manifest = dir.0.join("vuln-manifest.json");
    fs::write(
        &vuln_manifest,
        format!(
            r#"{{"boxes":[{{"name":"v","folder":"vuln-box","lockfile":"{vuln_stamp}","grant":{{"read":[],"write":[],"env":[],"net":false}}}}],"processes":[{{"name":"actor","program":"actor.ts","boxes":["v"]}}]}}"#
        ),
    )
    .unwrap();
    let osv_bad = dir.0.join("osv-bad.json");
    fs::write(
        &osv_bad,
        r#"{"results":[{"vulns":[{"id":"GHSA-test-0001"}]}]}"#,
    )
    .unwrap();
    let bad_osv_att = dir.0.join("bad-osv.att.json");
    let attest_osv_fail = Command::new(TTS_BOX)
        .arg("attest")
        .arg(&vuln_manifest)
        .arg(format!("--out={}", bad_osv_att.display()))
        .arg(format!("--osv-file={}", osv_bad.display()))
        .env("TTS_ATTEST_SIGNING_KEY", &sk1)
        .output()
        .unwrap();
    assert_eq!(
        attest_osv_fail.status.code(),
        Some(1),
        "stderr={}",
        String::from_utf8_lossy(&attest_osv_fail.stderr)
    );
    assert!(!bad_osv_att.exists());

    let buggy_actor = dir.0.join("buggy.ts");
    fs::write(
        &buggy_actor,
        "export const start: { n: number } = { n: 0 };\nexport function invariant(s: { n: number }): boolean { return s.n >= 0; }\nexport function handle(s: { n: number }, msg: { d: number }): [{ n: number }, number] { return [{ n: s.n + msg.d }, 0]; }\n",
    )
    .unwrap();
    let buggy_manifest = dir.0.join("buggy-manifest.json");
    fs::write(
        &buggy_manifest,
        r#"{"processes":[{"name":"b","program":"buggy.ts"}]}"#,
    )
    .unwrap();
    let buggy_att = dir.0.join("buggy.att.json");
    let attest_z3_fail = Command::new(TTS_BOX)
        .args(["attest", "--offline"])
        .arg(&buggy_manifest)
        .arg(format!("--out={}", buggy_att.display()))
        .env("TTS_ATTEST_SIGNING_KEY", &sk1)
        .output()
        .unwrap();
    assert_eq!(attest_z3_fail.status.code(), Some(1));
    assert!(!buggy_att.exists());

    let guard_manifest = dir.0.join("guard-manifest.json");
    let guard_text = format!(
        r#"{{"boxes":[{{"name":"web","folder":"box-installed","lockfile":"{stamp}","grant":{{"read":[],"write":["{}"],"env":[],"net":false}}}}],"processes":[{{"name":"actor","program":"actor.ts","boxes":["web"]}}]}}"#,
        dir.0.display()
    );
    fs::write(&guard_manifest, &guard_text).unwrap();
    let guard_att = dir.0.join("guard.att.json");
    assert_eq!(
        Command::new(TTS_BOX)
            .arg("attest")
            .arg(&guard_manifest)
            .arg(format!("--out={}", guard_att.display()))
            .arg(format!("--osv-file={}", osv_clean.display()))
            .env("TTS_ATTEST_SIGNING_KEY", &sk1)
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let guard_db = dir.0.join("guard.db");
    let guard_refused = Command::new(TTS_BOX)
        .arg("host")
        .arg(format!("--db={}", guard_db.display()))
        .arg(format!("--require-attest={}", guard_att.display()))
        .arg(format!("--attest-pubkey={}", pk1_file.display()))
        .arg(&guard_manifest)
        .output()
        .unwrap();
    assert_eq!(guard_refused.status.code(), Some(2));
    assert!(!guard_db.exists());

    let listen_file = dir.0.join("serve.listen");
    let mut serve = ChildGuard::new(
        Command::new(TTS_BOX)
            .arg("serve")
            .arg(format!("--require-attest={}", att_path.display()))
            .arg(&manifest_path)
            .env("TTS_ATTEST_PUBKEY", &pk1)
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    );
    let mut admin_addr = String::new();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(text) = fs::read_to_string(&listen_file)
            && let Ok(j) = parse_json(text.trim())
            && let Some(addr) = j.get("admin").and_then(JsonVal::as_str)
        {
            admin_addr = addr.to_string();
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        !admin_addr.is_empty(),
        "serve did not publish admin listener"
    );

    let fetch_metrics = || -> String {
        let mut s = TcpStream::connect(&admin_addr).unwrap();
        s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        resp
    };

    let initial_metrics = fetch_metrics();
    assert!(
        initial_metrics.contains("tts_box_reloads_total 0"),
        "initial metrics: {initial_metrics}"
    );

    let pid = serve.as_mut().id() as i32;
    // SAFETY: `pid` is the live child process owned by `serve`; `SIGHUP` requests config reload.
    unsafe {
        assert_eq!(libc::kill(pid, libc::SIGHUP), 0);
    }
    let mut last_metrics = String::new();
    let mut ok_reloaded = false;
    for _ in 0..50 {
        last_metrics = fetch_metrics();
        if last_metrics.contains("tts_box_reloads_total 1") {
            ok_reloaded = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        ok_reloaded,
        "expected clean SIGHUP reload when manifest unchanged; metrics={last_metrics}"
    );

    fs::write(&manifest_path, format!("{manifest_text}\n")).unwrap();
    // SAFETY: `pid` is the live child process owned by `serve`; `SIGHUP` tests attested reload refusal.
    unsafe {
        assert_eq!(libc::kill(pid, libc::SIGHUP), 0);
    }
    let mut fail_recorded = false;
    for _ in 0..50 {
        last_metrics = fetch_metrics();
        if last_metrics.contains("tts_box_reload_failures_total 1") {
            fail_recorded = true;
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(
        fail_recorded,
        "expected SIGHUP manifest mutation to fail closed; metrics={last_metrics}"
    );

    let taint_actor = dir.0.join("taint_leak.ts");
    fs::write(
        &taint_actor,
        "export type Secret = string & { readonly __label?: \"secret\" };\nexport const start: number = 0;\nexport function handle(s: number, msg: { from: \"caller\"; msg: { tok: Secret } }): [number, { reply: string }] { return [s, { reply: msg.msg.tok }]; }\n",
    )
    .unwrap();
    let taint_manifest = dir.0.join("taint-manifest.json");
    fs::write(
        &taint_manifest,
        r#"{"processes":[{"name":"leak","program":"taint_leak.ts"}]}"#,
    )
    .unwrap();
    let taint_att = dir.0.join("taint.att.json");
    let taint_out = Command::new(TTS_BOX)
        .args(["attest", "--offline"])
        .arg(&taint_manifest)
        .arg(format!("--out={}", taint_att.display()))
        .env("TTS_ATTEST_SIGNING_KEY", &sk1)
        .output()
        .unwrap();
    assert_eq!(
        taint_out.status.code(),
        Some(1),
        "taint attest stderr: {}",
        String::from_utf8_lossy(&taint_out.stderr)
    );
    assert!(!taint_att.exists());

    let no_key = Command::new(TTS_BOX)
        .args(["attest", "--offline"])
        .arg(&taint_manifest)
        .arg(format!("--out={}", taint_att.display()))
        .env_remove("TTS_ATTEST_SIGNING_KEY")
        .output()
        .unwrap();
    assert_eq!(no_key.status.code(), Some(2));

    let bad_stamp_manifest = dir.0.join("bad-stamp-manifest.json");
    fs::write(
        &bad_stamp_manifest,
        format!(
            r#"{{"boxes":[{{"name":"web","folder":"box-installed","lockfile":"{}","grant":{{"read":[],"write":[],"env":[],"net":false}}}}],"processes":[{{"name":"actor","program":"actor.ts","boxes":["web"]}}]}}"#,
            "0".repeat(64)
        ),
    )
    .unwrap();
    assert_eq!(
        Command::new(TTS_BOX)
            .arg("attest")
            .arg(&bad_stamp_manifest)
            .arg(format!("--out={}", dir.0.join("bs.att").display()))
            .arg(format!("--osv-file={}", osv_clean.display()))
            .env("TTS_ATTEST_SIGNING_KEY", &sk1)
            .output()
            .unwrap()
            .status
            .code(),
        Some(2)
    );

    let noncanon = dir.0.join("noncanon.att.json");
    fs::write(&noncanon, format!(" {att_raw}")).unwrap();
    assert_fail_closed("non-canonical-json", &noncanon, Some(&pk1));

    let bad_utf8 = dir.0.join("bad-utf8.att.json");
    fs::write(&bad_utf8, [0xffu8, 0xfe]).unwrap();
    assert_fail_closed("bad-utf8-att", &bad_utf8, Some(&pk1));

    let missing_prev = Command::new(TTS_BOX)
        .arg("host")
        .arg(format!("--require-attest={}", att_path.display()))
        .arg("--attest-prev-pubkey-env=MISSING_PREV_ENV")
        .arg(&manifest_path)
        .env("TTS_ATTEST_PUBKEY", &pk1)
        .env_remove("MISSING_PREV_ENV")
        .output()
        .unwrap();
    assert_eq!(missing_prev.status.code(), Some(2));
}
