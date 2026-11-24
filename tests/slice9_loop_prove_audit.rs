#[path = "common/boxes.rs"]
mod boxes;
mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use boxes::BOX;
use common::{Session, TTS};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("tts-s9-pa-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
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

fn write_file(dir: &Path, rel: &str, content: &str) -> PathBuf {
    let p = dir.join(rel);
    if let Some(parent) = p.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(&p, content).unwrap();
    p
}

#[test]
fn prove_verifies_corpus_loop_invariant_explicit_and_automatic_and_runs_corpus() {
    let dir = TempDir::new("corpus-loop");
    let cert = dir.path().join("loop-cert.md");

    let out = Command::new(TTS)
        .args([
            "prove",
            "--unwind=2",
            &format!("--cert={}", cert.display()),
            "corpus/loop_invariant.ts",
        ])
        .output()
        .expect("run tts prove on corpus/loop_invariant.ts");

    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("tts prove: VERIFIED"), "stdout: {stdout}");

    let md = fs::read_to_string(&cert).unwrap();
    assert!(md.contains("- **Verdict**: **VERIFIED**"), "md:\n{md}");
    assert!(
        md.contains("| `loop_invariant` | `loop_invariant` |"),
        "md:\n{md}"
    );
    assert!(
        md.contains("### Inductive Loop Invariants (Floyd-Hoare)"),
        "md:\n{md}"
    );
    assert!(md.contains("explicit (@invariant)"), "md:\n{md}");
    assert!(md.contains("automatic (bounded counter)"), "md:\n{md}");

    // Execute `corpus/loop_invariant.jsonl` against `corpus/loop_invariant.ts` for runtime parity & coverage:
    let script = fs::read_to_string("corpus/loop_invariant.jsonl").unwrap();
    let mut sess = Session::start(&[], &[Path::new("corpus/loop_invariant.ts")]);
    for line in script.lines().filter(|l| !l.trim().is_empty()) {
        let reply = sess.ask(line);
        assert!(
            reply.contains(r#""ok":true"#)
                || reply.contains(r#""reply":"#)
                || reply.contains(r#""state":"#)
                || reply.contains(r#""bad_message""#),
            "unexpected reply for {line}: {reply}"
        );
    }
}

#[test]
fn prove_handles_async_workflow_loops_and_catches_post_await_bugs() {
    let dir = TempDir::new("async-loop");

    // 1. `contract/smoke/async_workflow.ts`: `@invariant i >= 0 && i <= msg.nums.length` proves `loop_invariant`
    // and `handle_no_panic` even at `--unwind=2`, while catching the smoke file's unguarded `adjust` delta!
    let smoke_cert = dir.path().join("smoke-async-cert.md");
    let smoke_out = Command::new(TTS)
        .args([
            "prove",
            "--unwind=2",
            &format!("--cert={}", smoke_cert.display()),
            "contract/smoke/async_workflow.ts",
        ])
        .output()
        .unwrap();
    assert_eq!(smoke_out.status.code(), Some(1));
    let smoke_md = fs::read_to_string(&smoke_cert).unwrap();
    assert!(
        smoke_md.contains("| `async_workflow` | `loop_invariant` | 1 | **PROVED** |"),
        "expected async_workflow loop_invariant PROVED:\n{smoke_md}"
    );
    assert!(
        smoke_md.contains("| `async_workflow` | `handle_no_panic` |")
            && smoke_md.contains("**PROVED**"),
        "expected handle_no_panic PROVED:\n{smoke_md}"
    );
    assert!(
        !smoke_md.contains("UNPROVED"),
        "must not hit --unwind=2 UNPROVED on annotated async loop:\n{smoke_md}"
    );

    // 2. Guarded async workflow with `await` inside `/** @invariant ... */` loop proves `VERIFIED` at `--unwind=2`:
    let guarded_async = write_file(
        dir.path(),
        "guarded_async.ts",
        r#"
type BoxAns = { readonly ok: number } | { readonly error: string };
type TimerAns = { readonly ok: true } | { readonly error: string };
interface Caps {
  ask(box: "calc", fn: "scale", args: [number, number]): Promise<BoxAns>;
  timer(afterMs: number): Promise<TimerAns>;
}
interface State { total: number; runs: number }
type EntryMsg =
  | { readonly kind: "batch"; readonly nums: number[]; readonly factor: number }
  | { readonly kind: "adjust"; readonly delta: number };

export const start: State = { total: 0, runs: 0 };

export function invariant(s: State): boolean {
  return Number.isInteger(s.total) && s.total >= 0 && s.total <= 1000000000 && Number.isInteger(s.runs) && s.runs >= 0 && s.runs <= 1000000000;
}

export async function handle(
  state: State,
  msg: EntryMsg,
  caps: Caps,
): Promise<[State, { readonly reply: number | string }]> {
  if (msg.kind === "adjust") {
    if (Number.isInteger(msg.delta) && msg.delta >= 0 && state.total + msg.delta <= 1000000000) {
      state.total += msg.delta;
    }
    return [state, { reply: state.total }];
  }
  let sum = 0;
  /**
   * @invariant i >= 0 && i <= msg.nums.length
   * @invariant Number.isInteger(sum) && sum >= 0 && sum <= 1000000000
   */
  for (let i = 0; i < msg.nums.length; i++) {
    const item = msg.nums[i] ?? 0;
    const scaled = await caps.ask("calc", "scale", [item, msg.factor]);
    if ("error" in scaled) {
      await caps.timer(5);
      return [state, { reply: "err:" + scaled.error }];
    }
    if (Number.isInteger(scaled.ok) && scaled.ok > 0 && sum + scaled.ok <= 1000000000) {
      sum += scaled.ok;
    }
  }
  const wait = await caps.timer(1);
  if ("error" in wait) {
    return [state, { reply: "timer_err" }];
  }
  const nextTotal = state.total + sum <= 1000000000 ? state.total + sum : 1000000000;
  const nextRuns = state.runs + 1 <= 1000000000 ? state.runs + 1 : 1000000000;
  return [{ total: nextTotal, runs: nextRuns }, { reply: nextTotal }];
}
"#,
    );
    let ga_cert = dir.path().join("ga-cert.md");
    let ga_out = Command::new(TTS)
        .args([
            "prove",
            "--unwind=2",
            &format!("--cert={}", ga_cert.display()),
            guarded_async.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(
        ga_out.status.code(),
        Some(0),
        "guarded_async failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&ga_out.stdout),
        String::from_utf8_lossy(&ga_out.stderr)
    );

    // 3. Post-await invariant bug MUST be caught by lowered async step continuation!
    let post_await_bug = write_file(
        dir.path(),
        "post_await_bug.ts",
        r#"
interface Caps { timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: string }>; }
export const start: number = 10;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, msg: { readonly n: number }, caps: Caps): Promise<[number, number]> {
  await caps.timer(5);
  return [-1, msg.n];
}
"#,
    );
    let pab_out = Command::new(TTS)
        .args(["prove", post_await_bug.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(pab_out.status.code(), Some(1));
    let pab_err = String::from_utf8_lossy(&pab_out.stderr);
    assert!(
        pab_err.contains("FALSIFIED obligation inductive_invariant"),
        "expected post-await bug caught:\n{pab_err}"
    );
}

#[test]
fn prove_falsifies_invalid_initiation_and_consecution_loop_invariants_negative_control() {
    let dir = TempDir::new("neg-loop");

    // 1. Initiation failure: `i > 0` is false on loop entry (`i = 0`)!
    let bad_init = write_file(
        dir.path(),
        "bad_init.ts",
        r#"export const start: number = 0;
export function handle(state: number, msg: { readonly nums: number[] }): [number, number] {
  let sum = 0;
  /** @invariant i > 0 */
  for (let i = 0; i < msg.nums.length; i++) {
    sum += msg.nums[i] ?? 0;
  }
  return [state, sum];
}
"#,
    );
    let init_out = Command::new(TTS)
        .args(["prove", bad_init.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(1));
    let init_err = String::from_utf8_lossy(&init_out.stderr);
    assert!(
        init_err.contains("FALSIFIED obligation loop_invariant")
            && init_err.contains("initiation falsified")
            && init_err.contains("bad_init.ts:4:3")
            && init_err.contains("state:")
            && init_err.contains("msg:"),
        "unexpected initiation failure output:\n{init_err}"
    );

    // 2. Consecution failure: `sum <= 10` holds at entry (`sum = 0`), fails across loop body!
    let bad_cons = write_file(
        dir.path(),
        "bad_cons.ts",
        r#"export const start: number = 0;
export function handle(state: number, msg: { readonly nums: number[] }): [number, number] {
  let sum = 0;
  /** @invariant i >= 0 && i <= msg.nums.length && sum <= 10 */
  for (let i = 0; i < msg.nums.length; i++) {
    const v = msg.nums[i] ?? 0;
    if (v > 0) {
      sum += v;
    }
  }
  return [state, sum];
}
"#,
    );
    let cons_out = Command::new(TTS)
        .args(["prove", bad_cons.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(cons_out.status.code(), Some(1));
    let cons_err = String::from_utf8_lossy(&cons_out.stderr);
    assert!(
        cons_err.contains("FALSIFIED obligation loop_invariant")
            && cons_err.contains("consecution falsified")
            && cons_err.contains("bad_cons.ts:4:3")
            && cons_err.contains("state:")
            && cons_err.contains("msg:"),
        "unexpected consecution failure output:\n{cons_err}"
    );

    // 3. Impure `@invariant` (`i++`) is refused at compile time with status 2:
    let bad_mut = write_file(
        dir.path(),
        "bad_mut.ts",
        "export const start = 0;\nexport function handle(s: number, m: { n: number }): [number, number] {\n  let i = 0;\n  /** @invariant i++ >= 0 */\n  while (i < m.n) { i++; }\n  return [s, i];\n}\n",
    );
    let mut_out = Command::new(TTS)
        .args(["prove", bad_mut.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(mut_out.status.code(), Some(2));
}
const VALID_PKG_JSON: &str = r#"{
  "name": "audit-box",
  "private": true,
  "dependencies": {
    "@scope/alpha": "1.2.3"
  }
}
"#;

const VALID_LOCK_JSON: &str = r#"{
  "name": "audit-box",
  "lockfileVersion": 3,
  "requires": true,
  "packages": {
    "": {
      "name": "audit-box",
      "dependencies": {
        "@scope/alpha": "1.2.3"
      }
    },
    "node_modules/zeta-util": {
      "version": "2.0.1",
      "resolved": "https://registry.npmjs.org/zeta-util/-/zeta-util-2.0.1.tgz",
      "integrity": "sha512-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
    },
    "node_modules/@scope/alpha": {
      "version": "1.2.3",
      "resolved": "https://registry.npmjs.org/@scope/alpha/-/alpha-1.2.3.tgz",
      "integrity": "sha512-BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=="
    }
  }
}
"#;

#[test]
fn tts_box_audit_offline_osv_file_loopback_osv_url_and_refusals() {
    let dir = TempDir::new("audit");
    let src_clean = dir.path().join("clean-src");
    write_file(&src_clean, "package.json", VALID_PKG_JSON);
    write_file(&src_clean, "package-lock.json", VALID_LOCK_JSON);

    // 1. `--offline` on valid lockfile -> exit 0, JSON summary on stdout, empty stderr
    let off = Command::new(BOX)
        .args(["audit", src_clean.to_str().unwrap(), "--offline"])
        .output()
        .unwrap();
    assert_eq!(
        off.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&off.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&off.stdout).trim(),
        r#"{"packages":2,"advisories":0,"offline":true}"#
    );
    assert!(off.stderr.is_empty());

    // 2. Clean `--osv-file` -> exit 0
    let clean_osv = write_file(dir.path(), "osv-clean.json", r#"{"results":[{},{}]}"#);
    let f_clean = Command::new(BOX)
        .args([
            "audit",
            src_clean.to_str().unwrap(),
            &format!("--osv-file={}", clean_osv.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(f_clean.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&f_clean.stdout).trim(),
        r#"{"packages":2,"advisories":0,"offline":false}"#
    );
    assert!(f_clean.stderr.is_empty());

    // 3. Planted OSV advisory in `--osv-file` (sorted order: `@scope/alpha@1.2.3` is index 0, `zeta-util@2.0.1` is index 1) -> exit 1
    let vuln_osv = write_file(
        dir.path(),
        "osv-vuln.json",
        r#"{"results":[
          {"vulns":[{"id":"MAL-2026-4242","summary":"Shai-Hulud postinstall exfiltration"}]},
          {"vulns":[{"id":"GHSA-9999-aaaa-bbbb","summary":"Prototype pollution in zeta-util"}]}
        ]}"#,
    );
    let f_vuln = Command::new(BOX)
        .args([
            "audit",
            src_clean.to_str().unwrap(),
            &format!("--osv-file={}", vuln_osv.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(f_vuln.status.code(), Some(1));
    assert_eq!(
        String::from_utf8_lossy(&f_vuln.stdout).trim(),
        r#"{"packages":2,"advisories":2,"offline":false}"#
    );
    let v_err = String::from_utf8_lossy(&f_vuln.stderr);
    assert!(
        v_err.contains(
            "tts-box audit: @scope/alpha@1.2.3: MAL-2026-4242 Shai-Hulud postinstall exfiltration"
        ) && v_err.contains(
            "tts-box audit: zeta-util@2.0.1: GHSA-9999-aaaa-bbbb Prototype pollution in zeta-util"
        ),
        "unexpected stderr:\n{v_err}"
    );

    // 4. Keyed `--osv-file` fixture format (`{"<name>@<version>":[...]}`) -> exit 1
    let keyed_osv = write_file(
        dir.path(),
        "osv-keyed.json",
        r#"{"zeta-util@2.0.1":[{"id":"CVE-2026-1111","summary":"ReDoS in parser"}]}"#,
    );
    let f_keyed = Command::new(BOX)
        .args([
            "audit",
            src_clean.to_str().unwrap(),
            &format!("--osv-file={}", keyed_osv.display()),
        ])
        .output()
        .unwrap();
    assert_eq!(f_keyed.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&f_keyed.stderr)
            .contains("tts-box audit: zeta-util@2.0.1: CVE-2026-1111 ReDoS in parser")
    );

    // 5. Local loopback HTTP `--osv-url` server: serves clean (200), advisory (200), and HTTP 500 error!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let responses = [
            (200u16, r#"{"results":[{},{}]}"#),
            (
                200u16,
                r#"{"results":[{},{"vulns":[{"id":"GHSA-loop-back-0001","summary":"Loopback advisory hit"}]}]}"#,
            ),
            (500u16, r#"{"error":"upstream"}"#),
        ];
        for (status, resp_body) in responses {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let hdr_end = loop {
                let n = stream.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let hdr_str = std::str::from_utf8(&buf[..hdr_end]).unwrap();
            assert!(hdr_str.starts_with("POST /v1/querybatch HTTP/1.1\r\n"));
            let cl: usize = hdr_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse().ok())
                        .flatten()
                })
                .unwrap_or(0);
            while buf.len() < hdr_end + cl {
                let n = stream.read(&mut chunk).unwrap();
                buf.extend_from_slice(&chunk[..n]);
            }
            let body_str = std::str::from_utf8(&buf[hdr_end..hdr_end + cl]).unwrap();
            assert_eq!(
                body_str,
                r#"{"queries":[{"package":{"name":"@scope/alpha","ecosystem":"npm"},"version":"1.2.3"},{"package":{"name":"zeta-util","ecosystem":"npm"},"version":"2.0.1"}]}"#
            );
            let wire = format!(
                "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                resp_body.len()
            );
            stream.write_all(wire.as_bytes()).unwrap();
        }
    });

    let url_flag = format!("--osv-url=http://{addr}/v1/querybatch");
    let u_clean = Command::new(BOX)
        .args(["audit", src_clean.to_str().unwrap(), &url_flag])
        .output()
        .unwrap();
    assert_eq!(u_clean.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&u_clean.stdout).trim(),
        r#"{"packages":2,"advisories":0,"offline":false}"#
    );

    let u_vuln = Command::new(BOX)
        .args(["audit", src_clean.to_str().unwrap(), &url_flag])
        .output()
        .unwrap();
    assert_eq!(u_vuln.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&u_vuln.stderr)
            .contains("tts-box audit: zeta-util@2.0.1: GHSA-loop-back-0001 Loopback advisory hit")
    );

    let u_500 = Command::new(BOX)
        .args(["audit", src_clean.to_str().unwrap(), &url_flag])
        .output()
        .unwrap();
    assert_eq!(u_500.status.code(), Some(2));
    assert!(u_500.stdout.is_empty());
    srv.join().unwrap();

    // 6. Malformed / unpinned lockfile & mutually exclusive / invalid flags -> exit 2, empty stdout, `tts-box: ...` on stderr
    let bad_lock_dir = dir.path().join("bad-lock");
    write_file(&bad_lock_dir, "package.json", VALID_PKG_JSON);
    write_file(
        &bad_lock_dir,
        "package-lock.json",
        &VALID_LOCK_JSON.replace("https://registry.npmjs.org/", "https://evil.example.com/"),
    );
    let bad_lock_out = Command::new(BOX)
        .args(["audit", bad_lock_dir.to_str().unwrap(), "--offline"])
        .output()
        .unwrap();
    assert_eq!(bad_lock_out.status.code(), Some(2));
    assert!(bad_lock_out.stdout.is_empty());
    assert!(String::from_utf8_lossy(&bad_lock_out.stderr).starts_with("tts-box: "));

    let osv_flag = format!("--osv-file={}", clean_osv.display());
    for bad_args in [
        vec!["audit"],
        vec![
            "audit",
            src_clean.to_str().unwrap(),
            "--offline",
            "--offline",
        ],
        vec!["audit", src_clean.to_str().unwrap(), "--offline", &osv_flag],
        vec!["audit", src_clean.to_str().unwrap(), "--offline", &url_flag],
        vec!["audit", src_clean.to_str().unwrap(), &osv_flag, &url_flag],
        vec!["audit", src_clean.to_str().unwrap(), "--unknown"],
        vec![
            "audit",
            src_clean.to_str().unwrap(),
            "--osv-url=http://example.com/v1/querybatch",
        ],
    ] {
        let out = Command::new(BOX).args(&bad_args).output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected status 2 for {bad_args:?}, got {:?}",
            out.status.code()
        );
        assert!(out.stdout.is_empty(), "non-empty stdout for {bad_args:?}");
        assert!(
            String::from_utf8_lossy(&out.stderr).starts_with("tts-box: ")
                || String::from_utf8_lossy(&out.stderr).starts_with("usage: "),
            "unexpected stderr for {bad_args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
}
