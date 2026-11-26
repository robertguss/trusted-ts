//! Slice 19 (`v0.19.0`, PR 19.2) Pre-1.0 Hardening Integration Suite:
//! 1. **Engine Differential Fuzzing vs Node 24 & Z3 Soundness**:
//!    - Deterministic seeded generator producing sync + async CPS TypeScript actors exercising
//!      `try`/`catch`/`finally` (sync + across `await`), `do..while`, `for..of`, `switch`,
//!      rest/default destructuring, `Map` mutations/iteration/spread/clear,
//!      `a.fill`/`a.with`/`a.sort`/`a.toSorted`/`reduceRight`/`flatMap`,
//!      `Object.assign`/`Object.is`/`Object.fromEntries`, UTF-16 surrogate pairs
//!      (`codePointAt`/`fromCodePoint`), and bitwise/shift/`**`/`Math.imul`/`Math.clz32`/
//!      `Math.pow`/`Math.sqrt`/`Math.sign`, asserting 100% byte-for-byte JSONL parity with
//!      `contract/node-driver.mjs` and zero panics across `--fuel=200`, `--fuel=500`, `--fuel=1000`.
//!    - Z3 `tts prove` soundness spot-checks verifying `VERIFIED` / `FALSIFIED` consistency against
//!      actual VM execution across fuzzed inputs.
//! 2. **`SIGKILL` Crash-Consistency & Online WAL Compaction Soak**:
//!    - Multi-cycle `tts-box serve --db=<file> --log-format=json` (`snapshotEvery: 5, compactEvery: 10`)
//!      serving concurrent HTTP turns + `Map` turns + multi-step async `timer` workflows, hard-killed
//!      via `SIGKILL` across online compaction boundaries, asserting `tts-box wal verify --json`
//!      (`ok: true`, `0` errors), `tts-box replay` zero-lost-write durability for every `200 OK`
//!      client turn, and seamless monotonic resume + uncommitted tail workflow re-drive on restart.
//! 3. **Edge & Resilience Chaos Fuzzing**:
//!    - Malformed HTTP/1.1 wire chaos against listeners configured with `allowCidrs` + `cors` +
//!      `auth` (`hmac-sha256` + `prevEnv`) + per-IP `rateLimit` (`maxKeys: 16`) + `maxBodyBytes`,
//!      verifying exact status codes, zero crashes, zero leaked secrets, bounded RSS, and healthy
//!      subsequent traffic.
//!    - Outbound `keepAlive` + `retry` + `circuitBreaker` + `SIGHUP` mTLS cert-rotation chaos soak
//!      against a fault-injecting upstream (`503`s, premature TCP `RST`, slow timeouts, recovery).

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::server::WebPkiClientVerifier;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
use tts::sim::manifest_spec::{JsonVal, parse_json};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const NODE_DRIVER: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/contract/node-driver.mjs");

struct SplitMix64(u64);

impl SplitMix64 {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range_usize(&mut self, upper_excl: usize) -> usize {
        assert!(upper_excl > 0);
        (self.next_u64() as usize) % upper_excl
    }

    fn range_i32(&mut self, lo: i32, hi_incl: i32) -> i32 {
        let span = (i64::from(hi_incl) - i64::from(lo) + 1) as u64;
        (i64::from(lo) + (self.next_u64() % span) as i64) as i32
    }

    fn bool_pct(&mut self, pct: u32) -> bool {
        (self.next_u64() % 100) < u64::from(pct)
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!("tts-s19-{tag}-{}-{id}", std::process::id()));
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

    fn id(&self) -> u32 {
        self.0.as_ref().expect("active child").id()
    }

    fn kill_sigkill(&mut self) -> (Vec<u8>, String) {
        let mut child = self.0.take().expect("active child");
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        // SAFETY: `child.id()` is our live unwaited child process; `SIGKILL` immediately
        // terminates it to simulate power-loss / kernel OOM crash without graceful flush.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGKILL);
        }
        let _ = child.wait();
        let mut out = Vec::new();
        let mut err = String::new();
        if let Some(mut s) = stdout {
            let _ = s.read_to_end(&mut out);
        }
        if let Some(mut s) = stderr {
            let _ = s.read_to_string(&mut err);
        }
        (out, err)
    }

    fn finish_sigterm(mut self) -> (Option<i32>, Vec<u8>, String) {
        let mut child = self.0.take().expect("active child");
        // SAFETY: `child.id()` is our live unwaited child process; `SIGTERM` initiates clean drain.
        unsafe {
            libc::kill(child.id() as libc::pid_t, libc::SIGTERM);
        }
        let mut out = Vec::new();
        let mut err = String::new();
        if let Some(mut s) = child.stdout.take() {
            s.read_to_end(&mut out).expect("read stdout");
        }
        if let Some(mut s) = child.stderr.take() {
            s.read_to_string(&mut err).expect("read stderr");
        }
        (child.wait().expect("wait child").code(), out, err)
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

#[derive(Debug)]
struct HttpResp {
    status: u16,
    headers: HashMap<String, String>,
    body: String,
}

fn read_http_response(stream: &mut TcpStream) -> Result<HttpResp, String> {
    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    if reader
        .read_line(&mut status_line)
        .map_err(|e| e.to_string())?
        == 0
    {
        return Err("EOF reading status line".to_string());
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .ok_or_else(|| format!("malformed status line: {status_line:?}"))?
        .parse()
        .map_err(|e: std::num::ParseIntError| e.to_string())?;
    let mut headers = HashMap::new();
    let mut content_len: Option<usize> = None;
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).map_err(|e| e.to_string())? == 0 {
            return Err("EOF in response headers".to_string());
        }
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            break;
        }
        let (k, v) = trimmed
            .split_once(':')
            .ok_or_else(|| format!("malformed header: {trimmed:?}"))?;
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim().to_string();
        if key == "content-length" {
            content_len = val.parse::<usize>().ok();
        }
        headers.insert(key, val);
    }
    let no_body = (100..200).contains(&status) || status == 204 || status == 304;
    let body_bytes = if no_body {
        Vec::new()
    } else if let Some(len) = content_len {
        let mut buf = vec![0u8; len];
        reader.read_exact(&mut buf).map_err(|e| e.to_string())?;
        buf
    } else {
        let mut buf = Vec::new();
        reader.read_to_end(&mut buf).map_err(|e| e.to_string())?;
        buf
    };
    Ok(HttpResp {
        status,
        headers,
        body: String::from_utf8_lossy(&body_bytes).into_owned(),
    })
}

fn try_plain_request(addr: SocketAddr, wire: &[u8], timeout: Duration) -> Result<HttpResp, String> {
    let mut stream = TcpStream::connect_timeout(&addr, timeout).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    stream
        .set_write_timeout(Some(timeout))
        .map_err(|e| e.to_string())?;
    let _ = stream.write_all(wire);
    let _ = stream.flush();
    read_http_response(&mut stream)
}

fn plain_request(addr: SocketAddr, wire: &[u8]) -> HttpResp {
    try_plain_request(addr, wire, Duration::from_secs(5)).expect("plain HTTP request")
}

fn wait_for_listen_file(path: &Path, daemon: &mut ChildGuard) -> HashMap<String, SocketAddr> {
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(JsonVal::Obj(entries)) = parse_json(&raw)
            && !entries.is_empty()
        {
            let mut map = HashMap::new();
            let mut all_ok = true;
            for (k, v) in entries {
                if let Some(s) = v.as_str()
                    && let Ok(sa) = s.parse::<SocketAddr>()
                {
                    map.insert(k, sa);
                } else {
                    all_ok = false;
                }
            }
            if all_ok {
                return map;
            }
        }
        if let Some(child) = daemon.0.as_mut()
            && let Ok(Some(status)) = child.try_wait()
        {
            let mut err = String::new();
            if let Some(mut s) = child.stderr.take() {
                let _ = s.read_to_string(&mut err);
            }
            panic!(
                "tts-box exited early ({status}) before writing {}: {err}",
                path.display()
            );
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("timed out waiting for listen file {}", path.display());
}

fn parse_prometheus_metrics(body: &str) -> HashMap<String, u64> {
    let mut values = HashMap::new();
    for line in body.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(name), Some(val_str)) = (parts.next(), parts.next())
            && let Ok(v) = val_str.parse::<u64>()
        {
            values.insert(name.to_string(), v);
        }
    }
    values
}

// ============================================================================
// 1. Engine Differential Fuzzing vs Node 24 & Z3 `tts prove` Soundness
// ============================================================================

fn generate_sync_fuzz_actor(rng: &mut SplitMix64, idx: usize) -> String {
    let mask_hex = (rng.next_u64() & 0xFFFF) as u32 | 0x0101;
    let bin_lit = (rng.next_u64() & 0b1111_1111) as u32 | 0b0001_0101;
    let oct_lit = (rng.next_u64() & 0o777) as u32 | 0o12;
    let def_a = rng.range_i32(1, 9);
    let def_b = rng.range_i32(2, 11);
    let fill_val = rng.range_i32(-7, 13);
    let shift_amt = rng.range_usize(7) + 1;
    let astral_base = 0x1F600 + (idx as u32 * 7);

    format!(
        r#"interface BaseMsg {{
  readonly op: "compute" | "map_ops" | "unicode" | "throw_catch" | "violate";
  readonly x?: number;
  readonly y?: number;
  readonly tag?: string;
}}

interface Msg extends BaseMsg {{
  readonly nums: number[];
  readonly pairs: [string, number][];
  readonly text: string;
}}

interface State {{
  readonly turn: number;
  readonly acc: number;
  readonly note: string;
}}

export const start: State = {{ turn: 0, acc: 0o{oct_lit:o}, note: "init" }};

export function invariant(s: State): boolean {{
  return s.turn >= 0 && s.acc >= -1_000_000;
}}

function mixBits(a: number, b: number = {def_b}): number {{
  const h = 0x{mask_hex:X};
  const m = 0b{bin_lit:b};
  const p = Math.imul(a ^ h, b | m);
  const c = Math.clz32(p >>> {shift_amt});
  const s = Math.sign(a - b);
  const r = Math.trunc(Math.sqrt(Math.abs(a) + 9)) + Math.trunc(Math.pow(2, (Math.abs(b) % 5)));
  return ((p & 0x7FFF) | (c << 2)) + (a << 1) - (b >> 1) + (~c & 0xFF) + s + r + ((Math.abs(a) % 4) ** 3);
}}

export function handle(state: State, msg: Msg): [State, unknown] {{
  if (msg.op === "violate") {{
    return [{{ turn: -1, acc: state.acc, note: "bad" }}, "never"];
  }}

  const {{ x = {def_a}, y = {def_b}, ...restMsg }} = msg;
  const [headNum = 3, ...tailNums] = msg.nums;
  const trace: string[] = [];
  let acc = state.acc;

  switch (msg.op) {{
    case "compute": {{
      const base: number[] = [headNum, x, y, ...tailNums.slice(0, 4)];
      const filled = base.slice(0).fill({fill_val}, 1, 3);
      let replaced: number[] = filled;
      try {{
        replaced = filled.with(x % 5, x + y);
        trace.push("with_ok");
      }} catch (_e) {{
        trace.push("with_oob");
      }} finally {{
        trace.push(`len=${{replaced.length}}`);
      }}
      const sortedCopy = replaced.toSorted();
      const inplace = replaced.slice(0);
      inplace.sort();
      const flat = sortedCopy.flatMap((v) => [v, v & 7]);
      const folded = flat.reduceRight((prev, cur) => prev + cur, 0);

      let iter = 0;
      do {{
        iter += 1;
        try {{
          if (iter === 2) {{
            trace.push("c2");
            continue;
          }}
          acc = (acc + mixBits(x + iter, y) + folded) % 50_000;
          if (iter >= 4) {{
            trace.push("b4");
            break;
          }}
        }} finally {{
          trace.push(`f${{iter}}`);
        }}
      }} while (iter < (Math.abs(x) % 5));

      const nanA = 0 / 0;
      const negZ = -0 * Math.abs(x + 1);
      const isChecks = [
        Object.is(nanA, 0 / 0),
        Object.is(negZ, 0),
        Object.is(sortedCopy.join(","), inplace.join(",")),
      ];
      const merged = Object.assign(Object.assign({{ k: "v" }}, {{ a: x, b: y }}), {{ c: restMsg.op }});
      const next: State = {{ turn: state.turn + 1, acc, note: trace.join("|") }};
      return [next, {{ acc, isChecks, merged, sorted: sortedCopy, trace }}];
    }}
    case "map_ops": {{
      const m = new Map<string, number>();
      for (const [k, v] of msg.pairs) {{
        m.set(k, v + x);
      }}
      if (m.has("drop")) {{
        m.delete("drop");
      }}
      const snapKeys = [...m.keys()];
      const snapVals = [...m.values()];
      let sum = snapVals.reduceRight((a, b) => a + b, 0);
      const objFromMap = Object.fromEntries([...m.entries()]);
      if ((x & 1) === 1) {{
        m.clear();
      }}
      const next: State = {{ turn: state.turn + 1, acc: (acc + sum) % 50_000, note: `m:${{m.size}}` }};
      return [next, {{ ks: snapKeys, vals: snapVals, afterSize: m.size, obj: objFromMap }}];
    }}
    case "unicode": {{
      let built = msg.text;
      try {{
        const cp = {astral_base} + (x % 20);
        built = built + String.fromCodePoint(cp) + String.fromCodePoint(y);
        trace.push("cp_ok");
      }} catch (_err) {{
        trace.push("cp_err");
      }} finally {{
        trace.push(`u=${{built.length}}`);
      }}
      const pts: (number | null)[] = [];
      let idx = 0;
      do {{
        const cpAt = built.codePointAt(idx);
        pts.push(cpAt === undefined ? null : cpAt);
        idx += 1;
      }} while (idx <= built.length && idx < 8);
      const next: State = {{ turn: state.turn + 1, acc: acc + built.length, note: trace.join("|") }};
      return [next, {{ built, pts, trace }}];
    }}
    default: {{
      let log = "";
      try {{
        try {{
          if ((x & 3) === 0) {{
            throw {{ code: x, why: restMsg.text }};
          }}
          if ((x & 3) === 1) {{
            const parsed = JSON.parse(restMsg.text);
            log = typeof parsed;
          }} else {{
            log = String.fromCodePoint(-x - 1);
          }}
        }} catch (inner) {{
          log = typeof inner === "object" && inner !== null ? "caught_obj" : `caught_${{typeof inner}}`;
          if (y < 0) {{
            throw "rethrow_neg_y";
          }}
        }} finally {{
          trace.push("inner_fin");
        }}
      }} catch (outer) {{
        log = `${{log}}->outer:${{typeof outer === "string" ? outer : typeof outer}}`;
      }} finally {{
        trace.push("outer_fin");
      }}
      const next: State = {{ turn: state.turn + 1, acc: acc + 1, note: log }};
      return [next, {{ log, trace }}];
    }}
  }}
}}
"#
    )
}

fn generate_async_fuzz_actor(rng: &mut SplitMix64, idx: usize) -> String {
    let base_delay = (rng.range_usize(15) + 5) as u32;
    let mask = (rng.next_u64() & 0x3FF) as u32 | 0x25;
    format!(
        r#"type HttpRes =
  | {{ readonly ok: {{ readonly status: number; readonly headers: [string, string][]; readonly body: string }} }}
  | {{ readonly error: string }};

interface Caps {{
  timer(afterMs: number): Promise<{{ readonly ok: true }} | {{ readonly error: "cancelled" }}>;
  http(req: {{ readonly origin: string; readonly method: string; readonly path: string }}): Promise<HttpRes>;
}}

interface Msg {{
  readonly steps: number;
  readonly seed: number;
  readonly mode: "loop_await" | "try_await" | "bad_inv";
}}

interface State {{
  readonly runs: number;
  readonly score: number;
}}

export const start: State = {{ runs: 0, score: {idx} }};

export function invariant(s: State): boolean {{
  return s.runs >= 0 && s.score >= 0;
}}

export async function handle(state: State, msg: Msg, caps: Caps): Promise<[State, unknown]> {{
  const events: string[] = [];
  let score = state.score;
  let step = 0;

  if (msg.mode === "bad_inv") {{
    const t = await caps.timer({base_delay});
    if ("error" in t) {{
      return [{{ runs: -5, score: 0 }}, "violate_after_resume"];
    }}
    return [{{ runs: state.runs + 1, score }}, "ok_resume"];
  }}

  if (msg.mode === "try_await") {{
    try {{
      try {{
        const w = await caps.timer({base_delay} + (Math.abs(msg.seed) % 7));
        events.push("error" in w ? "timer_cancel" : "timer_ok");
        if (msg.seed < 0) {{
          throw `neg:${{msg.seed}}`;
        }}
        const h = await caps.http({{ origin: "api", method: "GET", path: `/item/${{msg.seed & 0xFF}}` }});
        if (!("error" in h)) {{
          score += (h.ok.status ^ 0x{mask:X}) & 0x7F;
          events.push(`http_${{h.ok.status}}_${{h.ok.body}}`);
        }} else {{
          events.push(`http_err_${{h.error}}`);
        }}
      }} catch (e) {{
        events.push(`caught_${{typeof e === "string" ? e : typeof e}}`);
        const rec = await caps.timer(3);
        events.push("error" in rec ? "rec_cancel" : "rec_ok");
      }} finally {{
        events.push("inner_finally");
      }}
    }} finally {{
      events.push("outer_finally");
    }}
    return [{{ runs: state.runs + 1, score }}, {{ score, events }}];
  }}

  do {{
    step += 1;
    try {{
      if (step === 2 && (msg.seed & 1) === 1) {{
        events.push("skip2");
        continue;
      }}
      const tw = await caps.timer({base_delay} + step);
      events.push("error" in tw ? `c${{step}}` : `t${{step}}`);
      score += Math.clz32((msg.seed + step) >>> 1) + (1 << (step & 3));
      if (step >= 3) {{
        events.push("brk3");
        break;
      }}
    }} finally {{
      events.push(`fin${{step}}`);
    }}
  }} while (step < msg.steps);

  const arr = [score, msg.seed & 0x3F, step].toSorted();
  return [{{ runs: state.runs + 1, score }}, {{ arr, events }}];
}}
"#
    )
}

fn extract_pending_cap_tag(line: &str) -> Option<(&'static str, String)> {
    let top = parse_json(line).ok()?;
    let reply = top.get("reply")?;
    for kind in ["timer", "http"] {
        if let Some(tag) = reply
            .get(kind)
            .and_then(|obj| obj.get("tag"))
            .and_then(JsonVal::as_str)
        {
            return Some((kind, tag.to_string()));
        }
    }
    None
}

fn run_interactive_jsonl(cmd: &mut Command, requests: &[String]) -> (i32, Vec<String>, String) {
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn interactive runner");
    let mut stdin = child.stdin.take().expect("stdin");
    let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
    let mut lines = Vec::with_capacity(requests.len());
    for req in requests {
        writeln!(stdin, "{req}").expect("write jsonl line");
        stdin.flush().expect("flush jsonl line");
        let mut resp = String::new();
        let n = stdout.read_line(&mut resp).expect("read jsonl reply");
        assert!(n > 0, "unexpected EOF on request: {req}");
        lines.push(resp.trim_end_matches(['\r', '\n']).to_string());
    }
    drop(stdin);
    let mut err = String::new();
    if let Some(mut s) = child.stderr.take() {
        s.read_to_string(&mut err).expect("read stderr");
    }
    let status = child.wait().expect("wait interactive runner");
    (status.code().unwrap_or(-1), lines, err)
}

#[test]
fn slice19_engine_differential_fuzz_vs_node24_and_z3_soundness() {
    let tmp = TempDir::new("diff-fuzz");
    let mut rng = SplitMix64::new(0x1902_2026_CAFE_BABE);

    // 1. Generate 5 sync + 3 async multi-feature TypeScript actor programs.
    let mut files: Vec<PathBuf> = Vec::new();
    for i in 0..5 {
        let p = tmp.0.join(format!("sync_fuzz_{i}.ts"));
        fs::write(&p, generate_sync_fuzz_actor(&mut rng, i)).unwrap();
        files.push(p);
    }
    for i in 0..3 {
        let p = tmp.0.join(format!("async_fuzz_{i}.ts"));
        fs::write(&p, generate_async_fuzz_actor(&mut rng, i)).unwrap();
        files.push(p);
    }

    // Strict `tts check` (`tsc` 7.0.2 + `tts` contract validation) on all 8 generated actors.
    let mut check_cmd = Command::new(TTS);
    check_cmd.arg("check");
    for f in &files {
        check_cmd.arg(f);
    }
    let check_out = check_cmd.output().expect("run tts check");
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "generated actors must pass strict tts check:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&check_out.stdout),
        String::from_utf8_lossy(&check_out.stderr)
    );

    // 2. Drive interactive fuzzed JSONL schedule against Node 24 (`contract/node-driver.mjs`),
    // dynamically answering any suspended async `__k*` capability frames so both engines execute
    // the exact same deterministic 350+ line JSONL transcript!
    let mut node_child = Command::new("node")
        .arg(NODE_DRIVER)
        .args(&files)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn node-driver.mjs");
    let mut node_in = node_child.stdin.take().unwrap();
    let mut node_out = BufReader::new(node_child.stdout.take().unwrap());

    let mut transcript_reqs: Vec<String> = Vec::new();
    let mut node_resps: Vec<String> = Vec::new();
    let mut req_id: u64 = 1;

    let mut ask_node = |line: String| -> String {
        writeln!(node_in, "{line}").expect("write to node-driver");
        node_in.flush().expect("flush node-driver");
        let mut resp = String::new();
        let n = node_out.read_line(&mut resp).expect("read node-driver");
        assert!(n > 0, "unexpected EOF from node-driver on request: {line}");
        let trimmed = resp.trim_end_matches(['\r', '\n']).to_string();
        transcript_reqs.push(line);
        node_resps.push(trimmed.clone());
        trimmed
    };

    for i in 0..5 {
        let r = ask_node(format!(
            r#"{{"id":{req_id},"op":"spawn","kind":"sync_fuzz_{i}","name":"s{i}"}}"#
        ));
        req_id += 1;
        assert!(r.contains(r#""ok":true"#), "spawn s{i}: {r}");
    }
    for i in 0..3 {
        let r = ask_node(format!(
            r#"{{"id":{req_id},"op":"spawn","kind":"async_fuzz_{i}","name":"a{i}"}}"#
        ));
        req_id += 1;
        assert!(r.contains(r#""ok":true"#), "spawn a{i}: {r}");
    }

    let sample_texts = [
        "hello",
        r#"{\"ok\":1}"#,
        "{bad_json",
        r"A\uD83D\uDE80Z",
        r"\uD83Dsolo",
        r"trail\uDE00X",
    ];
    let ops = ["compute", "map_ops", "unicode", "throw_catch", "violate"];

    // 200 fuzzed sync turns + periodic snapshots + schema misfits.
    for step in 0..200 {
        let target_idx = rng.range_usize(5);
        let name = format!("s{target_idx}");
        if step % 37 == 36 {
            // Schema misfit check (`bad_message` at exact path)
            let _ = ask_node(format!(
                r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{{"op":"compute","nums":"not_arr","pairs":[],"text":"x"}}}}"#
            ));
            req_id += 1;
            continue;
        }
        let op = if step % 29 == 28 {
            "violate"
        } else {
            ops[rng.range_usize(4)]
        };
        let x = rng.range_i32(-12, 48);
        let y = if op == "unicode" && rng.bool_pct(25) {
            // Out-of-range codePoint triggers caught RangeError inside `unicode` branch!
            0x11_0005
        } else if op == "unicode" {
            0x03B1 + rng.range_i32(0, 600)
        } else {
            rng.range_i32(-5, 64)
        };
        let nlen = rng.range_usize(6);
        let mut nums = Vec::with_capacity(nlen);
        for _ in 0..nlen {
            nums.push(rng.range_i32(-20, 99).to_string());
        }
        let plen = rng.range_usize(5);
        let keys_pool = ["alpha", "beta", "drop", "delta", "omega"];
        let mut pairs = Vec::with_capacity(plen);
        for _ in 0..plen {
            let k = keys_pool[rng.range_usize(keys_pool.len())];
            let v = rng.range_i32(-10, 50);
            pairs.push(format!(r#"["{k}",{v}]"#));
        }
        let text = sample_texts[rng.range_usize(sample_texts.len())];
        let x_field = if rng.bool_pct(80) {
            format!(r#","x":{x}"#)
        } else {
            String::new()
        };
        let y_field = if rng.bool_pct(80) {
            format!(r#","y":{y}"#)
        } else {
            String::new()
        };
        let msg = format!(
            r#"{{"op":"{op}"{x_field}{y_field},"nums":[{}],"pairs":[{}],"text":"{text}"}}"#,
            nums.join(","),
            pairs.join(",")
        );
        let _ = ask_node(format!(
            r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{msg}}}"#
        ));
        req_id += 1;

        if step % 20 == 19 {
            let _ = ask_node(format!(
                r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
            ));
            req_id += 1;
        }
    }

    // 45 fuzzed multi-step async workflows (expanding to ~130+ send/resume JSONL lines + snapshots).
    let async_modes = ["loop_await", "try_await", "bad_inv"];
    for step in 0..45 {
        let target_idx = step % 3;
        let name = format!("a{target_idx}");
        let mode = if step % 11 == 10 {
            "bad_inv"
        } else {
            async_modes[rng.range_usize(2)]
        };
        let steps = rng.range_i32(0, 5);
        let seed = rng.range_i32(-15, 40);
        let mut resp = ask_node(format!(
            r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{{"steps":{steps},"seed":{seed},"mode":"{mode}"}}}}"#
        ));
        req_id += 1;

        let mut safety = 0;
        while let Some((cap_kind, tag)) = extract_pending_cap_tag(&resp) {
            safety += 1;
            assert!(safety <= 12, "async continuation loop exceeded bound");
            // Snapshot mid-suspension to verify `unwrap_async_snapshot` parity!
            if rng.bool_pct(35) {
                let _ = ask_node(format!(
                    r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
                ));
                req_id += 1;
            }
            let resume_msg = if cap_kind == "timer" {
                if mode == "bad_inv" || rng.bool_pct(30) {
                    format!(r#"{{"from":"timer","tag":"{tag}","error":"cancelled"}}"#)
                } else {
                    format!(r#"{{"from":"timer","tag":"{tag}"}}"#)
                }
            } else if rng.bool_pct(25) {
                format!(r#"{{"from":"http","tag":"{tag}","error":"timeout"}}"#)
            } else {
                let st = if rng.bool_pct(75) { 200 } else { 503 };
                format!(
                    r#"{{"from":"http","tag":"{tag}","ok":{{"status":{st},"headers":[["x-k","v"]],"body":"ok_{step}"}}}}"#
                )
            };
            resp = ask_node(format!(
                r#"{{"id":{req_id},"op":"send","to":"{name}","msg":{resume_msg}}}"#
            ));
            req_id += 1;
        }
        let _ = ask_node(format!(
            r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
        ));
        req_id += 1;
    }

    // Final snapshots + clean stop of all actors.
    for name in ["s0", "s1", "s2", "s3", "s4", "a0", "a1", "a2"] {
        let _ = ask_node(format!(
            r#"{{"id":{req_id},"op":"snapshot","name":"{name}"}}"#
        ));
        req_id += 1;
        let _ = ask_node(format!(r#"{{"id":{req_id},"op":"stop","name":"{name}"}}"#));
        req_id += 1;
    }
    drop(node_in);
    let node_status = node_child.wait().expect("wait node-driver");
    assert!(node_status.success());
    assert!(
        transcript_reqs.len() >= 320,
        "expected >= 320 JSONL differential ops, got {}",
        transcript_reqs.len()
    );

    // 3. Replay identical JSONL transcript against `tts run` under tight `--fuel` slices:
    //    `--fuel=200`, `--fuel=500`, and `--fuel=1000`, asserting 100% byte-for-byte parity!
    for fuel in [200_u32, 500, 1000] {
        let mut cmd = Command::new(TTS);
        cmd.arg("run").arg(format!("--fuel={fuel}")).args(&files);
        let (code, tts_lines, stderr) = run_interactive_jsonl(&mut cmd, &transcript_reqs);
        assert_eq!(
            code, 0,
            "tts run --fuel={fuel} exited {code} (stderr: {stderr})"
        );
        assert!(
            stderr.is_empty(),
            "unexpected stderr under --fuel={fuel}: {stderr}"
        );
        assert_eq!(
            tts_lines.len(),
            node_resps.len(),
            "line count mismatch under --fuel={fuel}"
        );
        for (idx, (got, want)) in tts_lines.iter().zip(&node_resps).enumerate() {
            assert_eq!(
                got,
                want,
                "byte-for-byte parity mismatch at JSONL line {} under --fuel={fuel}\nrequest: {}\ntts : {got}\nnode: {want}",
                idx + 1,
                transcript_reqs[idx]
            );
        }
    }

    // 4. Z3 `tts prove` Soundness Spot-Checks vs VM Execution:
    //    - 3 valid actors (sync + async `do..while` + `try`/`finally` + guarded `String.fromCodePoint`
    //      + `a.with` + bitwise/clz32/Object.is) MUST prove `VERIFIED` (`ok: true`) AND hold on VM!
    //    - 3 defective actors (subtle invariant breach, uncaught out-of-range `fromCodePoint`,
    //      and post-`await` cancelled-timer invariant breach) MUST be `FALSIFIED` (`ok: false`)!
    let valid_actors: [(&str, &str, &[&str]); 3] = [
        (
            "prove_valid_sync",
            r#"interface Msg { readonly cp: number; readonly idx: number; readonly v: number }
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, string] {
  const arr: [number, number, number] = [1, 2, 3];
  let out = "none";
  if (Number.isInteger(msg.cp) && msg.cp >= 0 && msg.cp <= 0x10FFFF) {
    out = String.fromCodePoint(msg.cp);
  }
  let bonus = Math.clz32(msg.v >>> 1);
  if (Number.isInteger(msg.idx) && msg.idx >= 0 && msg.idx < 3) {
    const nextArr = arr.with(msg.idx, Math.abs(msg.v) & 0xFF);
    bonus += nextArr.length;
  }
  let step = 0;
  do {
    step += 1;
  } while (step < 2);
  const sameNan = Object.is(0 / 0, 0 / 0) ? 1 : 0;
  return [state + bonus + step + sameNan, out];
}
"#,
            &[
                r#"{"cp":65,"idx":0,"v":10}"#,
                r#"{"cp":128640,"idx":2,"v":-99}"#,
                r#"{"cp":-5,"idx":9,"v":0}"#,
                r#"{"cp":2000000,"idx":-1,"v":65535}"#,
            ],
        ),
        (
            "prove_valid_try_dowhile",
            r#"interface Msg { readonly raw: string; readonly mask: number }
export const start: { readonly ok: number; readonly errs: number } = { ok: 0, errs: 0 };
export function invariant(s: { readonly ok: number; readonly errs: number }): boolean {
  return s.ok >= 0 && s.errs >= 0;
}
export function handle(
  state: { readonly ok: number; readonly errs: number },
  msg: Msg,
): [{ readonly ok: number; readonly errs: number }, number] {
  let ok = state.ok;
  let errs = state.errs;
  let round = 0;
  do {
    round += 1;
    try {
      const p = JSON.parse(msg.raw);
      if (typeof p === "number") {
        ok += (p & 0x7F);
      } else {
        ok += 1;
      }
    } catch (_e) {
      errs += 1;
    } finally {
      ok += (msg.mask >>> 31);
    }
  } while (round < 2);
  return [{ ok, errs }, ok + errs];
}
"#,
            &[
                r#"{"raw":"42","mask":7}"#,
                r#"{"raw":"{broken","mask":-1}"#,
                r#"{"raw":"\"str\"","mask":0}"#,
            ],
        ),
        (
            "prove_valid_async",
            r#"interface Caps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, msg: { readonly n: number }, caps: Caps): Promise<[number, number]> {
  let acc = state;
  try {
    const r = await caps.timer(10);
    acc += "error" in r ? 0 : 1;
  } finally {
    acc += (msg.n & 0xFF);
  }
  return [acc, acc];
}
"#,
            &[r#"{"n":0}"#, r#"{"n":255}"#, r#"{"n":-42}"#],
        ),
    ];

    for (name, src, sample_msgs) in valid_actors {
        let path = tmp.0.join(format!("{name}.ts"));
        fs::write(&path, src).unwrap();
        let out = Command::new(TTS)
            .args(["prove", "--json", path.to_str().unwrap()])
            .env_remove("TTS_PROVE_CACHE")
            .output()
            .expect("run tts prove on valid actor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(0),
            "expected VERIFIED for {name}, got {:?}: {stdout} {}",
            out.status.code(),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(stdout.contains(r#""ok":true"#), "{name}: {stdout}");

        let mut reqs = vec![format!(
            r#"{{"id":1,"op":"spawn","kind":"{name}","name":"p"}}"#
        )];
        for (i, m) in sample_msgs.iter().enumerate() {
            reqs.push(format!(
                r#"{{"id":{},"op":"send","to":"p","msg":{m}}}"#,
                i + 2
            ));
        }
        let (rc, lines, _) = run_interactive_jsonl(Command::new(TTS).arg("run").arg(&path), &reqs);
        assert_eq!(rc, 0);
        for l in &lines[1..] {
            assert!(
                !l.contains(r#""error""#),
                "verified actor {name} unexpectedly faulted/violated in VM: {l}"
            );
        }
    }

    let defective_actors: [(&str, &str, &str, &str); 3] = [
        (
            "prove_bad_bitmask_inv",
            r#"export const start: number = 5;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: { readonly x: number }): [number, number] {
  if ((msg.x & 0xFF) === 0xA5) {
    return [-1, 0];
  }
  return [state + 1, state + 1];
}
"#,
            r#"{"x":165}"#,
            "invariant_violated",
        ),
        (
            "prove_bad_uncaught_codepoint",
            r#"export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: { readonly cp: number }): [number, string] {
  const ch = String.fromCodePoint(msg.cp);
  return [state + 1, ch];
}
"#,
            r#"{"cp":-1}"#,
            "ended",
        ),
        (
            "prove_bad_async_cancel",
            r#"interface Caps {
  timer(ms: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
export const start: number = 1;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(state: number, _msg: { readonly k: number }, caps: Caps): Promise<[number, string]> {
  const w = await caps.timer(5);
  if ("error" in w) {
    return [-10, "cancelled_breach"];
  }
  return [state + 1, "ok"];
}
"#,
            r#"{"k":1}"#,
            "invariant_violated",
        ),
    ];

    for (name, src, witness_msg, expected_err) in defective_actors {
        let path = tmp.0.join(format!("{name}.ts"));
        fs::write(&path, src).unwrap();
        let out = Command::new(TTS)
            .args(["prove", "--json", path.to_str().unwrap()])
            .env_remove("TTS_PROVE_CACHE")
            .output()
            .expect("run tts prove on defective actor");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert_eq!(
            out.status.code(),
            Some(1),
            "unsound prove result on defective {name}: {stdout}"
        );
        assert!(
            stdout.contains(r#""ok":false"#) && stdout.contains(r#""FALSIFIED""#),
            "{name}: {stdout}"
        );

        let mut reqs = vec![
            format!(r#"{{"id":1,"op":"spawn","kind":"{name}","name":"p"}}"#),
            format!(r#"{{"id":2,"op":"send","to":"p","msg":{witness_msg}}}"#),
        ];
        if name == "prove_bad_async_cancel" {
            reqs.push(
                r#"{"id":3,"op":"send","to":"p","msg":{"from":"timer","tag":"__k1","error":"cancelled"}}"#
                    .to_string(),
            );
        }
        let (rc, lines, _) = run_interactive_jsonl(Command::new(TTS).arg("run").arg(&path), &reqs);
        assert_eq!(rc, 0);
        let last = lines.last().unwrap();
        assert!(
            last.contains(expected_err),
            "expected VM {expected_err} on witness for {name}, got: {last}"
        );
    }
}

// ============================================================================
// 2. `SIGKILL` Crash-Consistency & Online WAL Compaction Soak
// ============================================================================

#[test]
fn slice19_sigkill_crash_consistency_and_online_wal_compaction_soak() {
    let tmp = TempDir::new("sigkill-wal-soak");

    // Actor 1: Snapshottable ledger recording committed turns + cumulative sum.
    fs::write(
        tmp.0.join("ledger.ts"),
        r#"interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: { readonly delta: number; readonly tag: string } | null;
}
interface State {
  readonly count: number;
  readonly sum: number;
  readonly lastTag: string;
}
export const start: State = { count: 0, sum: 0, lastTag: "boot" };
export function invariant(s: State): boolean { return s.count >= 0 && s.sum >= 0; }
export function handle(state: State, msg: ListenMsg): [State, unknown] {
  if (msg.method === "GET") {
    return [state, { reply: { status: 200, json: state } }];
  }
  const d = msg.body === null ? 1 : msg.body.delta;
  const t = msg.body === null ? "none" : msg.body.tag;
  const next: State = { count: state.count + 1, sum: state.sum + d, lastTag: t };
  return [next, { reply: { status: 200, json: next } }];
}
"#,
    )
    .unwrap();

    // Actor 2: Non-snapshottable `Map` state actor (`snapshot` unsupported -> turns retained across compaction).
    fs::write(
        tmp.0.join("kv.ts"),
        r#"interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
export const start: Map<string, number> = new Map<string, number>();
export function invariant(s: Map<string, number>): boolean { return s.size >= 0; }
export function handle(state: Map<string, number>, msg: ListenMsg): [Map<string, number>, unknown] {
  if (msg.method === "POST") {
    state.set(msg.path, state.size + 1);
  }
  return [state, { reply: { status: 200, json: { size: state.size, hasKey: state.has(msg.path) } } }];
}
"#,
    )
    .unwrap();

    // Actor 3: Multi-step async `timer` workflow (`export async function handle` with 2 sequential `await caps.timer(...)` steps).
    fs::write(
        tmp.0.join("wf.ts"),
        r#"interface Caps {
  timer(afterMs: number): Promise<{ readonly ok: true } | { readonly error: "cancelled" }>;
}
interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: string;
}
interface State {
  readonly started: number;
  readonly step1: number;
  readonly completed: number;
}
export const start: State = { started: 0, step1: 0, completed: 0 };
export function invariant(s: State): boolean {
  return s.started >= s.step1 && s.step1 >= s.completed && s.completed >= 0;
}
export async function handle(state: State, msg: ListenMsg, caps: Caps): Promise<[State, unknown]> {
  if (msg.method === "GET") {
    return [state, { reply: { status: 200, json: state } }];
  }
  const s0: State = { started: state.started + 1, step1: state.step1, completed: state.completed };
  await caps.timer(35);
  const s1: State = { started: s0.started, step1: s0.step1 + 1, completed: s0.completed };
  await caps.timer(55);
  const s2: State = { started: s1.started, step1: s1.step1, completed: s1.completed + 1 };
  return [s2, { reply: { status: 200, json: s2 } }];
}
"#,
    )
    .unwrap();

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        r#"{
  "processes": [
    { "name": "ledger", "program": "ledger.ts" },
    { "name": "kv", "program": "kv.ts" },
    { "name": "wf", "program": "wf.ts", "timer": true }
  ],
  "boxes": [],
  "listen": [
    { "name": "ledger_api", "bind": "127.0.0.1:0", "to": "ledger", "parse": "json" },
    { "name": "kv_api", "bind": "127.0.0.1:0", "to": "kv" },
    { "name": "wf_api", "bind": "127.0.0.1:0", "to": "wf" },
    { "name": "admin", "bind": "127.0.0.1:0", "mode": "admin" }
  ],
  "limits": { "deadline": 5000, "waiting": 64, "snapshotEvery": 5, "compactEvery": 10 }
}"#,
    )
    .unwrap();

    let db_path = tmp.0.join("soak_wal.db");
    let acked_ledger = Arc::new(Mutex::new(Vec::<(u64, u64)>::new())); // (observed_count, delta)
    let acked_kv_keys = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut prev_replayed_count: u64 = 0;
    let mut prev_replayed_sum: u64 = 0;

    // Run 4 full SIGKILL soak cycles across repeated online compactions + concurrent workflows!
    for cycle in 1..=4_usize {
        let listen_file = tmp.0.join(format!("listen_c{cycle}.json"));
        let mut daemon = ChildGuard::new(
            Command::new(TTS_BOX)
                .args([
                    "serve",
                    &format!("--db={}", db_path.display()),
                    "--log-format=json",
                    manifest_path.to_str().unwrap(),
                ])
                .env("TTS_BOX_LISTEN_FILE", &listen_file)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .expect("spawn tts-box serve"),
        );
        let addrs = wait_for_listen_file(&listen_file, &mut daemon);

        // Immediately verify monotonic continuity on restart before driving new load!
        if cycle > 1 {
            let r_get = plain_request(
                addrs["ledger_api"],
                b"GET /state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
            );
            assert_eq!(r_get.status, 200);
            let st_json = parse_json(&r_get.body).expect("ledger state json");
            let got_cnt = st_json
                .get("count")
                .and_then(JsonVal::as_u64)
                .expect("ledger count");
            assert!(
                got_cnt >= prev_replayed_count,
                "cycle {cycle}: non-monotonic ledger count {got_cnt} < {prev_replayed_count}"
            );
        }

        // Put a unique `Map` key per cycle before compaction so `kv` stays non-empty across prunes.
        let kv_key = format!("/c{cycle}_k1");
        let r_kv = plain_request(
            addrs["kv_api"],
            format!(
                "POST {kv_key} HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .as_bytes(),
        );
        assert_eq!(r_kv.status, 200);
        acked_kv_keys.lock().unwrap().push(kv_key);

        // Spawn concurrent HTTP client threads hammering `ledger` + `wf` while polling `/metrics`
        // until at least 2 online WAL compactions have occurred in this cycle!
        let stop_workers = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for worker_id in 0..3_usize {
            let stop_w = Arc::clone(&stop_workers);
            let ledger_addr = addrs["ledger_api"];
            let acked = Arc::clone(&acked_ledger);
            handles.push(thread::spawn(move || {
                let mut seq_local = 0_u64;
                while !stop_w.load(Ordering::Relaxed) {
                    seq_local += 1;
                    let delta = ((cycle + worker_id) as u64) + (seq_local % 5);
                    let body = format!(r#"{{"delta":{delta},"tag":"c{cycle}w{worker_id}s{seq_local}"}}"#);
                    let wire = format!(
                        "POST /commit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    if let Ok(resp) =
                        try_plain_request(ledger_addr, wire.as_bytes(), Duration::from_secs(2))
                        && resp.status == 200
                        && let Ok(parsed_body) = parse_json(&resp.body)
                        && let Some(cnt) = parsed_body.get("count").and_then(JsonVal::as_u64)
                    {
                        acked.lock().unwrap().push((cnt, delta));
                    }
                }
            }));
        }

        // Also launch async 2-step `timer` workflows concurrently so compaction runs alongside pending workflows
        // AND at least one uncommitted tail workflow is mid-flight at the exact moment of SIGKILL!
        let wf_addr = addrs["wf_api"];
        let stop_wf = Arc::clone(&stop_workers);
        handles.push(thread::spawn(move || {
            while !stop_wf.load(Ordering::Relaxed) {
                let _ = try_plain_request(
                    wf_addr,
                    b"POST /start HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    Duration::from_millis(500),
                );
            }
        }));

        // Wait until >= 2 online compactions occur in this cycle (with `compactEvery: 10`, ~20 turns takes ~40-80ms).
        let compact_deadline = Instant::now() + Duration::from_secs(6);
        loop {
            if let Ok(met) = try_plain_request(
                addrs["admin"],
                b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                Duration::from_secs(2),
            ) && met.status == 200
            {
                let vals = parse_prometheus_metrics(&met.body);
                if vals
                    .get("tts_box_wal_compactions_total")
                    .copied()
                    .unwrap_or(0)
                    >= 2
                {
                    break;
                }
            }
            assert!(
                Instant::now() < compact_deadline,
                "cycle {cycle}: timed out waiting for online WAL compactions"
            );
            thread::sleep(Duration::from_millis(15));
        }

        // Fire one guaranteed fresh async workflow right before SIGKILL so its step-1 turn is committed
        // in SQLite while its 35ms+55ms timers are still pending!
        let tail_wf_addr = addrs["wf_api"];
        let tail_wf = thread::spawn(move || {
            let _ = try_plain_request(
                tail_wf_addr,
                b"POST /start HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                Duration::from_millis(400),
            );
        });
        thread::sleep(Duration::from_millis(20));

        // HARD CRASH: `SIGKILL` mid-load!
        let (_, stderr_c) = daemon.kill_sigkill();
        stop_workers.store(true, Ordering::Relaxed);
        for h in handles {
            let _ = h.join();
        }
        let _ = tail_wf.join();
        assert!(
            stderr_c.contains(r#""event":"wal_compact""#),
            "cycle {cycle}: expected wal_compact JSON log before SIGKILL, got: {stderr_c}"
        );

        // Gate A: `tts-box wal verify <manifest> <db> --json` MUST succeed with `ok: true` and `0` errors!
        let verify_out = Command::new(TTS_BOX)
            .args([
                "wal",
                "verify",
                "--json",
                manifest_path.to_str().unwrap(),
                db_path.to_str().unwrap(),
            ])
            .output()
            .expect("run wal verify");
        let verify_stdout = String::from_utf8_lossy(&verify_out.stdout);
        assert_eq!(
            verify_out.status.code(),
            Some(0),
            "cycle {cycle}: wal verify failed after SIGKILL:\nstdout={verify_stdout}\nstderr={}",
            String::from_utf8_lossy(&verify_out.stderr)
        );
        assert!(
            verify_stdout.contains(r#""ok":true"#)
                && verify_stdout.contains(r#""integrity":"ok""#)
                && verify_stdout.contains(r#""errors":[]"#),
            "cycle {cycle}: unexpected wal verify report: {verify_stdout}"
        );

        // Gate B: `tts-box replay --process=ledger <manifest> <db>` MUST reflect EVERY `200 OK` client turn!
        let replay_out = Command::new(TTS_BOX)
            .args([
                "replay",
                "--process=ledger",
                manifest_path.to_str().unwrap(),
                db_path.to_str().unwrap(),
            ])
            .output()
            .expect("run tts-box replay");
        let replay_stdout = String::from_utf8_lossy(&replay_out.stdout);
        assert_eq!(
            replay_out.status.code(),
            Some(0),
            "cycle {cycle}: replay failed: {replay_stdout} {}",
            String::from_utf8_lossy(&replay_out.stderr)
        );
        let parsed_replay = parse_json(replay_stdout.trim()).expect("parse replay json");
        let rep_state = parsed_replay.get("state").expect("replay state field");
        let rep_cnt = rep_state
            .get("count")
            .and_then(JsonVal::as_u64)
            .expect("replay count");
        let rep_sum = rep_state
            .get("sum")
            .and_then(JsonVal::as_u64)
            .expect("replay sum");

        let acked_snap = acked_ledger.lock().unwrap().clone();
        let max_acked_cnt = acked_snap.iter().map(|(c, _)| *c).max().unwrap_or(0);
        let acked_total_turns = acked_snap.len() as u64;
        let acked_total_sum: u64 = acked_snap.iter().map(|(_, d)| *d).sum();
        assert!(
            rep_cnt >= max_acked_cnt && rep_cnt >= acked_total_turns,
            "cycle {cycle}: LOST COMMITTED WRITE! replayed count={rep_cnt}, max_acked={max_acked_cnt}, acked_len={acked_total_turns}"
        );
        assert!(
            rep_sum >= acked_total_sum,
            "cycle {cycle}: LOST COMMITTED SUM! replayed sum={rep_sum}, acked_sum={acked_total_sum}"
        );
        assert!(
            rep_cnt > prev_replayed_count && rep_sum > prev_replayed_sum,
            "cycle {cycle}: expected forward progress across soak cycle"
        );
        prev_replayed_count = rep_cnt;
        prev_replayed_sum = rep_sum;
    }

    // Final clean boot after 4 SIGKILL cycles: verify all pending multi-step `wf` timer workflows
    // re-drive to completion (`started == step1 == completed >= 1`) and `kv` retained all 4 keys!
    let final_listen = tmp.0.join("listen_final.json");
    let mut final_daemon = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &final_listen)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn final tts-box serve"),
    );
    let final_addrs = wait_for_listen_file(&final_listen, &mut final_daemon);

    let settle_deadline = Instant::now() + Duration::from_secs(6);
    loop {
        let met = plain_request(
            final_addrs["admin"],
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let vals = parse_prometheus_metrics(&met.body);
        if vals.get("tts_box_pending_workflows").copied() == Some(0) {
            break;
        }
        assert!(
            Instant::now() < settle_deadline,
            "timed out waiting for re-driven tail workflows to finish"
        );
        thread::sleep(Duration::from_millis(25));
    }

    let wf_get = plain_request(
        final_addrs["wf_api"],
        b"GET /state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(wf_get.status, 200);
    let wf_json = parse_json(&wf_get.body).expect("parse wf body");
    let started = wf_json.get("started").and_then(JsonVal::as_u64).unwrap();
    let step1 = wf_json.get("step1").and_then(JsonVal::as_u64).unwrap();
    let completed = wf_json.get("completed").and_then(JsonVal::as_u64).unwrap();
    assert!(
        started >= 1 && started == step1 && step1 == completed,
        "all committed async multi-step timer workflows must finish after recovery: {}",
        wf_get.body
    );

    for key in acked_kv_keys.lock().unwrap().iter() {
        let r = plain_request(
            final_addrs["kv_api"],
            format!("GET {key} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        );
        assert_eq!(r.status, 200);
        assert!(
            r.body.contains(r#""hasKey":true"#),
            "Map key {key} lost across compaction + SIGKILL: {}",
            r.body
        );
    }

    // Drive 12 additional turns on the recovered daemon so online compaction also runs cleanly
    // prior to graceful `SIGTERM` drain and final offline `wal verify`.
    for i in 1..=12 {
        let body = format!(r#"{{"delta":1,"tag":"post_rec_{i}"}}"#);
        let wire = format!(
            "POST /commit HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let r = plain_request(final_addrs["ledger_api"], wire.as_bytes());
        assert_eq!(r.status, 200);
    }

    let (exit_code, _, _) = final_daemon.finish_sigterm();
    assert_eq!(exit_code, Some(0));

    let final_verify = Command::new(TTS_BOX)
        .args([
            "wal",
            "verify",
            "--json",
            manifest_path.to_str().unwrap(),
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert_eq!(final_verify.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&final_verify.stdout).contains(r#""ok":true"#));
}

// ============================================================================
// 3. Edge HTTP/1.1 Wire Chaos & Outbound Resilience + `SIGHUP` Chaos Soak
// ============================================================================

fn sha256_digest(msg: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (msg.len() as u64) * 8;
    let mut padded = msg.to_vec();
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 64];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

fn hmac_sha256_hex(secret: &[u8], body: &[u8]) -> String {
    let mut key_block = [0u8; 64];
    if secret.len() > 64 {
        let d = sha256_digest(secret);
        key_block[..32].copy_from_slice(&d);
    } else {
        key_block[..secret.len()].copy_from_slice(secret);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Vec::with_capacity(64 + body.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(body);
    let inner_hash = sha256_digest(&inner);
    let mut outer = Vec::with_capacity(96);
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    let mac = sha256_digest(&outer);
    let mut hex = String::with_capacity(64);
    for b in mac {
        use std::fmt::Write as _;
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

#[cfg(target_os = "linux")]
fn proc_rss_kib(pid: u32) -> Option<usize> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|l| l.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.trim().trim_end_matches(" kB").trim().parse().ok())
}

fn abort_tcp_rst(stream: TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `stream.as_raw_fd()` is a valid owned TCP socket fd and `linger` has exact layout
    // expected by `SO_LINGER`, causing immediate `RST` on `drop(stream)`.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            std::mem::size_of::<libc::linger>() as libc::socklen_t,
        );
    }
    drop(stream);
}

struct MtlsBundle {
    ca_cert: PathBuf,
    srv_cert: PathBuf,
    srv_key: PathBuf,
    cli1_cert: PathBuf,
    cli1_key: PathBuf,
    cli2_cert: PathBuf,
    cli2_key: PathBuf,
    cli2_der: CertificateDer<'static>,
}

fn gen_mtls_bundle(dir: &Path) -> MtlsBundle {
    let run_ssl = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .current_dir(dir)
            .output()
            .expect("run openssl");
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    let ca_key = dir.join("ca.key");
    let ca_cert = dir.join("ca.crt");
    run_ssl(&[
        "req",
        "-x509",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        ca_key.to_str().unwrap(),
        "-out",
        ca_cert.to_str().unwrap(),
        "-days",
        "2",
        "-subj",
        "/CN=s19-chaos-ca",
    ]);

    let srv_key = dir.join("srv.key");
    let srv_csr = dir.join("srv.csr");
    let srv_cert = dir.join("srv.crt");
    let srv_ext = dir.join("srv.ext");
    fs::write(
        &srv_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost,IP:127.0.0.1\n",
    )
    .unwrap();
    run_ssl(&[
        "req",
        "-newkey",
        "rsa:2048",
        "-nodes",
        "-keyout",
        srv_key.to_str().unwrap(),
        "-out",
        srv_csr.to_str().unwrap(),
        "-subj",
        "/CN=localhost",
    ]);
    run_ssl(&[
        "x509",
        "-req",
        "-in",
        srv_csr.to_str().unwrap(),
        "-CA",
        ca_cert.to_str().unwrap(),
        "-CAkey",
        ca_key.to_str().unwrap(),
        "-CAcreateserial",
        "-out",
        srv_cert.to_str().unwrap(),
        "-days",
        "2",
        "-extfile",
        srv_ext.to_str().unwrap(),
    ]);

    let cli_ext = dir.join("cli.ext");
    fs::write(
        &cli_ext,
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
    )
    .unwrap();
    let gen_cli = |tag: &str| -> (PathBuf, PathBuf, CertificateDer<'static>) {
        let key = dir.join(format!("{tag}.key"));
        let csr = dir.join(format!("{tag}.csr"));
        let crt = dir.join(format!("{tag}.crt"));
        run_ssl(&[
            "req",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            key.to_str().unwrap(),
            "-out",
            csr.to_str().unwrap(),
            "-subj",
            &format!("/CN={tag}"),
        ]);
        run_ssl(&[
            "x509",
            "-req",
            "-in",
            csr.to_str().unwrap(),
            "-CA",
            ca_cert.to_str().unwrap(),
            "-CAkey",
            ca_key.to_str().unwrap(),
            "-CAcreateserial",
            "-out",
            crt.to_str().unwrap(),
            "-days",
            "2",
            "-extfile",
            cli_ext.to_str().unwrap(),
        ]);
        fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
        let der = CertificateDer::pem_file_iter(&crt)
            .unwrap()
            .next()
            .unwrap()
            .unwrap();
        (crt, key, der)
    };
    let (cli1_cert, cli1_key, _) = gen_cli("chaos-cli-v1");
    let (cli2_cert, cli2_key, cli2_der) = gen_cli("chaos-cli-v2");
    for k in [&ca_key, &srv_key] {
        fs::set_permissions(k, fs::Permissions::from_mode(0o600)).unwrap();
    }
    MtlsBundle {
        ca_cert,
        srv_cert,
        srv_key,
        cli1_cert,
        cli1_key,
        cli2_cert,
        cli2_key,
        cli2_der,
    }
}

#[test]
fn slice19_edge_wire_chaos_and_outbound_resilience_sighup_soak() {
    let tmp = TempDir::new("edge-outbound-chaos");
    let mtls = gen_mtls_bundle(&tmp.0);
    let active_cli_cert = tmp.0.join("active_cli.crt");
    let active_cli_key = tmp.0.join("active_cli.key");
    fs::copy(&mtls.cli1_cert, &active_cli_cert).unwrap();
    fs::copy(&mtls.cli1_key, &active_cli_key).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o600)).unwrap();

    // Programmable fault-injecting mTLS HTTP/1.1 keep-alive upstream:
    // mode 0 = transient chaos (alternating premature RST / 503 / 200 OK over keep-alive),
    // mode 1 = sustained 503 outage,
    // mode 2 = slow stall exceeding `timeoutMs`,
    // mode 3 = healthy 200 OK keep-alive (recording whether rotated client cert v2 was presented).
    let up_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    up_listener.set_nonblocking(true).unwrap();
    let up_port = up_listener.local_addr().unwrap().port();

    let mut client_roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(&mtls.ca_cert).unwrap() {
        client_roots.add(c.unwrap()).unwrap();
    }
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let verifier =
        WebPkiClientVerifier::builder_with_provider(Arc::new(client_roots), Arc::clone(&provider))
            .build()
            .unwrap();
    let srv_certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(&mtls.srv_cert)
        .unwrap()
        .map(|r| r.unwrap())
        .collect();
    let srv_key = PrivateKeyDer::from_pem_file(&mtls.srv_key).unwrap();
    let tls_srv_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_client_cert_verifier(verifier)
            .with_single_cert(srv_certs, srv_key)
            .unwrap(),
    );

    let chaos_mode = Arc::new(AtomicU8::new(0));
    let up_stop = Arc::new(AtomicBool::new(false));
    let up_hits = Arc::new(AtomicUsize::new(0));
    let up_conns = Arc::new(AtomicUsize::new(0));
    let saw_cli2 = Arc::new(AtomicBool::new(false));
    let cli2_der_expected = mtls.cli2_der.clone();

    let up_thread = {
        let chaos_mode = Arc::clone(&chaos_mode);
        let up_stop = Arc::clone(&up_stop);
        let up_hits = Arc::clone(&up_hits);
        let up_conns = Arc::clone(&up_conns);
        let saw_cli2 = Arc::clone(&saw_cli2);
        thread::spawn(move || {
            while !up_stop.load(Ordering::Relaxed) {
                match up_listener.accept() {
                    Ok((tcp, _)) => {
                        up_conns.fetch_add(1, Ordering::SeqCst);
                        let m_accept = chaos_mode.load(Ordering::SeqCst);
                        let h_pre = up_hits.load(Ordering::SeqCst);
                        // In mode 0, inject an immediate pre-TLS TCP RST every 5th connection!
                        if m_accept == 0 && h_pre % 5 == 1 {
                            up_hits.fetch_add(1, Ordering::SeqCst);
                            abort_tcp_rst(tcp);
                            continue;
                        }
                        let _ = tcp.set_nonblocking(false);
                        let _ = tcp.set_read_timeout(Some(Duration::from_millis(250)));
                        let _ = tcp.set_write_timeout(Some(Duration::from_millis(250)));
                        let Ok(conn) = rustls::ServerConnection::new(Arc::clone(&tls_srv_cfg))
                        else {
                            continue;
                        };
                        let mut tls = rustls::StreamOwned::new(conn, tcp);
                        while !up_stop.load(Ordering::Relaxed) {
                            let mut buf = [0u8; 2048];
                            match tls.read(&mut buf) {
                                Ok(0) => break,
                                Ok(_) => {
                                    if let Some(certs) = tls.conn.peer_certificates()
                                        && certs.first() == Some(&cli2_der_expected)
                                    {
                                        saw_cli2.store(true, Ordering::SeqCst);
                                    }
                                    let hit = up_hits.fetch_add(1, Ordering::SeqCst) + 1;
                                    match chaos_mode.load(Ordering::SeqCst) {
                                        0 => {
                                            // Transient chaos: 1st of pair -> 503 keep-alive, 2nd -> 200 keep-alive!
                                            if hit % 2 == 1 {
                                                let _ = tls.write_all(
                                                    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nflaky",
                                                );
                                                let _ = tls.flush();
                                            } else {
                                                let body = format!(r#"{{"ok":true,"hit":{hit}}}"#);
                                                let _ = write!(
                                                    tls,
                                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                                    body.len()
                                                );
                                                let _ = tls.flush();
                                            }
                                        }
                                        1 => {
                                            let _ = tls.write_all(
                                                b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"ok\":false,\"hit\":0}",
                                            );
                                            let _ = tls.flush();
                                            break;
                                        }
                                        2 => {
                                            // Slow response exceeding `timeoutMs: 220`
                                            thread::sleep(Duration::from_millis(340));
                                            let _ = tls.write_all(
                                                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                                            );
                                            break;
                                        }
                                        _ => {
                                            let is_v2 = saw_cli2.load(Ordering::SeqCst);
                                            let body = format!(
                                                r#"{{"ok":true,"hit":{hit},"cliV2":{is_v2}}}"#
                                            );
                                            let _ = write!(
                                                tls,
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                                                body.len()
                                            );
                                            let _ = tls.flush();
                                        }
                                    }
                                }
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        })
    };

    fs::write(
        tmp.0.join("edge_gw.ts"),
        r#"interface ListenMsg {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: { readonly cmd?: string } | null;
}
type UpBody = string | { readonly ok: boolean; readonly hit: number; readonly cliV2?: boolean };
type HttpReply =
  | {
      readonly from: "http";
      readonly tag: number;
      readonly ok: { readonly status: number; readonly headers: [string, string][]; readonly body: UpBody };
    }
  | { readonly from: "http"; readonly tag: number; readonly error: string };
type Msg = ListenMsg | HttpReply;
export const start: number = 0;
export function invariant(s: number): boolean { return s >= 0; }
export function handle(state: number, msg: Msg): [number, unknown] {
  if (msg.from === "listen") {
    let leakedSig = false;
    for (const [k] of msg.headers) {
      if (k === "x-sig") leakedSig = true;
    }
    if (msg.path === "/upstream") {
      const next = state + 1;
      return [next, { http: { origin: "chaos_up", method: "GET", path: "/probe", parse: "json", tag: next } }];
    }
    return [state + 1, { reply: { status: 200, json: { calls: state + 1, leakedSig, body: msg.body } } }];
  }
  if (!("error" in msg)) {
    return [state, { reply: { status: msg.ok.status, json: { upstream: msg.ok.body } } }];
  }
  return [state, { reply: { status: 502, json: { error: msg.error } } }];
}
"#,
    )
    .unwrap();

    let cur_secret = "SUPER_SECRET_CUR_99887766_DO_NOT_LEAK";
    let prev_secret = "SUPER_SECRET_PREV_55443322_DO_NOT_LEAK";

    let manifest_path = tmp.0.join("manifest.json");
    fs::write(
        &manifest_path,
        format!(
            r#"{{
  "processes": [{{ "name": "gw", "program": "edge_gw.ts", "http": ["chaos_up"] }}],
  "boxes": [],
  "listen": [
    {{
      "name": "edge",
      "bind": "127.0.0.1:0",
      "to": "gw",
      "parse": "json",
      "maxBodyBytes": 256,
      "allowCidrs": ["127.0.0.1/32", "::1/128"],
      "cors": {{
        "allowedOrigins": ["https://console.trusted.example"],
        "allowedMethods": ["GET", "POST"],
        "allowedHeaders": ["content-type", "x-sig"],
        "maxAgeSeconds": 60
      }},
      "auth": {{
        "type": "hmac-sha256",
        "header": "X-Sig",
        "env": "S19_CUR_SECRET",
        "prevEnv": "S19_PREV_SECRET",
        "prefix": "sha256=",
        "encoding": "hex",
        "stripHeader": true
      }},
      "rateLimit": {{
        "requestsPerSecond": 200,
        "burst": 12,
        "key": "ip",
        "maxKeys": 16
      }}
    }},
    {{
      "name": "cidr_locked",
      "bind": "127.0.0.1:0",
      "to": "gw",
      "allowCidrs": ["198.51.100.0/24"]
    }},
    {{
      "name": "admin",
      "bind": "127.0.0.1:0",
      "mode": "admin"
    }}
  ],
  "http": [
    {{
      "name": "chaos_up",
      "origin": "https://localhost:{up_port}",
      "allowPrivate": true,
      "timeoutMs": 220,
      "keepAlive": {{ "maxIdle": 4, "idleTimeoutMs": 15000 }},
      "retry": {{ "maxAttempts": 3, "initialBackoffMs": 10, "maxBackoffMs": 30, "retryStatuses": [503] }},
      "circuitBreaker": {{ "failureThreshold": 2, "resetTimeoutMs": 220, "halfOpenMaxCalls": 1 }},
      "tls": {{
        "ca": "ca.crt",
        "cert": "active_cli.crt",
        "key": "active_cli.key"
      }}
    }}
  ],
  "limits": {{ "deadline": 4000, "waiting": 64 }}
}}"#
        ),
    )
    .unwrap();

    let listen_file = tmp.0.join("listen.json");
    let mut daemon = ChildGuard::new(
        Command::new(TTS_BOX)
            .args([
                "serve",
                "--log-format=json",
                manifest_path.to_str().unwrap(),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("S19_CUR_SECRET", cur_secret)
            .env("S19_PREV_SECRET", prev_secret)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn tts-box serve"),
    );
    let addrs = wait_for_listen_file(&listen_file, &mut daemon);
    let edge_addr = addrs["edge"];
    let locked_addr = addrs["cidr_locked"];
    let admin_addr = addrs["admin"];

    #[cfg(target_os = "linux")]
    let rss_before = proc_rss_kib(daemon.id()).unwrap_or(0);

    let assert_no_secret_leak = |resp: &HttpResp, ctx: &str| {
        assert!(
            !resp.body.contains(cur_secret) && !resp.body.contains(prev_secret),
            "secret leaked in body during {ctx}: {}",
            resp.body
        );
        for (hk, hv) in &resp.headers {
            assert!(
                !hv.contains(cur_secret) && !hv.contains(prev_secret),
                "secret leaked in header {hk} during {ctx}: {hv}"
            );
        }
    };

    // --- Part A1: Exact-status malformed HTTP/1.1 wire matrix ---
    let long_header = format!(
        "GET /ping HTTP/1.1\r\nHost: localhost\r\nX-Big: {}\r\n\r\n",
        "A".repeat(70_000)
    );
    let over_cl_body = format!(
        "POST /ping HTTP/1.1\r\nHost: localhost\r\nContent-Length: 300\r\nConnection: close\r\n\r\n{}",
        "x".repeat(300)
    );
    let over_chunked_body = format!(
        "POST /ping HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n12c\r\n{}\r\n0\r\n\r\n",
        "y".repeat(300)
    );

    let exact_wire_cases: Vec<(&str, SocketAddr, Vec<u8>, u16)> = vec![
        (
            "negative_content_length",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: -5\r\n\r\n".to_vec(),
            400,
        ),
        (
            "overflow_content_length",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 99999999999999999999999999999999999999999\r\n\r\n".to_vec(),
            400,
        ),
        (
            "conflicting_duplicate_cl",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}".to_vec(),
            400,
        ),
        (
            "cl_plus_te_smuggling",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
            400,
        ),
        (
            "bogus_chunk_hex",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n\r\n".to_vec(),
            400,
        ),
        (
            "missing_chunk_crlf",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nabXX0\r\n\r\n".to_vec(),
            400,
        ),
        (
            "bad_http_method",
            edge_addr,
            b"TRACE /x HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            400,
        ),
        (
            "bad_http_version",
            edge_addr,
            b"GET /x HTTP/2.0\r\nHost: localhost\r\n\r\n".to_vec(),
            400,
        ),
        (
            "embedded_nul_in_header",
            edge_addr,
            b"GET /x HTTP/1.1\r\nHost: local\0host\r\n\r\n".to_vec(),
            400,
        ),
        (
            "embedded_ctl_in_path",
            edge_addr,
            b"GET /x\x07y HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
            400,
        ),
        (
            "bare_lf_line_ending",
            edge_addr,
            b"GET /x HTTP/1.1\nHost: localhost\r\n\r\n".to_vec(),
            400,
        ),
        (
            "invalid_utf8_body",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\n\xff\xfe".to_vec(),
            400,
        ),
        (
            "oversized_header_line",
            edge_addr,
            long_header.into_bytes(),
            413,
        ),
        (
            "oversized_cl_body",
            edge_addr,
            over_cl_body.into_bytes(),
            413,
        ),
        (
            "oversized_chunked_body",
            edge_addr,
            over_chunked_body.into_bytes(),
            413,
        ),
        (
            "cidr_denied_listener",
            locked_addr,
            b"GET /x HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".to_vec(),
            403,
        ),
        (
            "cors_allowed_preflight",
            edge_addr,
            b"OPTIONS /x HTTP/1.1\r\nHost: localhost\r\nOrigin: https://console.trusted.example\r\nAccess-Control-Request-Method: POST\r\nAccess-Control-Request-Headers: content-type, x-sig\r\nConnection: close\r\n\r\n".to_vec(),
            204,
        ),
        (
            "cors_denied_preflight",
            edge_addr,
            b"OPTIONS /x HTTP/1.1\r\nHost: localhost\r\nOrigin: https://evil.example\r\nAccess-Control-Request-Method: POST\r\nConnection: close\r\n\r\n".to_vec(),
            403,
        ),
        (
            "hmac_missing_sig_with_cors",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nOrigin: https://console.trusted.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
            401,
        ),
        (
            "hmac_bad_sig",
            edge_addr,
            b"POST /x HTTP/1.1\r\nHost: localhost\r\nX-Sig: sha256=0000000000000000000000000000000000000000000000000000000000000000\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_vec(),
            401,
        ),
    ];

    for (label, target, wire, want_status) in &exact_wire_cases {
        let resp = plain_request(*target, wire);
        assert_eq!(
            resp.status, *want_status,
            "wire case {label}: expected {want_status}, got {} ({})",
            resp.status, resp.body
        );
        assert_no_secret_leak(&resp, label);
        if *label == "hmac_missing_sig_with_cors" {
            assert_eq!(
                resp.headers
                    .get("access-control-allow-origin")
                    .map(String::as_str),
                Some("https://console.trusted.example")
            );
        }
    }

    // Abrupt EOF mid-headers and mid-body must never hang or crash listener!
    for truncated in [
        &b"POST /x HTTP/1.1\r\nHost: local"[..],
        &b"POST /x HTTP/1.1\r\nHost: localhost\r\nContent-Length: 50\r\n\r\nhalf"[..],
        &b"POST /x HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nabc"[..],
    ] {
        let mut s = TcpStream::connect(edge_addr).unwrap();
        s.write_all(truncated).unwrap();
        drop(s);
    }

    // Concurrent seeded wire fuzz barrage (120 connections across 4 threads)
    let mut fuzz_threads = Vec::new();
    for tid in 0..4_u64 {
        fuzz_threads.push(thread::spawn(move || {
            let mut trng = SplitMix64::new(0xABCD_0000 + tid);
            for _ in 0..30 {
                let kind = trng.range_usize(6);
                let payload: Vec<u8> = match kind {
                    0 => {
                        let len = trng.range_usize(90) + 1;
                        (0..len).map(|_| (trng.next_u64() & 0xFF) as u8).collect()
                    }
                    1 => format!(
                        "POST /f HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\nx",
                        trng.range_i32(-50, 2000)
                    )
                    .into_bytes(),
                    2 => b"GET /\x00bad HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec(),
                    3 => b"PUT /f HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nG\r\nx\r\n".to_vec(),
                    4 => b"POST /f HTTP/1.1\r\nHost: localhost\r\nX-Sig: sha256=deadbeef\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
                    _ => b"BADMETHOD / HTTP/1.1\r\n\r\n".to_vec(),
                };
                if let Ok(mut sock) = TcpStream::connect_timeout(&edge_addr, Duration::from_secs(2))
                {
                    let _ = sock.set_read_timeout(Some(Duration::from_millis(200)));
                    let _ = sock.set_write_timeout(Some(Duration::from_millis(200)));
                    let _ = sock.write_all(&payload);
                    if trng.bool_pct(50) {
                        abort_tcp_rst(sock);
                    } else {
                        let mut drain = [0u8; 512];
                        let _ = sock.read(&mut drain);
                    }
                }
            }
        }));
    }
    for t in fuzz_threads {
        t.join().unwrap();
    }

    // Verify both `S19_CUR_SECRET` and `S19_PREV_SECRET` authenticate cleanly, strip `X-Sig`,
    // and burst past 12 triggers `429` with `Retry-After`!
    let make_signed_req = |method: &str, path: &str, body: &str, secret: &str| -> Vec<u8> {
        let sig = hmac_sha256_hex(secret.as_bytes(), body.as_bytes());
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nX-Sig: sha256={sig}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    };

    let r_cur = plain_request(
        edge_addr,
        &make_signed_req("POST", "/ok", r#"{"cmd":"cur"}"#, cur_secret),
    );
    assert_eq!(r_cur.status, 200, "{}", r_cur.body);
    assert!(
        r_cur.body.contains(r#""leakedSig":false"#),
        "stripHeader must strip X-Sig: {}",
        r_cur.body
    );

    let r_prev = plain_request(
        edge_addr,
        &make_signed_req("POST", "/ok", r#"{"cmd":"prev"}"#, prev_secret),
    );
    assert_eq!(r_prev.status, 200, "{}", r_prev.body);

    let mut saw_429 = false;
    for _ in 0..25 {
        let r = plain_request(edge_addr, &make_signed_req("GET", "/ok", "", cur_secret));
        assert_no_secret_leak(&r, "rate_limit_burst");
        if r.status == 429 {
            assert!(r.headers.contains_key("retry-after"));
            saw_429 = true;
            break;
        }
    }
    assert!(saw_429, "expected per-IP rateLimit burst to trigger 429");

    // Let bucket refill (at 200 rps, 40ms refills 8 tokens) before Part B.
    thread::sleep(Duration::from_millis(50));

    // --- Part B: Outbound `keepAlive` + `retry` + `circuitBreaker` + `SIGHUP` Chaos Soak ---
    // Phase 1 (`chaos_mode = 0`): Transient RST + 503 + keep-alive 200 OK -> all 4 calls succeed via retries & pool reuse!
    chaos_mode.store(0, Ordering::SeqCst);
    for i in 0..4 {
        let r = plain_request(
            edge_addr,
            &make_signed_req("GET", "/upstream", "", cur_secret),
        );
        assert_eq!(
            r.status, 200,
            "phase 1 transient chaos call {i} failed: {}",
            r.body
        );
    }

    // Phase 2 (`chaos_mode = 1` then `2`): Sustained 503 + slow timeout (> 220ms) trips `circuitBreaker` (`failureThreshold: 2`)!
    chaos_mode.store(1, Ordering::SeqCst);
    let r_fail1 = plain_request(
        edge_addr,
        &make_signed_req("GET", "/upstream", "", cur_secret),
    );
    assert_eq!(r_fail1.status, 503, "{}", r_fail1.body);

    chaos_mode.store(2, Ordering::SeqCst);
    let r_fail2 = plain_request(
        edge_addr,
        &make_signed_req("GET", "/upstream", "", cur_secret),
    );
    assert_eq!(r_fail2.status, 502, "{}", r_fail2.body);
    assert!(r_fail2.body.contains("timeout"), "{}", r_fail2.body);

    // Circuit MUST now be Open: fast-fail immediately with `circuit_open` and ZERO new upstream hits!
    let hits_at_open = up_hits.load(Ordering::SeqCst);
    for _ in 0..3 {
        let r_open = plain_request(
            edge_addr,
            &make_signed_req("GET", "/upstream", "", cur_secret),
        );
        assert_eq!(r_open.status, 502);
        assert!(
            r_open.body.contains("circuit_open"),
            "expected circuit_open fast-fail, got: {}",
            r_open.body
        );
    }
    assert_eq!(
        up_hits.load(Ordering::SeqCst),
        hits_at_open,
        "open circuit must not touch upstream"
    );

    // Phase 3: Rotate mTLS client cert to `chaos-cli-v2`, send `SIGHUP` (flushing keepAlive pool),
    // switch upstream to healthy mode `3`, wait `resetTimeoutMs`, and verify Half-Open -> Closed recovery on `v2`!
    fs::copy(&mtls.cli2_cert, &active_cli_cert).unwrap();
    fs::copy(&mtls.cli2_key, &active_cli_key).unwrap();
    fs::set_permissions(&active_cli_key, fs::Permissions::from_mode(0o600)).unwrap();

    // SAFETY: `daemon.id()` is our live child process; `SIGHUP` triggers live TLS reload + pool flush.
    unsafe {
        libc::kill(daemon.id() as libc::pid_t, libc::SIGHUP);
    }

    let reload_deadline = Instant::now() + Duration::from_secs(4);
    loop {
        let met = plain_request(
            admin_addr,
            b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        let vals = parse_prometheus_metrics(&met.body);
        if vals.get("tts_box_reloads_total").copied().unwrap_or(0) >= 1 {
            break;
        }
        assert!(Instant::now() < reload_deadline, "SIGHUP reload timed out");
        thread::sleep(Duration::from_millis(15));
    }

    chaos_mode.store(3, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(240)); // past `resetTimeoutMs: 220`

    let conns_before_rec = up_conns.load(Ordering::SeqCst);
    for i in 0..3 {
        let r_rec = plain_request(
            edge_addr,
            &make_signed_req("GET", "/upstream", "", cur_secret),
        );
        assert_eq!(r_rec.status, 200, "recovery call {i}: {}", r_rec.body);
        assert!(
            r_rec.body.contains(r#""cliV2":true"#),
            "post-SIGHUP connection must present rotated client cert v2: {}",
            r_rec.body
        );
    }
    assert_eq!(
        up_conns.load(Ordering::SeqCst) - conns_before_rec,
        1,
        "all 3 post-recovery calls must reuse a single new v2 keep-alive TLS socket"
    );

    // Healthz, bounded memory, and Prometheus metrics check!
    let health = plain_request(
        admin_addr,
        b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(health.status, 200);

    #[cfg(target_os = "linux")]
    if let Some(rss_after) = proc_rss_kib(daemon.id()) {
        assert!(
            rss_after < rss_before.saturating_add(120_000),
            "RSS grew excessively under wire/outbound chaos: before={rss_before} KiB, after={rss_after} KiB"
        );
    }

    let met_final = plain_request(
        admin_addr,
        b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(met_final.status, 200);
    let mvals = parse_prometheus_metrics(&met_final.body);
    assert!(mvals["tts_box_http_ip_denied_total"] >= 1);
    assert!(mvals["tts_box_http_auth_failures_total"] >= 2);
    assert!(mvals["tts_box_http_rate_limited_total"] >= 1);
    assert!(mvals["tts_box_http_outbound_retries_total"] >= 3);
    assert!(mvals["tts_box_http_outbound_pool_reuses_total"] >= 3);
    assert!(mvals["tts_box_http_outbound_circuit_open_total"] >= 3);
    assert_eq!(mvals["tts_box_http_outbound_circuits_open"], 0);
    assert_eq!(mvals["tts_box_reloads_total"], 1);
    assert_eq!(mvals["tts_box_reload_failures_total"], 0);

    let (code, stdout_bytes, stderr_logs) = daemon.finish_sigterm();
    assert_eq!(code, Some(0));
    up_stop.store(true, Ordering::SeqCst);
    let _ = up_thread.join();

    let stdout_str = String::from_utf8_lossy(&stdout_bytes);
    assert!(
        !stdout_str.contains(cur_secret)
            && !stdout_str.contains(prev_secret)
            && !stderr_logs.contains(cur_secret)
            && !stderr_logs.contains(prev_secret),
        "HMAC secret leaked into daemon stdout/stderr logs!"
    );
    assert!(stderr_logs.contains(r#""event":"circuit_open""#));
    assert!(stderr_logs.contains(r#""event":"circuit_closed""#));
    assert!(stderr_logs.contains(r#""event":"reload""#));
}
