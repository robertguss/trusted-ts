#[path = "common/boxes.rs"]
mod boxes;

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use boxes::{BOX, runtime};
use rusqlite::{Connection, params};

const _: &str = env!("CARGO_BIN_EXE_tts");

fn fuzz_iters() -> usize {
    env::var("TTS_FUZZ_ITERS")
        .ok()
        .and_then(|v| v.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(10_000)
}

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper.max(1)
    }

    fn choose<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.range(items.len())]
    }
}

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = env::temp_dir().join(format!("tts-fuzz-{tag}-{}-{id}", std::process::id()));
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

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn set_abort_close(stream: &TcpStream) {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: `stream` is a live `TcpStream` and `linger` is a valid `libc::linger` on the stack.
    unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            (&raw const linger).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        );
    }
}

fn send_raw_http_once(addr: SocketAddr, wire: &[u8]) -> Option<(u16, String, Vec<u8>)> {
    let mut stream = TcpStream::connect_timeout(&addr, Duration::from_secs(2)).ok()?;
    let _ = stream.set_nodelay(true);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
    let _ = stream.write_all(wire);
    let _ = stream.flush();
    let _ = stream.shutdown(std::net::Shutdown::Write);

    let mut buf = Vec::with_capacity(512);
    let mut scratch = [0u8; 2048];
    let hdr_end = loop {
        match stream.read(&mut scratch) {
            Ok(0) | Err(_) => {
                set_abort_close(&stream);
                return None;
            }
            Ok(n) => {
                buf.extend_from_slice(&scratch[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 65536 {
                    set_abort_close(&stream);
                    return None;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end - 4]).into_owned();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())?;
    let cl: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < hdr_end + cl {
        match stream.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
        }
    }
    set_abort_close(&stream);
    let body = buf.get(hdr_end..hdr_end + cl).unwrap_or(&[]).to_vec();
    Some((status, head, body))
}

struct ServerGuard(Child);

impl Drop for ServerGuard {
    fn drop(&mut self) {
        // SAFETY: `self.0` is a live un-waited `Child` owned by `ServerGuard`.
        unsafe {
            libc::kill(self.0.id() as i32, libc::SIGTERM);
        }
        let _ = self.0.wait();
    }
}

fn wait_port_ready(addr: SocketAddr) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Ok(s) = TcpStream::connect_timeout(&addr, Duration::from_millis(50)) {
            set_abort_close(&s);
            return;
        }
        thread::sleep(Duration::from_millis(15));
    }
    panic!("server did not bind {addr} within 5s");
}

fn mutate_bytes(rng: &mut Rng, base: &[u8]) -> Vec<u8> {
    let mut out = base.to_vec();
    if out.is_empty() {
        return vec![rng.next_u64() as u8];
    }
    match rng.range(4) {
        0 => {
            let idx = rng.range(out.len());
            out[idx] ^= 1u8 << (rng.range(8) as u32);
        }
        1 => {
            out.pop();
        }
        2 => {
            out.push(b'a');
        }
        _ => {
            let idx = rng.range(out.len());
            out[idx] = *rng.choose(&[0x00, b'\r', b'\n', 0x7f, 0xff, b'=', b'+', b'G']);
        }
    }
    out
}

fn build_adversarial_http_wire(rng: &mut Rng, valid_bearer: &str) -> (Vec<u8>, bool) {
    match rng.range(14) {
        // 0: Request smuggling CL + TE
        0 => (
            b"POST /hook HTTP/1.1\r\nHost: localhost\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
                .to_vec(),
            false,
        ),
        // 1: Duplicate conflicting Content-Length
        1 => (
            b"POST /hook HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\n{}"
                .to_vec(),
            false,
        ),
        // 2: usize::MAX / 64-bit overflow hex chunk size
        2 => (
            b"POST /hook HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\nffffffffffffffffffff\r\n{}\r\n0\r\n\r\n"
                .to_vec(),
            false,
        ),
        // 3: Malformed chunk size / non-hex / negative
        3 => {
            let bad_sz = rng.choose(&["-5", "1g", "", "12 3", "0x4", "+2"]);
            (
                format!(
                    "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {valid_bearer}\r\nTransfer-Encoding: chunked\r\n\r\n{bad_sz}\r\n{{}}\r\n0\r\n\r\n"
                )
                .into_bytes(),
                false,
            )
        }
        // 4: Chunk trailer injection with embedded NUL or bare LF or invalid header name
        4 => {
            let bad_trailer: &[u8] = rng.choose(&[
                b"X-Bad\x00Name: 1\r\n\r\n".as_slice(),
                b"NoColonTrailer\r\n\r\n".as_slice(),
                b"X-Ctl: val\x07\r\n\r\n".as_slice(),
                b"Transfer-Encoding: chunked\n\n".as_slice(),
            ]);
            let mut w = format!(
                "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {valid_bearer}\r\nTransfer-Encoding: chunked\r\n\r\n2\r\n{{}}\r\n0\r\n"
            )
            .into_bytes();
            w.extend_from_slice(bad_trailer);
            (w, false)
        }
        // 5: Split invalid UTF-8 sequence across two valid chunks
        5 => {
            let mut w = format!(
                "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {valid_bearer}\r\nTransfer-Encoding: chunked\r\n\r\n"
            )
            .into_bytes();
            if rng.range(2) == 0 {
                w.extend_from_slice(b"1\r\n\xff\r\n0\r\n\r\n");
            } else {
                w.extend_from_slice(b"2\r\n\"\xc3\r\n2\r\n\x28\"\r\n0\r\n\r\n");
            }
            (w, false)
        }
        // 6: Embedded NUL / CR / LF in request line or header
        6 => {
            let mut w = b"GET /ok\x00path HTTP/1.1\r\nHost: localhost\r\n\r\n".to_vec();
            if rng.range(2) == 0 {
                w = b"GET /ok HTTP/1.1\r\nHost: local\rhost\r\n\r\n".to_vec();
            }
            (w, false)
        }
        // 7..=10: Adversarial Bearer token mutations (must NEVER false-accept!)
        7..=10 => {
            let mut mutated = mutate_bytes(rng, valid_bearer.as_bytes());
            if mutated == valid_bearer.as_bytes() {
                mutated[0] ^= 0x01;
            }
            let prefix = rng.choose(&["Bearer ", "bearer ", "Token ", "", "Bearer  "]);
            let mut w = b"POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: ".to_vec();
            w.extend_from_slice(prefix.as_bytes());
            w.extend_from_slice(&mutated);
            w.extend_from_slice(b"\r\nContent-Length: 2\r\n\r\n{}");
            (w, false)
        }
        // 11: Duplicate Authorization headers (must be rejected!)
        11 => (
            format!(
                "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {valid_bearer}\r\nAuthorization: Bearer {valid_bearer}\r\nContent-Length: 2\r\n\r\n{{}}"
            )
            .into_bytes(),
            false,
        ),
        // 12: Valid chunked + valid Bearer control (must succeed with 200!)
        12 => (
            format!(
                "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {valid_bearer}\r\nTransfer-Encoding: chunked\r\n\r\n6\r\n{{\"x\":1\r\n1\r\n}}\r\n0\r\nX-Trace: ok\r\n\r\n"
            )
            .into_bytes(),
            true,
        ),
        // 13: Random raw byte corruption of unauthenticated request
        _ => {
            let unauth = "POST /hook HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong\r\nContent-Length: 7\r\n\r\n{\"x\":1}";
            (mutate_bytes(rng, unauth.as_bytes()), false)
        }
    }
}

fn send_wire(
    stream: &mut Option<TcpStream>,
    addr: SocketAddr,
    wire: &[u8],
) -> Option<(u16, String, Vec<u8>)> {
    if stream.is_none() {
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(1)).ok()?;
        let _ = s.set_nodelay(true);
        let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
        let _ = s.set_write_timeout(Some(Duration::from_millis(250)));
        *stream = Some(s);
    }
    let s = stream.as_mut().unwrap();
    if s.write_all(wire).is_err() || s.flush().is_err() {
        set_abort_close(s);
        *stream = None;
        return send_raw_http_once(addr, wire);
    }
    let mut buf = Vec::with_capacity(512);
    let mut scratch = [0u8; 2048];
    let hdr_end = loop {
        match s.read(&mut scratch) {
            Ok(0) | Err(_) => {
                set_abort_close(s);
                *stream = None;
                return None;
            }
            Ok(n) => {
                buf.extend_from_slice(&scratch[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                if buf.len() > 65536 {
                    set_abort_close(s);
                    *stream = None;
                    return None;
                }
            }
        }
    };
    let head = String::from_utf8_lossy(&buf[..hdr_end - 4]).into_owned();
    let status = head
        .lines()
        .next()?
        .split_whitespace()
        .nth(1)?
        .parse::<u16>()
        .ok()?;
    let cl: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    while buf.len() < hdr_end + cl {
        match s.read(&mut scratch) {
            Ok(0) | Err(_) => break,
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
        }
    }
    let closed = head.to_ascii_lowercase().contains("connection: close");
    if closed {
        set_abort_close(s);
        *stream = None;
    }
    let body = buf.get(hdr_end..hdr_end + cl).unwrap_or(&[]).to_vec();
    Some((status, head, body))
}

fn spawn_fuzz_host(dir: &Path) -> (ServerGuard, SocketAddr, SocketAddr, SocketAddr, SocketAddr) {
    let rt = runtime();
    let p_bearer = free_port();
    let p_hmac_hex = free_port();
    let p_hmac_b64 = free_port();
    let p_mcp = free_port();
    let echo_ts = dir.join("echo.ts");
    fs::write(
        &echo_ts,
        r#"
type In =
  | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string }
  | { from: "caller"; msg: { readonly x?: number } };
export const start: number = 0;
export function handle(s: number, _msg: In) {
  return [s + 1, { reply: { status: 200, body: "ok" } }];
}
"#,
    )
    .unwrap();
    let mf_path = dir.join("manifest.json");
    fs::write(
        &mf_path,
        format!(
            r#"{{
  "processes": [
    {{ "name": "web", "program": {echo_ts:?} }}
  ],
  "listen": [
    {{
      "name": "b",
      "bind": "127.0.0.1:{p_bearer}",
      "to": "web",
      "auth": {{ "type": "bearer", "env": "FZ_BEARER" }}
    }},
    {{
      "name": "hh",
      "bind": "127.0.0.1:{p_hmac_hex}",
      "to": "web",
      "auth": {{ "type": "hmac-sha256", "header": "X-Sig-Hex", "prefix": "sha256=", "encoding": "hex", "env": "FZ_HMAC" }}
    }},
    {{
      "name": "hb",
      "bind": "127.0.0.1:{p_hmac_b64}",
      "to": "web",
      "auth": {{ "type": "hmac-sha256", "header": "X-Sig-B64", "prefix": "v1=", "encoding": "base64", "env": "FZ_HMAC" }}
    }},
    {{
      "name": "m",
      "bind": "127.0.0.1:{p_mcp}",
      "mode": "mcp",
      "path": "/mcp",
      "allowedOrigins": ["https://trusted.example"]
    }}
  ],
  "boxes": [],
  "limits": {{ "deadline": 5000, "waiting": 64 }}
}}"#
        ),
    )
    .unwrap();

    let mut cmd = Command::new(BOX);
    cmd.args(["serve", mf_path.to_str().unwrap()])
        .env("FZ_BEARER", "super-secret-bearer-token-93")
        .env("FZ_HMAC", "hmac-signing-key-93")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if env::var_os("XDG_RUNTIME_DIR").is_none() {
        cmd.env("XDG_RUNTIME_DIR", rt);
    }
    let child = cmd.spawn().expect("spawn tts-box serve");
    let guard = ServerGuard(child);
    let a_bearer = SocketAddr::from(([127, 0, 0, 1], p_bearer));
    let a_hex = SocketAddr::from(([127, 0, 0, 1], p_hmac_hex));
    let a_b64 = SocketAddr::from(([127, 0, 0, 1], p_hmac_b64));
    let a_mcp = SocketAddr::from(([127, 0, 0, 1], p_mcp));
    for a in [a_bearer, a_hex, a_b64, a_mcp] {
        wait_port_ready(a);
    }
    (guard, a_bearer, a_hex, a_b64, a_mcp)
}

#[test]
fn fuzz_http_chunked_and_auth_and_mcp_streamable_http() {
    let iters = fuzz_iters();
    let dir = TempDir::new("net");
    let (_srv, a_bearer, a_hex, a_b64, a_mcp) = spawn_fuzz_host(dir.path());
    let bearer_tok = "super-secret-bearer-token-93";
    // Precomputed valid HMAC-SHA256("hmac-signing-key-93", "{}") in hex & base64 for control vs mutation:
    let valid_hex = "77df1e044d7f7b8a8366c9e546b823df44ca2674cb59d143fb16e00ea4c6c56f";
    let valid_b64 = "d98eBE1/e4qDZsnlRrgt30TKJnTLWdFD+xbgDqTGxW8=";

    // 1. 10,000 seeded HTTP/1.1 + chunked + Bearer/HMAC-SHA256 mutations across 4 worker threads
    let workers = 4usize;
    let per_worker = iters.div_ceil(workers);
    thread::scope(|s| {
        for w in 0..workers {
            s.spawn(move || {
                let mut rng = Rng::new(0x000A_11CE_0000 + (w as u64));
                let mut conn: Option<TcpStream> = None;
                for _ in 0..per_worker {
                    match rng.range(6) {
                        0..=3 => {
                            let (wire, expect_ok) = build_adversarial_http_wire(&mut rng, bearer_tok);
                            if let Some((status, _, _)) = send_wire(&mut conn, a_bearer, &wire) {
                                if expect_ok {
                                    assert!(matches!(status, 200 | 503), "unexpected status {status} on valid chunked");
                                } else {
                                    assert_ne!(status, 200, "false accept on adversarial HTTP/Bearer wire");
                                }
                            }
                        }
                        4 => {
                            let mut sig = mutate_bytes(&mut rng, valid_hex.as_bytes());
                            if sig == valid_hex.as_bytes() {
                                sig[0] ^= 1;
                            }
                            let pfx = rng.choose(&["sha256=", "SHA256=", "", "sha256= "]);
                            let mut wire = format!("POST /h HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nX-Sig-Hex: {pfx}").into_bytes();
                            wire.extend_from_slice(&sig);
                            wire.extend_from_slice(b"\r\n\r\n{}");
                            if let Some((st, _, _)) = send_raw_http_once(a_hex, &wire) {
                                assert!(matches!(st, 400 | 401), "HMAC hex mutation must yield 400 or 401, got {st}");
                            }
                        }
                        _ => {
                            let mut sig = mutate_bytes(&mut rng, valid_b64.as_bytes());
                            if sig == valid_b64.as_bytes() {
                                sig[0] ^= 1;
                            }
                            if rng.range(3) == 0 && sig.len() == 44 {
                                sig[42] = b'B';
                                sig[43] = b'=';
                            }
                            let mut wire = b"POST /h HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\nX-Sig-B64: v1=".to_vec();
                            wire.extend_from_slice(&sig);
                            wire.extend_from_slice(b"\r\n\r\n{}");
                            if let Some((st, _, _)) = send_raw_http_once(a_b64, &wire) {
                                assert!(matches!(st, 400 | 401), "HMAC base64 mutation must yield 400 or 401, got {st}");
                            }
                        }
                    }
                }
            });
        }
    });

    // Verify server survived all 10,000 adversarial HTTP/auth wires cleanly:
    let probe = format!(
        "POST /ok HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_tok}\r\nContent-Length: 2\r\n\r\n{{}}"
    );
    let (pst, _, _) =
        send_raw_http_once(a_bearer, probe.as_bytes()).expect("server alive after HTTP fuzz");
    assert_eq!(pst, 200);

    // 2. 10,000 seeded MCP JSON-RPC 2.0 + Streamable HTTP Origin + session flood mutations
    let deep_json = format!(
        "{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\",\"params\":{}{}{}}}",
        "[".repeat(80),
        "0",
        "]".repeat(80)
    );
    let deep_arc = Arc::new(deep_json);
    thread::scope(|s| {
        for w in 0..workers {
            let deep_ref = Arc::clone(&deep_arc);
            s.spawn(move || {
                let mut rng = Rng::new(0xB0B_5EED + (w as u64));
                let mut conn: Option<TcpStream> = None;
                for _ in 0..per_worker {
                    match rng.range(6) {
                        // Adversarial Origin headers -> MUST always be 403!
                        0 | 1 => {
                            let bad_origin = rng.choose(&[
                                "http://localhost.evil.com",
                                "http://localhost@evil.com",
                                "http://127.0.0.1.evil.com",
                                "ftp://127.0.0.1:8080",
                                "https://127.0.0.2:8080",
                                "http://[::2]:8080",
                                "http://localhost:0",
                                "http://localhost:99999",
                                "null",
                                "https://trusted.example.evil.com",
                            ]);
                            let req = format!(
                                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: {bad_origin}\r\nContent-Type: application/json\r\nContent-Length: 36\r\n\r\n{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"x\"}}"
                            );
                            if let Some((st, _, _)) = send_wire(&mut conn, a_mcp, req.as_bytes()) {
                                assert_eq!(st, 403, "origin {bad_origin} must be 403");
                            }
                        }
                        // Duplicate Origin header -> 403
                        2 => {
                            let req = "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://localhost\r\nOrigin: https://trusted.example\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}";
                            if let Some((st, _, _)) = send_wire(&mut conn, a_mcp, req.as_bytes()) {
                                assert_eq!(st, 403);
                            }
                        }
                        // Deeply nested > 64 JSON-RPC payload -> 200 with -32700 parse error, never stack overflow
                        3 => {
                            let req = format!(
                                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: http://127.0.0.1:3000\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                deep_ref.len(),
                                deep_ref
                            );
                            if let Some((st, _, body)) = send_wire(&mut conn, a_mcp, req.as_bytes()) {
                                assert_eq!(st, 200);
                                assert!(String::from_utf8_lossy(&body).contains("-32700"));
                            }
                        }
                        // Malformed JSON-RPC envelopes / invalid id types / batch / bad jsonrpc version
                        _ => {
                            let payload = rng.choose(&[
                                r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#,
                                r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#,
                                r#"{"jsonrpc":"2.0","id":[],"method":"ping"}"#,
                                r#"{"jsonrpc":"2.0","id":true,"method":"ping"}"#,
                                r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#,
                                r#"{"jsonrpc":"2.0","id":1,"method":42}"#,
                                r#"{"jsonrpc":"2.0","id":1"#,
                            ]);
                            let mut raw = payload.as_bytes().to_vec();
                            if rng.range(3) == 0 {
                                raw = mutate_bytes(&mut rng, &raw);
                            }
                            let mut req = format!(
                                "POST /mcp HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                                raw.len()
                            )
                            .into_bytes();
                            req.extend_from_slice(&raw);
                            if let Some((st, _, _)) = send_wire(&mut conn, a_mcp, &req) {
                                assert!(matches!(st, 200 | 202 | 400), "unexpected status {st}");
                            }
                        }
                    }
                }
            });
        }
    });

    // Session flood eviction bound check (`waiting = 64` -> `max_sessions = 256`):
    let mut sids = Vec::new();
    let mut sconn: Option<TcpStream> = None;
    let init_body = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#;
    for _ in 0..270 {
        let req = format!(
            "POST /mcp HTTP/1.1\r\nHost: localhost\r\nOrigin: https://trusted.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{init_body}",
            init_body.len()
        );
        let (st, head, _) = send_wire(&mut sconn, a_mcp, req.as_bytes()).expect("mcp initialize");
        assert_eq!(st, 200);
        let sid = head
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("mcp-session-id")
                    .then(|| v.trim().to_string())
            })
            .expect("Mcp-Session-Id header");
        sids.push(sid);
    }
    let ping_body = r#"{"jsonrpc":"2.0","id":2,"method":"ping"}"#;
    let old_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        sids[0],
        ping_body.len()
    );
    assert_eq!(
        send_wire(&mut sconn, a_mcp, old_req.as_bytes()).unwrap().0,
        404
    );
    let newest_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: localhost\r\nMcp-Session-Id: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping_body}",
        sids.last().unwrap(),
        ping_body.len()
    );
    assert_eq!(
        send_wire(&mut sconn, a_mcp, newest_req.as_bytes())
            .unwrap()
            .0,
        200
    );
}

#[test]
fn fuzz_sqlite_wal_recovery_corruption_and_compaction_equivalence() {
    let iters = fuzz_iters();
    let dir = TempDir::new("wal");

    // Actor program for deterministic `tts-box replay` pre/post compaction equivalence:
    let actor_ts = dir.path().join("wal_actor.ts");
    fs::write(
        &actor_ts,
        r#"
export const start: { count: number; acc: number } = { count: 0, acc: 0 };
export function handle(
  state: { count: number; acc: number },
  env: { readonly from: "caller"; readonly msg: { readonly delta: number } },
): [{ count: number; acc: number }, { readonly reply: number }] {
  const next = { count: state.count + 1, acc: state.acc + env.msg.delta };
  return [next, { reply: next.acc }];
}
"#,
    )
    .unwrap();
    let manifest = dir.path().join("manifest.json");
    fs::write(
        &manifest,
        format!(
            r#"{{
  "processes": [
    {{ "name": "main", "program": {actor_ts:?} }},
    {{ "name": "helper", "program": {actor_ts:?} }}
  ],
  "pools": [
    {{ "name": "worker", "program": {actor_ts:?} }}
  ],
  "boxes": []
}}"#
        ),
    )
    .unwrap();

    let schema = "
        CREATE TABLE wal_turns (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            workflow_id INTEGER NOT NULL,
            process TEXT NOT NULL,
            kind TEXT NOT NULL,
            cap INTEGER,
            envelope_json TEXT NOT NULL,
            effect_kind TEXT NOT NULL,
            effect_json TEXT NOT NULL
        );
        CREATE TABLE wal_snapshots (
            process TEXT NOT NULL,
            snap_seq INTEGER NOT NULL,
            kind TEXT NOT NULL,
            cap INTEGER,
            state_json TEXT NOT NULL,
            PRIMARY KEY (process, snap_seq)
        );
    ";

    // Partition `iters` (default 10,000) across 40 multi-actor WAL databases (250 ops each) in parallel:
    let dbs = 40usize;
    let ops_per_db = iters.div_ceil(dbs);
    let base_dir = dir.path().to_path_buf();
    let manifest_path = manifest.clone();

    thread::scope(|s| {
        for t in 0..8usize {
            let base = base_dir.clone();
            let man_p = manifest_path.clone();
            s.spawn(move || {
                let mut rng = Rng::new(0x5011_7E00 + (t as u64));
                let procs = [
                    ("main", "wal_actor"),
                    ("worker:k0", "wal_actor"),
                    ("worker:k1", "wal_actor"),
                    ("helper", "wal_actor"),
                ];
                for idx in (t..dbs).step_by(8) {
                    let wal_path = base.join(format!("fz_{idx}.sqlite"));
                    if idx % 5 == 4 {
                        let mut raw = match idx % 4 {
                            0 => b"not a sqlite file at all\x00\xff\xfe".to_vec(),
                            1 => {
                                let c = Connection::open(&wal_path).unwrap();
                                c.execute_batch("CREATE TABLE wal_turns (seq INTEGER);").unwrap();
                                drop(c);
                                fs::read(&wal_path).unwrap()
                            }
                            _ => {
                                let c = Connection::open(&wal_path).unwrap();
                                c.execute_batch(schema).unwrap();
                                drop(c);
                                let mut bytes = fs::read(&wal_path).unwrap();
                                bytes.truncate(bytes.len() / 3);
                                bytes
                            }
                        };
                        for _ in 0..ops_per_db {
                            raw = mutate_bytes(&mut rng, &raw);
                        }
                        fs::write(&wal_path, &raw).unwrap();
                        let st_out = Command::new(BOX)
                            .args(["wal", "status", wal_path.to_str().unwrap()])
                            .output()
                            .unwrap();
                        assert!(st_out.status.code().is_some(), "tts-box wal status panicked on corrupt DB");
                        let cmp_out = Command::new(BOX)
                            .args(["wal", "compact", man_p.to_str().unwrap(), wal_path.to_str().unwrap()])
                            .output()
                            .unwrap();
                        assert!(cmp_out.status.code().is_some(), "tts-box wal compact panicked on corrupt DB");
                        continue;
                    }

                    let conn = Connection::open(&wal_path).unwrap();
                    conn.pragma_update(None, "journal_mode", "WAL").unwrap();
                    conn.execute_batch(schema).unwrap();
                    let mut states: [(i64, i64); 4] = [(0, 0); 4];

                    for (wf_id, step) in (1i64..).zip(0..ops_per_db) {
                        let p_idx = rng.range(procs.len());
                        let (pname, pkind) = procs[p_idx];
                        let delta = (rng.range(201) as i64) - 100;
                        states[p_idx].0 += 1;
                        states[p_idx].1 += delta;
                        let env_json = format!(r#"{{"from":"caller","msg":{{"delta":{delta}}}}}"#);
                        let eff_json = format!(r#"{{"reply":{}}}"#, states[p_idx].1);
                        conn.execute(
                            "INSERT INTO wal_turns (workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json)
                             VALUES (?1, ?2, ?3, NULL, ?4, 'reply', ?5)",
                            params![wf_id, pname, pkind, env_json, eff_json],
                        )
                        .unwrap();
                        let seq = conn.last_insert_rowid();

                        if step % 9 == 0 {
                            let st_json = format!(r#"{{"count":{},"acc":{}}}"#, states[p_idx].0, states[p_idx].1);
                            conn.execute(
                                "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json)
                                 VALUES (?1, ?2, ?3, NULL, ?4)",
                                params![pname, seq, pkind, st_json],
                            )
                            .unwrap();
                        }
                    }
                    drop(conn);

                    let pre_status = Command::new(BOX)
                        .args(["wal", "status", wal_path.to_str().unwrap()])
                        .output()
                        .unwrap();
                    assert_eq!(pre_status.status.code(), Some(0));

                    let mut pre_replays = Vec::new();
                    for &(pname, _) in &procs {
                        let r = Command::new(BOX)
                            .args(["replay", man_p.to_str().unwrap(), wal_path.to_str().unwrap(), &format!("--process={pname}")])
                            .output()
                            .unwrap();
                        assert_eq!(r.status.code(), Some(0), "pre-compact replay failed: {}", String::from_utf8_lossy(&r.stderr));
                        pre_replays.push(r.stdout);
                    }

                    let cmp = Command::new(BOX)
                        .args(["wal", "compact", man_p.to_str().unwrap(), wal_path.to_str().unwrap(), "--keep-snapshots=1"])
                        .output()
                        .unwrap();
                    assert_eq!(cmp.status.code(), Some(0), "compact failed: {}", String::from_utf8_lossy(&cmp.stderr));

                    for (pi, &(pname, _)) in procs.iter().enumerate() {
                        let r = Command::new(BOX)
                            .args(["replay", man_p.to_str().unwrap(), wal_path.to_str().unwrap(), &format!("--process={pname}")])
                            .output()
                            .unwrap();
                        assert_eq!(r.status.code(), Some(0));
                        assert_eq!(r.stdout, pre_replays[pi], "post-compaction replay mismatch on {pname}");
                    }
                }
            });
        }
    });
}
