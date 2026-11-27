//! Slice 19 (`v0.19.0`, PR 19.2) Pre-1.0 Hardening Integration Suite:
//! 1. **Engine Differential Fuzzing vs Node 24 & Z3 Soundness** (`fuzz.rs`)
//! 2. **`SIGKILL` Crash-Consistency & Online WAL Compaction Soak** (`soak.rs`)
//! 3. **Edge & Resilience Chaos Fuzzing** (`soak.rs`)

mod fuzz;
mod soak;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Child;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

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
