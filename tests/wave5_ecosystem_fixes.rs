//! Regression tests for Wave 5 data, realtime, cloud SDK, and observability gauntlet fixes:
//! 1. Linux Landlock `SYSTEM` read list includes `/proc/self/stat` so Node's built-in
//!    `process.memoryUsage()` (used by `@sentry/node`, `prom-client`, and OpenTelemetry runtime
//!    metrics) succeeds without granting any other `/proc` path (`/proc/1/stat`, `/proc/self/environ`,
//!    and `/proc/self/cgroup` without `--memory` remain strictly `EACCES`).

#[cfg(target_os = "linux")]
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
#[test]
fn sandbox_allows_process_memory_usage_via_proc_self_stat_while_blocking_other_proc_files() {
    let tts_box = env!("CARGO_BIN_EXE_tts-box");
    let node = Command::new("which")
        .arg("node")
        .output()
        .expect("which node");
    assert!(node.status.success(), "node must be installed on PATH");
    let node_path = String::from_utf8(node.stdout).unwrap().trim().to_string();

    let script = r#"
const fs = require("node:fs");
const mem = process.memoryUsage();
const probe = (p) => {
  try { fs.readFileSync(p, "utf8"); return "ESCAPED"; } catch (e) { return e.code || "ERR"; }
};
console.log(JSON.stringify({
  rss: mem.rss,
  heapUsed: mem.heapUsed,
  proc1: probe("/proc/1/stat"),
  environ: probe("/proc/self/environ"),
  cgroup: probe("/proc/self/cgroup"),
}));
"#;

    let out = Command::new(tts_box)
        .args([
            "run",
            &std::process::id().to_string(),
            "/tmp",
            "--",
            &node_path,
            "-e",
            script,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("spawn tts-box run");

    assert_eq!(
        out.status.code(),
        Some(0),
        "tts-box run failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains(r#""proc1":"EACCES""#),
        "expected /proc/1/stat EACCES, got:\n{stdout}"
    );
    assert!(
        stdout.contains(r#""environ":"EACCES""#),
        "expected /proc/self/environ EACCES, got:\n{stdout}"
    );
    assert!(
        stdout.contains(r#""cgroup":"EACCES""#),
        "expected /proc/self/cgroup EACCES without --memory, got:\n{stdout}"
    );
    assert!(
        !stdout.contains(r#""rss":0"#) && stdout.contains(r#""rss":"#),
        "expected non-zero RSS from process.memoryUsage(), got:\n{stdout}"
    );
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
#[test]
fn non_linux_tts_box_run_still_refuses_fail_closed() {
    let tts_box = env!("CARGO_BIN_EXE_tts-box");
    let out = std::process::Command::new(tts_box)
        .args(["run", "1", "/tmp", "--", "node", "-v"])
        .output()
        .expect("spawn tts-box run");
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires Linux (Landlock + seccomp)"));
}
