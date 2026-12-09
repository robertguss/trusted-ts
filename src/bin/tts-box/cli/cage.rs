//! Zero-glue framework sandboxing front-end (`tts-box cage`, `contract/boxes.md` §3.11).

use std::ffi::OsString;
use std::fs;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{BufRead, BufReader, Write};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::process::{Command, Stdio};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::sync::mpsc;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::thread;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::time::Duration;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::super::config;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::super::json::{DEPTH, Json, Kind, quoted};
use super::super::pkg::audit;
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
use super::super::pkg::lockfile::unsupported_sandbox;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::super::pkg::{
    install,
    lockfile::{Failed, manifest_lockfile_span, write_manifest_lockfile},
};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use super::super::sandbox::path::beside;

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn boot_smoke_probe(manifest: &Path, service: &str, port: u16) -> Result<(), String> {
    let raw = fs::read_to_string(manifest).map_err(|e| format!("{}: {e}", manifest.display()))?;
    let probe_manifest = beside(manifest, ".probe.json");
    let probe_raw = raw.replace(&format!("127.0.0.1:{port}"), "127.0.0.1:0");
    fs::write(&probe_manifest, probe_raw)
        .map_err(|e| format!("{}: {e}", probe_manifest.display()))?;
    let res = run_probe_host(&probe_manifest, service);
    let _ = fs::remove_file(&probe_manifest);
    res
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run_probe_host(manifest: &Path, service: &str) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .arg("host")
        .arg(manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("boot smoke probe failed to start host: {e}"))?;
    let mut stdin = child.stdin.take().ok_or("boot smoke probe missing stdin")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("boot smoke probe missing stdout")?;
    let req = format!(
        r#"{{"id":1,"op":"send","to":{},"msg":{{"op":"probe","path":"/"}}}}"#,
        quoted(service)
    );
    writeln!(stdin, "{req}")
        .and_then(|()| stdin.flush())
        .map_err(|e| {
            let _ = (child.kill(), child.wait());
            format!("boot smoke probe write failed: {e}")
        })?;
    let (tx, rx) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut line = String::new();
        let res = BufReader::new(stdout).read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });
    let received = rx.recv_timeout(Duration::from_secs(10));
    drop(stdin);
    if received.is_err() {
        let _ = child.kill();
    }
    let stderr_text = child
        .wait_with_output()
        .map(|o| String::from_utf8_lossy(&o.stderr).trim().to_string())
        .unwrap_or_default();
    let _ = reader.join();
    let line = match received {
        Ok(Ok(line)) if !line.trim().is_empty() => line,
        _ => return Err(format!("boot smoke probe failed: {stderr_text}")),
    };
    let trimmed = line.trim();
    let ok = Json::parse(trimmed, DEPTH)
        .and_then(|j| {
            j.get("reply").map(|r| {
                let good = matches!(r.get("ok").map(|v| &v.kind), Some(Kind::Bool(true)));
                let status = r.get("status").and_then(Json::whole);
                good && status.is_some_and(|s| (100..=599).contains(&s))
            })
        })
        .unwrap_or(false);
    if !ok {
        return Err(format!("boot smoke probe rejected: {trimmed}"));
    }
    Ok(())
}

pub(crate) fn run_cli(args: &[OsString]) -> Result<String, String> {
    let plan = tts_dx::cage::prepare(args)?;
    let verify = || -> Result<(), String> {
        audit::audit_offline(&plan.box_src)?;
        if !plan.no_install {
            #[cfg(any(target_os = "linux", target_os = "macos"))]
            {
                install::install(&plan.box_src, &plan.box_installed).map_err(Failed::into_msg)?;
                let stamp_path = beside(&plan.box_installed, ".stamp");
                let mark = fs::read_to_string(&stamp_path)
                    .map_err(|e| format!("{}: {e}", stamp_path.display()))?;
                let mark = mark.trim();
                let prepared =
                    manifest_lockfile_span(&plan.manifest_path, "web").map_err(Failed::into_msg)?;
                write_manifest_lockfile(&plan.manifest_path, prepared, mark)
                    .map_err(Failed::into_msg)?;
                let _ = config::read_with_db(&plan.manifest_path, None)?;
                boot_smoke_probe(&plan.manifest_path, &plan.service_name, plan.port)?;
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos")))]
            {
                return Err(unsupported_sandbox("cage install"));
            }
        }
        Ok(())
    };
    if let Err(err) = verify() {
        let _ = fs::remove_dir_all(&plan.out_dir);
        return Err(err);
    }
    Ok(plan.summary)
}
