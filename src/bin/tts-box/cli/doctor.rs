//! Cross-platform host and manifest preflight diagnostics (`tts-box doctor`, `contract/boxes.md` §1, §3.8).

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::super::config::{self, Manifest};
#[cfg(target_os = "linux")]
use super::super::config::{Bound, ResourceMode};
use super::super::json::quoted;
use super::super::listen::http_resp::{ListenTarget, Listener};
use super::super::pkg::lockfile;
#[cfg(target_os = "linux")]
use super::super::sandbox::{cgroup, lock};
use super::mcp;
use tts::compiler::compile_file;
use tts::prove::smt::find_z3;
use tts_kernel::names::Names;

struct DoctorCheck {
    name: &'static str,
    ok: bool,
    required: bool,
    detail: String,
}

impl DoctorCheck {
    fn new(name: &'static str, ok: bool, required: bool, detail: impl Into<String>) -> Self {
        Self {
            name,
            ok,
            required,
            detail: detail.into(),
        }
    }

    fn req(name: &'static str, ok: bool, detail: impl Into<String>) -> Self {
        Self::new(name, ok, true, detail)
    }
}

fn parse_doctor_args(args: &[OsString]) -> Result<(bool, Option<PathBuf>), String> {
    let (mut json_mode, mut manifest_path) = (false, None);
    for arg in args {
        let s = arg.to_str().ok_or("invalid UTF-8 argument")?;
        if s == "--json" {
            if std::mem::replace(&mut json_mode, true) {
                return Err("--json given more than once".into());
            }
        } else if s.is_empty() || s.starts_with('-') {
            return Err(format!("unknown doctor flag {s:?}"));
        } else if manifest_path.replace(PathBuf::from(s)).is_some() {
            return Err(format!("unexpected argument {s:?}"));
        }
    }
    Ok((json_mode, manifest_path))
}

fn run_version_cmd(bin: &Path) -> Result<String, String> {
    match Command::new(bin)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => Ok(String::from_utf8_lossy(&out.stdout).trim().into()),
        Ok(out) => Err(format!("{}: exited {}", bin.display(), out.status)),
        Err(e) => Err(format!("{}: {e}", bin.display())),
    }
}

fn check_sibling_binary(name: &'static str, bin: &str, optional: bool) -> DoctorCheck {
    let expected = env!("TTS_COMMIT");
    let exe = env::current_exe()
        .map(|p| p.with_file_name(bin))
        .unwrap_or_else(|_| PathBuf::from(bin));
    if !exe.is_file() {
        let suffix = if optional {
            " (optional DX companion)"
        } else {
            ""
        };
        let detail = format!(
            "sibling {bin} binary not found at {}{suffix}",
            exe.display()
        );
        return DoctorCheck::new(name, false, !optional, detail);
    }
    let (ok, msg) = match run_version_cmd(&exe) {
        Ok(got) if got == expected => (true, format!("{} ({got})", exe.display())),
        Ok(got) => (
            false,
            format!(
                "{}: commit {got} does not match tts-box {expected}",
                exe.display()
            ),
        ),
        Err(msg) => (false, msg),
    };
    DoctorCheck::new(name, ok, !optional || !ok, msg)
}

fn supported_node(version: &str) -> bool {
    let mut parts = version.trim_start_matches('v').split('.');
    matches!(
        (
            parts.next().and_then(|n| n.parse::<u32>().ok()),
            parts.next().and_then(|n| n.parse::<u32>().ok())
        ),
        (Some(22), Some(18..)) | (Some(23..), Some(_))
    )
}

fn check_node(required: bool) -> DoctorCheck {
    let Ok(p) = lockfile::node() else {
        return DoctorCheck::new("node", false, required, "node not found on PATH");
    };
    let (ok, msg) = match run_version_cmd(&p) {
        Ok(ver) => {
            if supported_node(&ver) {
                (true, format!("{} ({ver})", p.display()))
            } else {
                (
                    false,
                    format!("{} is {ver} (Node 22.18+ required)", p.display()),
                )
            }
        }
        Err(msg) => (false, msg),
    };
    DoctorCheck::new("node", ok, required, msg)
}

fn check_tsc() -> DoctorCheck {
    // This is an optional comparison tool, not a dependency of native `tts check`.
    let bin = env::var_os("TTS_TSC")
        .filter(|path| !path.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            let dir = PathBuf::from(env::var_os("TTS_TOOLCHAIN_DIR").filter(|v| !v.is_empty())?);
            [dir.join("bin/tsc"), dir.join("tsc")]
                .into_iter()
                .find(|p| p.is_file())
        })
        .unwrap_or_else(|| PathBuf::from("tsc"));
    match run_version_cmd(&bin) {
        Ok(version) => {
            DoctorCheck::new("tsc", true, false, format!("{} ({version})", bin.display()))
        }
        Err(error) => DoctorCheck::new(
            "tsc",
            false,
            false,
            format!("{error} (optional; tts check is native)"),
        ),
    }
}

fn check_z3() -> DoctorCheck {
    match find_z3() {
        Ok((p, ver)) => DoctorCheck::new("z3", true, false, format!("{} ({ver})", p.display())),
        Err(err) => DoctorCheck::new("z3", false, false, err),
    }
}

#[cfg(target_os = "linux")]
fn check_sandbox(manifest: Option<&Manifest>) -> DoctorCheck {
    let abi = lock::effective_abi(lock::abi());
    // The outer container can allow seccomp queries while denying filter installation.
    let seccomp_ok = Command::new("/proc/self/exe")
        .arg("--probe-seccomp")
        .stdin(Stdio::null())
        .output()
        .is_ok_and(|out| out.status.success());
    let (mode, failure) = match manifest.map(|m| &m.active_resource) {
        Some(Ok(Some(active))) => (active.name(), None),
        Some(Err(reason)) => ("unavailable", Some(reason.clone())),
        Some(Ok(None)) | None => {
            let (requested, bound) = manifest.map_or((ResourceMode::Auto, Bound::default()), |m| {
                (m.resource_mode, m.bound)
            });
            match cgroup::resolve(requested, bound) {
                Ok((active, _)) => (active.name(), None),
                Err(reason) => ("unavailable", Some(reason)),
            }
        }
    };
    let minimum = manifest.map_or(1, |m| m.min_landlock_abi);
    let scoped = manifest.is_some_and(Manifest::has_scoped_tcp);
    let abi_refusal = lock::require_abi(abi, minimum, scoped).err();
    let seccomp = if seccomp_ok { "ok" } else { "unavailable" };
    let mut detail = format!("landlock abi={abi}, seccomp={seccomp}, mode={mode}");
    for reason in [abi_refusal.as_ref(), failure.as_ref()]
        .into_iter()
        .flatten()
    {
        detail.push_str(", ");
        detail.push_str(reason);
    }
    if mode == "container" {
        if let Some(Bound::Space(space)) = manifest.map(|m| m.bound) {
            detail.push_str(&format!(", explicit RLIMIT_AS={space}"));
        } else {
            detail.push_str(", V8 heap and address-space bounds, advisory thread pools");
        }
    }
    let required = manifest.is_some_and(|m| !m.boxes.is_empty());
    DoctorCheck::new(
        "sandbox",
        abi_refusal.is_none() && seccomp_ok && failure.is_none(),
        required,
        detail,
    )
}

#[cfg(target_os = "macos")]
fn check_sandbox(manifest: Option<&Manifest>) -> DoctorCheck {
    let has_boxes = manifest.is_some_and(|m| !m.boxes.is_empty());
    let probe = super::super::sandbox::seatbelt_darwin::probe();
    let ok = probe.is_ok();
    let detail = probe.err().unwrap_or_else(|| {
        "macos-seatbelt (local sandbox: FS/net/no-fork enforced; no Linux cgroup v2 or seccomp-BPF)".into()
    });
    DoctorCheck::new("sandbox", ok, has_boxes, detail)
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn check_sandbox(manifest: Option<&Manifest>) -> DoctorCheck {
    let has_boxes = manifest.is_some_and(|m| !m.boxes.is_empty());
    if has_boxes {
        DoctorCheck::req("sandbox", false, lockfile::unsupported_sandbox("boxes"))
    } else {
        DoctorCheck::req(
            "sandbox",
            true,
            "POSIX strict-actor-only mode (boxes require Linux or macOS)",
        )
    }
}

fn compile_manifest_actors(m: &Manifest) -> Result<usize, String> {
    let programs = m.unique_programs();
    let mut names = Names::default();
    for prog in &programs {
        compile_file(prog, &mut names)?;
    }
    if m.has_mcp_listen() {
        mcp::build_tools_json(m)?;
    }
    Ok(programs.len())
}

fn push_manifest_checks(checks: &mut Vec<DoctorCheck>, mpath: &Path, m: &Manifest) {
    let routes: usize = m
        .listen
        .iter()
        .map(|l| match &l.target {
            ListenTarget::Http { routes, .. } => routes.len(),
            _ => 0,
        })
        .sum();
    let proxies = m
        .listen
        .iter()
        .filter(|l| l.trusted_proxies.is_some())
        .count();
    let mut extra = String::new();
    for (n, lbl) in [
        (routes, "route(s)"),
        (proxies, "trustedProxies"),
        (m.schedule.len(), "schedule(s)"),
        (m.kv.len(), "kv"),
        (m.crypto.len(), "crypto"),
    ] {
        if n > 0 {
            extra.push_str(&format!(", {n} {lbl}"));
        }
    }
    checks.push(DoctorCheck::req(
        "manifest",
        true,
        format!(
            "{} ({} process(es), {} pool(s), {} listen, {} box(es){extra})",
            mpath.display(),
            m.processes.len(),
            m.pools.len(),
            m.listen.len(),
            m.boxes.len()
        ),
    ));
    let (ok, msg) = match compile_manifest_actors(m) {
        Ok(n) => (true, format!("compiled {n} actor program(s)")),
        Err(err) => (false, err),
    };
    checks.push(DoctorCheck::req("actors", ok, msg));
    let listen_tls = m.listen.iter().filter(|l| l.tls.is_some()).count();
    let http_tls = m.http.iter().filter(|h| h.tls.is_some()).count();
    if listen_tls + http_tls > 0 {
        let mtls = |n: usize| {
            if n > 0 {
                format!(" ({n} mTLS)")
            } else {
                String::new()
            }
        };
        let detail = match (listen_tls > 0, http_tls > 0) {
            (true, false) => {
                let n = m
                    .listen
                    .iter()
                    .filter(|l| l.tls.as_ref().is_some_and(|t| t.spec.client_ca.is_some()))
                    .count();
                format!("validated {listen_tls} TLS listener(s){}", mtls(n))
            }
            (false, true) => {
                let n = m
                    .http
                    .iter()
                    .filter(|h| h.tls.as_ref().is_some_and(|t| t.spec.identity.is_some()))
                    .count();
                format!("validated {http_tls} outbound TLS origin(s){}", mtls(n))
            }
            _ => format!(
                "validated {listen_tls} TLS listener(s) and {http_tls} outbound TLS origin(s)"
            ),
        };
        checks.push(DoctorCheck::req("tls", true, detail));
    }
    let vars: usize = m
        .listen
        .iter()
        .flat_map(Listener::auth_entries)
        .map(|a| 1 + usize::from(a.prev_env_name().is_some()))
        .sum::<usize>()
        + m.http.iter().map(|h| h.secret_envs.len()).sum::<usize>()
        + m.crypto
            .iter()
            .map(|c| 1 + usize::from(c.prev_env_name.is_some()))
            .sum::<usize>();
    if vars > 0 {
        checks.push(DoctorCheck::req(
            "secrets",
            true,
            format!("validated {vars} secret environment variable(s)"),
        ));
    }
}

pub(crate) fn cli(args: &[OsString]) -> i32 {
    let (json_mode, manifest_path) = match parse_doctor_args(args) {
        Ok(parsed) => parsed,
        Err(reason) => {
            eprintln!("tts-box: {reason}");
            return 2;
        }
    };
    let manifest_res = manifest_path.as_deref().map(config::read_for_doctor);
    let has_boxes = manifest_res
        .as_ref()
        .is_some_and(|r| r.as_ref().is_ok_and(|m| !m.boxes.is_empty()));
    let platform = format!("{}/{}", env::consts::OS, env::consts::ARCH);
    let supported = (cfg!(target_os = "linux") || cfg!(target_os = "macos"))
        && cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
    let mut checks = vec![
        DoctorCheck::req("platform", supported, platform.clone()),
        check_sibling_binary("tts_binary", "tts", false),
        check_node(has_boxes),
        check_tsc(),
        check_z3(),
        check_sandbox(manifest_res.as_ref().and_then(|r| r.as_ref().ok())),
    ];
    if let (Some(mpath), Some(res)) = (manifest_path.as_deref(), manifest_res) {
        match res {
            Err(err) => checks.push(DoctorCheck::req("manifest", false, err)),
            Ok(m) => push_manifest_checks(&mut checks, mpath, &m),
        }
    }
    let overall_ok = checks.iter().filter(|c| c.required).all(|c| c.ok);
    if json_mode {
        let items: Vec<_> = checks
            .iter()
            .map(|c| {
                format!(
                    r#"{{"name":{},"ok":{},"detail":{}}}"#,
                    quoted(c.name),
                    c.ok,
                    quoted(&c.detail)
                )
            })
            .collect();
        println!(
            r#"{{"ok":{overall_ok},"platform":{},"checks":[{}]}}"#,
            quoted(&platform),
            items.join(",")
        );
    } else {
        println!(
            "tts-box doctor ({platform}): {}",
            if overall_ok { "ok" } else { "FAILED" }
        );
        for c in &checks {
            let tag = match (c.ok, c.required) {
                (true, _) => "ok",
                (false, false) => "optional",
                (false, true) => "FAIL",
            };
            println!("  [{tag}] {}: {}", c.name, c.detail);
        }
    }
    i32::from(!overall_ok)
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::{parse_doctor_args, supported_node};

    #[test]
    fn parses_doctor_cli_flags_and_rejects_bad_usage() {
        assert_eq!(parse_doctor_args(&[]).unwrap(), (false, None));
        assert_eq!(
            parse_doctor_args(&[OsString::from("--json")]).unwrap(),
            (true, None)
        );
        assert_eq!(
            parse_doctor_args(&[OsString::from("--json"), OsString::from("m.json")]).unwrap(),
            (true, Some(PathBuf::from("m.json")))
        );
        assert_eq!(
            parse_doctor_args(&[OsString::from("m.json"), OsString::from("--json")]).unwrap(),
            (true, Some(PathBuf::from("m.json")))
        );
        assert!(parse_doctor_args(&[OsString::from("--json"), OsString::from("--json")]).is_err());
        assert!(parse_doctor_args(&[OsString::from("--bogus")]).is_err());
        assert!(parse_doctor_args(&[OsString::from("a.json"), OsString::from("b.json")]).is_err());
    }

    #[test]
    fn runtime_floor_is_node_22_18() {
        for version in ["v22.18.0", "v22.21.1", "v24.20.0", "v26.13.1"] {
            assert!(supported_node(version), "{version}");
        }
        for version in ["v22.17.9", "v20.18.0", "v24", "", "v22.invalid.0"] {
            assert!(!supported_node(version), "{version}");
        }
    }
}
