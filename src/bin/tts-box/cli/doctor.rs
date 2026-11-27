//! Cross-platform host and manifest preflight diagnostics (`tts-box doctor`, `contract/boxes.md` §1, §3.8).

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

#[cfg(target_os = "linux")]
use super::super::config::Bound;
use super::super::config::{self, Manifest};
use super::super::json::quoted;
use super::super::listen::http_resp::{ListenTarget, Listener};
use super::super::pkg::lockfile;
#[cfg(target_os = "linux")]
use super::super::sandbox::{group, lock};
use super::mcp;
use tts::compiler::{compile_file, find_tsc};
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
    let mut json_mode = false;
    let mut manifest_path: Option<PathBuf> = None;
    for arg in args {
        let s = arg
            .to_str()
            .ok_or_else(|| "invalid UTF-8 argument".to_string())?;
        if s == "--json" {
            if json_mode {
                return Err("--json given more than once".to_string());
            }
            json_mode = true;
        } else if s.is_empty() || s.starts_with('-') {
            return Err(format!("unknown doctor flag {s:?}"));
        } else if manifest_path.is_some() {
            return Err(format!("unexpected argument {s:?}"));
        } else {
            manifest_path = Some(PathBuf::from(s));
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

fn check_tts_binary() -> DoctorCheck {
    let expected = env!("TTS_COMMIT");
    let exe = match env::current_exe() {
        Ok(p) => p.with_file_name("tts"),
        Err(e) => {
            return DoctorCheck::req(
                "tts_binary",
                false,
                format!("cannot locate current executable: {e}"),
            );
        }
    };
    if !exe.is_file() {
        return DoctorCheck::req(
            "tts_binary",
            false,
            format!("sibling tts binary not found at {}", exe.display()),
        );
    }
    match run_version_cmd(&exe) {
        Ok(got) if got == expected => {
            DoctorCheck::req("tts_binary", true, format!("{} ({got})", exe.display()))
        }
        Ok(got) => DoctorCheck::req(
            "tts_binary",
            false,
            format!(
                "{}: commit {got} does not match tts-box {expected}",
                exe.display()
            ),
        ),
        Err(msg) => DoctorCheck::req("tts_binary", false, msg),
    }
}

fn check_node(required: bool) -> DoctorCheck {
    let Ok(node_path) = lockfile::node() else {
        return DoctorCheck::new("node", false, required, "node not found on PATH");
    };
    match run_version_cmd(&node_path) {
        Ok(ver) => {
            let major = ver
                .strip_prefix('v')
                .unwrap_or(&ver)
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            if major >= 24 {
                DoctorCheck::new(
                    "node",
                    true,
                    required,
                    format!("{} ({ver})", node_path.display()),
                )
            } else {
                DoctorCheck::new(
                    "node",
                    false,
                    required,
                    format!("{} is {ver} (Node 24+ required)", node_path.display()),
                )
            }
        }
        Err(msg) => DoctorCheck::new("node", false, required, msg),
    }
}

fn check_tsc() -> DoctorCheck {
    let tsc_bin = find_tsc();
    match run_version_cmd(&tsc_bin) {
        Ok(ver) => DoctorCheck::new("tsc", true, false, format!("{} ({ver})", tsc_bin.display())),
        Err(_) => DoctorCheck::new(
            "tsc",
            false,
            false,
            "tsc not found (install typescript for tts check)",
        ),
    }
}

fn check_z3() -> DoctorCheck {
    match find_z3() {
        Ok((path, ver)) => {
            DoctorCheck::new("z3", true, false, format!("{} ({ver})", path.display()))
        }
        Err(err) => DoctorCheck::new("z3", false, false, err),
    }
}

#[cfg(target_os = "linux")]
fn check_sandbox(has_boxes: bool, needs_cgroup: bool) -> DoctorCheck {
    let abi = lock::abi();
    // SAFETY: `PR_GET_SECCOMP` with scalar zero arguments queries kernel seccomp availability
    // without dereferencing any pointer or mutating process state.
    let seccomp_rc = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    let seccomp_ok = seccomp_rc >= 0 && cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));
    let cgroup_v2 = Path::new("/sys/fs/cgroup/cgroup.controllers").is_file();
    let systemd_ok = cgroup_v2 && group::guarded().is_ok();

    if abi >= 6 && seccomp_ok && systemd_ok {
        DoctorCheck::req(
            "sandbox",
            true,
            format!("landlock v{abi}, seccomp-bpf ok, cgroup v2 + user systemd ready"),
        )
    } else if abi >= 6 && seccomp_ok {
        DoctorCheck::new(
            "sandbox",
            !needs_cgroup,
            needs_cgroup,
            format!("landlock v{abi}, seccomp-bpf ok (cgroup v2 / user systemd unavailable)"),
        )
    } else {
        DoctorCheck::new(
            "sandbox",
            false,
            has_boxes,
            format!("landlock abi={abi} (need >= 6), seccomp={seccomp_ok}"),
        )
    }
}

#[cfg(not(target_os = "linux"))]
fn check_sandbox(has_boxes: bool, _needs_cgroup: bool) -> DoctorCheck {
    if has_boxes {
        DoctorCheck::req("sandbox", false, lockfile::linux_only_refusal("boxes"))
    } else {
        DoctorCheck::req(
            "sandbox",
            true,
            "POSIX strict-actor-only mode (boxes require Linux Landlock + seccomp)",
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

pub(crate) fn cli(args: &[OsString]) -> i32 {
    let (json_mode, manifest_path) = match parse_doctor_args(args) {
        Ok(parsed) => parsed,
        Err(reason) => {
            eprintln!("tts-box: {reason}");
            return 2;
        }
    };

    let manifest_res = manifest_path
        .as_deref()
        .map(|p| config::read_with_db(p, None));
    let has_boxes = manifest_res
        .as_ref()
        .is_some_and(|r| r.as_ref().is_ok_and(|m| !m.boxes.is_empty()));
    #[cfg(target_os = "linux")]
    let needs_cgroup = manifest_res.as_ref().is_some_and(|r| {
        r.as_ref()
            .is_ok_and(|m| !m.boxes.is_empty() && matches!(m.bound, Bound::Group { .. }))
    });
    #[cfg(not(target_os = "linux"))]
    let needs_cgroup = false;

    let platform = format!("{}/{}", env::consts::OS, env::consts::ARCH);
    let supported_platform = (cfg!(target_os = "linux") || cfg!(target_os = "macos"))
        && cfg!(any(target_arch = "x86_64", target_arch = "aarch64"));

    let mut checks = vec![
        DoctorCheck::req("platform", supported_platform, platform.clone()),
        check_tts_binary(),
        check_node(has_boxes),
        check_tsc(),
        check_z3(),
        check_sandbox(has_boxes, needs_cgroup),
    ];

    if let (Some(mpath), Some(res)) = (manifest_path.as_deref(), manifest_res) {
        match res {
            Err(err) => checks.push(DoctorCheck::req("manifest", false, err)),
            Ok(m) => {
                let route_count: usize = m
                    .listen
                    .iter()
                    .map(|l| match &l.target {
                        ListenTarget::Http { routes, .. } => routes.len(),
                        _ => 0,
                    })
                    .sum();
                let proxy_listeners = m
                    .listen
                    .iter()
                    .filter(|l| l.trusted_proxies.is_some())
                    .count();
                let mut extra = String::new();
                if route_count > 0 {
                    extra.push_str(&format!(", {route_count} route(s)"));
                }
                if proxy_listeners > 0 {
                    extra.push_str(&format!(", {proxy_listeners} trustedProxies"));
                }
                if !m.schedule.is_empty() {
                    extra.push_str(&format!(", {} schedule(s)", m.schedule.len()));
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
                match compile_manifest_actors(&m) {
                    Ok(n) => checks.push(DoctorCheck::req(
                        "actors",
                        true,
                        format!("compiled {n} actor program(s)"),
                    )),
                    Err(err) => checks.push(DoctorCheck::req("actors", false, err)),
                }
                let listen_tls = m.listen.iter().filter(|l| l.tls.is_some()).count();
                let http_tls = m.http.iter().filter(|h| h.tls.is_some()).count();
                if listen_tls > 0 || http_tls > 0 {
                    let mtls_suffix = |n: usize| {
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
                                .filter(|l| {
                                    l.tls.as_ref().is_some_and(|t| t.spec.client_ca.is_some())
                                })
                                .count();
                            format!("validated {listen_tls} TLS listener(s){}", mtls_suffix(n))
                        }
                        (false, true) => {
                            let n = m
                                .http
                                .iter()
                                .filter(|h| {
                                    h.tls.as_ref().is_some_and(|t| t.spec.identity.is_some())
                                })
                                .count();
                            format!(
                                "validated {http_tls} outbound TLS origin(s){}",
                                mtls_suffix(n)
                            )
                        }
                        (true, true) => format!(
                            "validated {listen_tls} TLS listener(s) and {http_tls} outbound TLS origin(s)"
                        ),
                        (false, false) => unreachable!(),
                    };
                    checks.push(DoctorCheck::req("tls", true, detail));
                }
                let auth_vars: usize = m
                    .listen
                    .iter()
                    .flat_map(Listener::auth_entries)
                    .map(|a| 1 + usize::from(a.prev_env_name().is_some()))
                    .sum();
                let http_vars: usize = m.http.iter().map(|h| h.secret_envs.len()).sum();
                if auth_vars + http_vars > 0 {
                    checks.push(DoctorCheck::req(
                        "secrets",
                        true,
                        format!(
                            "validated {} secret environment variable(s)",
                            auth_vars + http_vars
                        ),
                    ));
                }
            }
        }
    }

    let overall_ok = checks.iter().filter(|c| c.required).all(|c| c.ok);
    if json_mode {
        let items: Vec<String> = checks
            .iter()
            .map(|c| {
                format!(
                    r#"{{"name":{},"ok":{},"detail":{}}}"#,
                    quoted(c.name),
                    c.ok,
                    quoted(&c.detail),
                )
            })
            .collect();
        println!(
            r#"{{"ok":{overall_ok},"platform":{},"checks":[{}]}}"#,
            quoted(&platform),
            items.join(","),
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
    if overall_ok { 0 } else { 1 }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use super::parse_doctor_args;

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
}
