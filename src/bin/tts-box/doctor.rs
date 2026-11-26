//! Cross-platform host and manifest preflight diagnostics (`tts-box doctor`, `contract/boxes.md` §1, §3.8).

use std::env;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::json::quoted;
#[cfg(target_os = "linux")]
use super::manifest::Bound;
#[cfg(target_os = "linux")]
use super::{group, lock};
use super::{lockfile, manifest, mcp};
use tts::compiler::{compile_file, find_tsc};
use tts::prove::smt::find_z3;
use tts_kernel::names::Names;

struct DoctorCheck {
    name: &'static str,
    ok: bool,
    required: bool,
    detail: String,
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

fn check_tts_binary() -> DoctorCheck {
    let expected = env!("TTS_COMMIT");
    let exe = match env::current_exe() {
        Ok(p) => p.with_file_name("tts"),
        Err(e) => {
            return DoctorCheck {
                name: "tts_binary",
                ok: false,
                required: true,
                detail: format!("cannot locate current executable: {e}"),
            };
        }
    };
    if !exe.is_file() {
        return DoctorCheck {
            name: "tts_binary",
            ok: false,
            required: true,
            detail: format!("sibling tts binary not found at {}", exe.display()),
        };
    }
    match Command::new(&exe)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            let got = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if got == expected {
                DoctorCheck {
                    name: "tts_binary",
                    ok: true,
                    required: true,
                    detail: format!("{} ({got})", exe.display()),
                }
            } else {
                DoctorCheck {
                    name: "tts_binary",
                    ok: false,
                    required: true,
                    detail: format!(
                        "{}: commit {got} does not match tts-box {expected}",
                        exe.display()
                    ),
                }
            }
        }
        Ok(out) => DoctorCheck {
            name: "tts_binary",
            ok: false,
            required: true,
            detail: format!("{}: exited {}", exe.display(), out.status),
        },
        Err(e) => DoctorCheck {
            name: "tts_binary",
            ok: false,
            required: true,
            detail: format!("{}: {e}", exe.display()),
        },
    }
}

fn check_node(required: bool) -> DoctorCheck {
    let Ok(node_path) = lockfile::node() else {
        return DoctorCheck {
            name: "node",
            ok: false,
            required,
            detail: "node not found on PATH".to_string(),
        };
    };
    match Command::new(&node_path)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let major = ver
                .strip_prefix('v')
                .unwrap_or(&ver)
                .split('.')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            if major >= 24 {
                DoctorCheck {
                    name: "node",
                    ok: true,
                    required,
                    detail: format!("{} ({ver})", node_path.display()),
                }
            } else {
                DoctorCheck {
                    name: "node",
                    ok: false,
                    required,
                    detail: format!("{} is {ver} (Node 24+ required)", node_path.display()),
                }
            }
        }
        Ok(out) => DoctorCheck {
            name: "node",
            ok: false,
            required,
            detail: format!("{}: exited {}", node_path.display(), out.status),
        },
        Err(e) => DoctorCheck {
            name: "node",
            ok: false,
            required,
            detail: format!("{}: {e}", node_path.display()),
        },
    }
}

fn check_tsc() -> DoctorCheck {
    let tsc_bin = find_tsc();
    match Command::new(&tsc_bin)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
    {
        Ok(out) if out.status.success() => {
            let ver = String::from_utf8_lossy(&out.stdout).trim().to_string();
            DoctorCheck {
                name: "tsc",
                ok: true,
                required: false,
                detail: format!("{} ({ver})", tsc_bin.display()),
            }
        }
        _ => DoctorCheck {
            name: "tsc",
            ok: false,
            required: false,
            detail: "tsc not found (install typescript for tts check)".to_string(),
        },
    }
}

fn check_z3() -> DoctorCheck {
    match find_z3() {
        Ok((path, ver)) => DoctorCheck {
            name: "z3",
            ok: true,
            required: false,
            detail: format!("{} ({ver})", path.display()),
        },
        Err(err) => DoctorCheck {
            name: "z3",
            ok: false,
            required: false,
            detail: err,
        },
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
        DoctorCheck {
            name: "sandbox",
            ok: true,
            required: true,
            detail: format!("landlock v{abi}, seccomp-bpf ok, cgroup v2 + user systemd ready"),
        }
    } else if abi >= 6 && seccomp_ok {
        DoctorCheck {
            name: "sandbox",
            ok: !needs_cgroup,
            required: needs_cgroup,
            detail: format!(
                "landlock v{abi}, seccomp-bpf ok (cgroup v2 / user systemd unavailable)"
            ),
        }
    } else {
        DoctorCheck {
            name: "sandbox",
            ok: false,
            required: has_boxes,
            detail: format!("landlock abi={abi} (need >= 6), seccomp={seccomp_ok}"),
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn check_sandbox(has_boxes: bool, _needs_cgroup: bool) -> DoctorCheck {
    if has_boxes {
        DoctorCheck {
            name: "sandbox",
            ok: false,
            required: true,
            detail: lockfile::linux_only_refusal("boxes"),
        }
    } else {
        DoctorCheck {
            name: "sandbox",
            ok: true,
            required: true,
            detail: "POSIX strict-actor-only mode (boxes require Linux Landlock + seccomp)"
                .to_string(),
        }
    }
}

fn compile_manifest_actors(m: &manifest::Manifest) -> Result<usize, String> {
    let mut programs: Vec<&Path> = Vec::new();
    for p in &m.processes {
        if !programs.contains(&p.program.as_path()) {
            programs.push(&p.program);
        }
    }
    for pool in &m.pools {
        if !programs.contains(&pool.program.as_path()) {
            programs.push(&pool.program);
        }
    }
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
        .map(|p| manifest::read_with_db(p, None));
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
        DoctorCheck {
            name: "platform",
            ok: supported_platform,
            required: true,
            detail: platform.clone(),
        },
        check_tts_binary(),
        check_node(has_boxes),
        check_tsc(),
        check_z3(),
        check_sandbox(has_boxes, needs_cgroup),
    ];

    if let (Some(mpath), Some(res)) = (manifest_path.as_deref(), manifest_res) {
        match res {
            Err(err) => checks.push(DoctorCheck {
                name: "manifest",
                ok: false,
                required: true,
                detail: err,
            }),
            Ok(m) => {
                checks.push(DoctorCheck {
                    name: "manifest",
                    ok: true,
                    required: true,
                    detail: format!(
                        "{} ({} process(es), {} pool(s), {} listen, {} box(es))",
                        mpath.display(),
                        m.processes.len(),
                        m.pools.len(),
                        m.listen.len(),
                        m.boxes.len()
                    ),
                });
                match compile_manifest_actors(&m) {
                    Ok(n) => checks.push(DoctorCheck {
                        name: "actors",
                        ok: true,
                        required: true,
                        detail: format!("compiled {n} actor program(s)"),
                    }),
                    Err(err) => checks.push(DoctorCheck {
                        name: "actors",
                        ok: false,
                        required: true,
                        detail: err,
                    }),
                }
                let listen_tls = m.listen.iter().filter(|l| l.tls.is_some()).count();
                let http_tls = m.http.iter().filter(|h| h.tls.is_some()).count();
                if listen_tls > 0 || http_tls > 0 {
                    let listen_mtls = m
                        .listen
                        .iter()
                        .filter(|l| l.tls.as_ref().is_some_and(|t| t.spec.client_ca.is_some()))
                        .count();
                    let http_mtls = m
                        .http
                        .iter()
                        .filter(|h| h.tls.as_ref().is_some_and(|t| t.spec.identity.is_some()))
                        .count();
                    let detail = match (listen_tls > 0, http_tls > 0) {
                        (true, false) if listen_mtls > 0 => {
                            format!("validated {listen_tls} TLS listener(s) ({listen_mtls} mTLS)")
                        }
                        (true, false) => format!("validated {listen_tls} TLS listener(s)"),
                        (false, true) if http_mtls > 0 => format!(
                            "validated {http_tls} outbound TLS origin(s) ({http_mtls} mTLS)"
                        ),
                        (false, true) => format!("validated {http_tls} outbound TLS origin(s)"),
                        (true, true) => format!(
                            "validated {listen_tls} TLS listener(s) and {http_tls} outbound TLS origin(s)"
                        ),
                        (false, false) => unreachable!(),
                    };
                    checks.push(DoctorCheck {
                        name: "tls",
                        ok: true,
                        required: true,
                        detail,
                    });
                }
                let auth_vars: usize = m
                    .listen
                    .iter()
                    .filter_map(|l| l.auth.as_ref())
                    .map(|a| 1 + usize::from(a.prev_env_name().is_some()))
                    .sum();
                let http_vars: usize = m.http.iter().map(|h| h.secret_envs.len()).sum();
                if auth_vars + http_vars > 0 {
                    checks.push(DoctorCheck {
                        name: "secrets",
                        ok: true,
                        required: true,
                        detail: format!(
                            "validated {} secret environment variable(s)",
                            auth_vars + http_vars
                        ),
                    });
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
