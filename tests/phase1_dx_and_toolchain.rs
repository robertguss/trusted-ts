//! Phase 1 companion binary, toolchain discovery, refusal hints, packaging, and installer integration tests.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts_kernel::crypto::sha256_hex;

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        Self::under(Path::new(env!("CARGO_TARGET_TMPDIR")))
    }

    fn outside_workspace() -> Self {
        Self::under(&std::env::temp_dir())
    }

    fn under(root: &Path) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = root.join(format!(
            "phase1-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.0.join(rel)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let path = self.path(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("create parent");
        }
        fs::write(&path, content).expect("write file");
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn output(cmd: &mut Command) -> (i32, String, String) {
    for _ in 0..200 {
        match cmd.output() {
            Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                std::thread::sleep(std::time::Duration::from_millis(20));
            }
            out => return finish(out.expect("run command")),
        }
    }
    finish(cmd.output().expect("run command"))
}

fn finish(out: Output) -> (i32, String, String) {
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn bin(name: &str) -> PathBuf {
    Path::new(env!("CARGO_BIN_EXE_tts")).with_file_name(name)
}

fn tts_dx_bin() -> PathBuf {
    sibling_bin("tts-dx")
}

fn sibling_bin(name: &str) -> PathBuf {
    let path = bin(name);
    static BUILT: std::sync::Once = std::sync::Once::new();
    BUILT.call_once(|| {
        let target_dir = Path::new(env!("CARGO_BIN_EXE_tts"))
            .parent()
            .and_then(Path::parent)
            .expect("cargo target dir");
        let status = Command::new("cargo")
            .arg("build")
            .arg("--locked")
            .args(["--bin", "tts-dx", "--bin", "tts-studio"])
            .arg("--target-dir")
            .arg(target_dir)
            .current_dir(env!("CARGO_MANIFEST_DIR"))
            .status()
            .expect("build sibling binaries");
        assert!(status.success(), "cargo build of sibling binaries failed");
    });
    static NEXT_COPY: AtomicUsize = AtomicUsize::new(0);
    let copy = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "{name}-copy-{}-{}",
        std::process::id(),
        NEXT_COPY.fetch_add(1, Ordering::Relaxed)
    ));
    for _ in 0..20 {
        let _ = fs::remove_file(&copy);
        fs::copy(&path, &copy).expect("copy sibling binary");
        if fs::metadata(&copy).map(|m| m.len()).ok() == fs::metadata(&path).map(|m| m.len()).ok() {
            return copy;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    copy
}

fn version(bin: &Path) -> String {
    let (code, stdout, stderr) = output(Command::new(bin).arg("--version"));
    assert_eq!(code, 0, "{stderr}");
    stdout.trim().to_string()
}

fn make_executable(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(path).expect("metadata").permissions();
        permissions.set_mode(0o755);
        fs::set_permissions(path, permissions).expect("chmod");
    }
}

fn copy_binaries(dir: &Path, include_dx: bool) {
    fs::copy(env!("CARGO_BIN_EXE_tts"), dir.join("tts")).expect("copy tts");
    fs::copy(env!("CARGO_BIN_EXE_tts-box"), dir.join("tts-box")).expect("copy tts-box");
    if include_dx {
        fs::copy(tts_dx_bin(), dir.join("tts-dx")).expect("copy tts-dx");
        fs::copy(sibling_bin("tts-studio"), dir.join("tts-studio")).expect("copy tts-studio");
    }
}

#[test]
fn tts_dx_version_help_and_unknown_subcommand() {
    let dx = tts_dx_bin();
    assert_eq!(version(&dx), version(Path::new(env!("CARGO_BIN_EXE_tts"))));
    assert_eq!(
        version(&dx),
        version(Path::new(env!("CARGO_BIN_EXE_tts-box")))
    );
    let (help_code, help_out, _) = output(Command::new(&dx).arg("--help"));
    assert_eq!(help_code, 0);
    assert!(help_out.contains("usage: tts-dx"), "{help_out}");
    let (short_code, short_out, _) = output(Command::new(&dx).arg("-h"));
    assert_eq!(short_code, 0);
    assert!(short_out.contains("--version"), "{short_out}");
    let (bad_code, bad_out, bad_err) = output(Command::new(&dx).arg("bogus"));
    assert_eq!(bad_code, 2);
    assert!(bad_out.is_empty());
    assert!(bad_err.contains("usage: tts-dx"), "{bad_err}");
    let (missing_code, _, missing_err) = output(&mut Command::new(&dx));
    assert_eq!(missing_code, 2);
    assert!(missing_err.contains("usage: tts-dx"), "{missing_err}");
}

#[test]
fn doctor_accepts_matching_sibling_tts_dx() {
    tts_dx_bin();
    let (code, stdout, stderr) = output(
        Command::new(env!("CARGO_BIN_EXE_tts-box"))
            .arg("doctor")
            .arg("--json"),
    );
    assert_eq!(code, 0, "stderr={stderr} stdout={stdout}");
    assert!(stdout.starts_with(r#"{"ok":true"#), "{stdout}");
    assert!(
        stdout.contains(r#"{"name":"tts_dx_binary","ok":true"#),
        "{stdout}"
    );
}

#[test]
fn doctor_fails_loudly_on_mismatched_tts_dx() {
    let temp = TempDir::new();
    let bin_dir = temp.path("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    copy_binaries(&bin_dir, false);
    let fake = temp.write(
        "bin/tts-dx",
        "#!/bin/sh\necho 0000000000000000000000000000000000000000\n",
    );
    make_executable(&fake);
    let (code, stdout, _) = output(
        Command::new(bin_dir.join("tts-box"))
            .arg("doctor")
            .arg("--json"),
    );
    assert_eq!(code, 1, "{stdout}");
    assert!(stdout.starts_with(r#"{"ok":false"#), "{stdout}");
    assert!(
        stdout.contains(r#"{"name":"tts_dx_binary","ok":false"#),
        "{stdout}"
    );
    assert!(stdout.contains("does not match tts-box"), "{stdout}");
}

#[test]
fn doctor_treats_absent_tts_dx_as_optional() {
    let temp = TempDir::new();
    let bin_dir = temp.path("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    copy_binaries(&bin_dir, false);
    let (code, stdout, stderr) = output(
        Command::new(bin_dir.join("tts-box"))
            .arg("doctor")
            .arg("--json"),
    );
    assert_eq!(code, 0, "stderr={stderr} stdout={stdout}");
    assert!(stdout.starts_with(r#"{"ok":true"#), "{stdout}");
    assert!(
        stdout.contains(r#"{"name":"tts_dx_binary","ok":false"#),
        "{stdout}"
    );
    assert!(stdout.contains("optional DX companion"), "{stdout}");
}

#[test]
fn tts_check_uses_bundled_tsgo_without_path_or_node_modules() {
    let temp = TempDir::outside_workspace();
    let bin_dir = temp.path("bin");
    fs::create_dir_all(&bin_dir).expect("mkdir bin");
    let isolated_tts = bin_dir.join("tts");
    fs::copy(env!("CARGO_BIN_EXE_tts"), &isolated_tts).expect("copy tts");
    let proof = temp.path("proof");
    let script = format!("#!/bin/sh\nprintf called > '{}'\nexit 0\n", proof.display());
    let tsgo = temp.write("toolchain/tsgo", &script);
    make_executable(&tsgo);
    let actor = temp.write(
        "src/actor.ts",
        "export const start = 0;\nexport function handle(state: number, msg: number): [number, number] { return [state, msg]; }\n",
    );
    let work = temp.path("work");
    fs::create_dir_all(&work).expect("mkdir work");
    let (code, stdout, stderr) = output(
        Command::new(isolated_tts)
            .arg("check")
            .arg(&actor)
            .current_dir(&work)
            .env("TTS_TOOLCHAIN_DIR", temp.path("toolchain"))
            .env("PATH", ""),
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    assert_eq!(fs::read_to_string(&proof).expect("proof"), "called");
}

fn refusal_source(kind: &str) -> (&'static str, &'static str) {
    match kind {
        "property" => (
            "property.ts",
            "export const start = 0;\nexport function handle(s: number, msg: { obj: { map: string } }): [number, string] { return [s, msg.obj.map]; }\n",
        ),
        "as" => (
            "as.ts",
            "export const start = 0;\nexport function handle(s: number, msg: { v: unknown }): [number, number] { const v = msg.v as number; return [s, v]; }\n",
        ),
        "eq" => (
            "eq.ts",
            "export const start = 0;\nexport function handle(s: number, msg: { a: number, b: number }): [number, boolean] { return [s, msg.a == msg.b]; }\n",
        ),
        "forin" => (
            "forin.ts",
            "export const start = 0;\nexport function handle(s: number, msg: { o: { a: number } }): [number, number] { let n = 0; for (const k in msg.o) { n = n + 1; } return [s, n]; }\n",
        ),
        "class" => (
            "class.ts",
            "class C {}\nexport const start = 0;\nexport function handle(s: number, msg: number): [number, number] { return [s, msg]; }\n",
        ),
        "var" => (
            "var.ts",
            "export const start = 0;\nexport function handle(s: number, msg: number): [number, number] { var x = 1; return [s, x]; }\n",
        ),
        _ => unreachable!(),
    }
}

#[test]
fn tts_check_prints_actionable_hints_but_tts_run_stays_single_line() {
    let temp = TempDir::new();
    let mock_tsc = temp.write("mock-tsc", "#!/bin/sh\nexit 0\n");
    make_executable(&mock_tsc);
    let mut paths = Vec::new();
    for kind in ["property", "as", "eq", "forin", "class", "var"] {
        let (name, source) = refusal_source(kind);
        let file = temp.write(name, source);
        let (code, _, stderr) = output(
            Command::new(env!("CARGO_BIN_EXE_tts"))
                .arg("check")
                .arg(&file)
                .env("TTS_TSC", &mock_tsc),
        );
        assert_eq!(code, 1, "{kind}: {stderr}");
        let location = format!("{}:", file.display());
        assert!(stderr.contains(&location), "{kind}: {stderr}");
        assert!(
            stderr.lines().any(|line| line.starts_with("  hint: ")),
            "{kind}: {stderr}"
        );
        paths.push(file);
    }
    let file = paths
        .into_iter()
        .find(|p| p.ends_with("as.ts"))
        .expect("as file");
    let (code, stdout, stderr) = output(
        Command::new(env!("CARGO_BIN_EXE_tts"))
            .arg("run")
            .arg(&file)
            .stdin(std::process::Stdio::null()),
    );
    assert_eq!(code, 2, "stdout={stdout} stderr={stderr}");
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(!stderr.contains("hint:"), "{stderr}");
}

fn host_target() -> String {
    let out = Command::new("rustc")
        .arg("-vV")
        .output()
        .expect("rustc -vV");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|line| line.strip_prefix("host: "))
        .expect("host triple")
        .to_string()
}

fn single_file(dir: &Path, suffix: &str) -> PathBuf {
    let mut matches = fs::read_dir(dir)
        .expect("read dir")
        .map(|entry| entry.expect("dir entry").path())
        .filter(|path| path.to_string_lossy().ends_with(suffix))
        .collect::<Vec<_>>();
    assert_eq!(
        matches.len(),
        1,
        "expected one {suffix} in {}",
        dir.display()
    );
    matches.remove(0)
}

fn run_install(dist: &Path, install_dir: &Path, extra: &[String]) -> (i32, String, String) {
    let mut command = Command::new("sh");
    command
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install.sh"))
        .arg("--version=v0.25.0")
        .arg(format!("--base-url=file://{}", dist.display()))
        .arg(format!("--dir={}", install_dir.display()))
        .args(extra);
    output(&mut command)
}

#[test]
fn package_release_and_installer_verify_binaries_and_toolchain() {
    let temp = TempDir::new();
    let release_bins = temp.path("release-bins");
    fs::create_dir_all(&release_bins).expect("mkdir release bins");
    copy_binaries(&release_bins, true);
    let dist = temp.path("dist");
    let target = host_target();
    let (code, stdout, stderr) = output(
        Command::new("bash")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/package-release.sh"))
            .arg("--skip-build")
            .arg(format!("--bin-dir={}", release_bins.display()))
            .arg("--tag=v0.25.0")
            .arg(format!("--out={}", dist.display()))
            .current_dir(env!("CARGO_MANIFEST_DIR")),
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let archive = single_file(&dist, ".tar.gz");
    assert!(
        archive.to_string_lossy().contains(&target),
        "{}",
        archive.display()
    );

    let install_plain = temp.path("install-plain");
    let (code, stdout, stderr) =
        run_install(&dist, &install_plain, &["--no-toolchain".to_string()]);
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    let versions = ["tts", "tts-box", "tts-dx", "tts-studio"]
        .iter()
        .map(|name| version(&install_plain.join(name)))
        .collect::<Vec<_>>();
    assert_eq!(versions[0], versions[1]);
    assert_eq!(versions[0], versions[2]);
    assert_eq!(versions[0], versions[3]);
    assert_eq!(versions[0].len(), 40);

    let toolchain_dist = temp.path("toolchain-dist");
    fs::create_dir_all(&toolchain_dist).expect("mkdir toolchain dist");
    let mut sums = String::new();
    for tool in ["tsgo", "z3"] {
        let artifact = format!("{tool}-{target}");
        let body = format!("#!/bin/sh\necho {tool}-mock\n");
        fs::write(toolchain_dist.join(&artifact), &body).expect("write toolchain artifact");
        sums.push_str(&format!("{}  {}\n", sha256_hex(body.as_bytes()), artifact));
    }
    fs::write(toolchain_dist.join("TOOLCHAIN_SHA256SUMS"), sums).expect("write toolchain sums");
    let install_tool = temp.path("install-tool");
    let toolchain_dir = temp.path("toolchain-home/bin");
    let (code, stdout, stderr) = run_install(
        &dist,
        &install_tool,
        &[
            "--with-toolchain".to_string(),
            format!("--toolchain-base-url=file://{}", toolchain_dist.display()),
            format!("--toolchain-dir={}", toolchain_dir.display()),
        ],
    );
    assert_eq!(code, 0, "stdout={stdout} stderr={stderr}");
    for tool in ["tsgo", "z3"] {
        let installed = toolchain_dir.join(tool);
        assert!(installed.is_file(), "missing {}", installed.display());
        let out = Command::new(&installed)
            .output()
            .expect("run installed tool");
        assert!(out.status.success());
        assert_eq!(
            String::from_utf8_lossy(&out.stdout).trim(),
            format!("{tool}-mock")
        );
    }

    let tampered = temp.path("tampered");
    fs::create_dir_all(&tampered).expect("mkdir tampered");
    let archive_name = archive.file_name().expect("archive name");
    let mut bytes = fs::read(&archive).expect("read archive");
    bytes[0] ^= 1;
    fs::write(tampered.join(archive_name), bytes).expect("write tampered archive");
    fs::copy(dist.join("SHA256SUMS"), tampered.join("SHA256SUMS")).expect("copy sums");
    let (code, _, stderr) = run_install(
        &tampered,
        &temp.path("install-tampered"),
        &["--no-toolchain".to_string()],
    );
    assert_eq!(code, 1, "stderr={stderr}");
    assert!(stderr.contains("SHA-256 mismatch"), "{stderr}");
}
