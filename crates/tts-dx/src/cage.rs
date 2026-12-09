//! Zero-glue web application sandbox scaffolder and verifier (`tts-box cage`, `contract/boxes.md` §3.11).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use tts_engine::compiler::{check_diag::check_files_json, compile_test_file};
use tts_engine::engine::interp::{Machine, Step};
use tts_engine::sim::manifest_spec::load_manifest_spec;
use tts_kernel::crypto::sha256_hex;
use tts_kernel::names::Names;
use tts_kernel::region::Region;
use tts_kernel::value::Value;
use tts_kernel::{Meter, region};

pub use crate::cage_detect::{BridgeKind, Framework};
use crate::cage_detect::{MAX_APP_DEPTH, detect_app, is_jsx_path};
use crate::sync::ts_string;

const MAX_APP_FILES: usize = 256;
const MAX_APP_BYTES: usize = 16 * 1024 * 1024;
const APP_EXTS: &str = "ts mts cts js mjs cjs json html css sql svg txt md wasm ejs hbs njk pug yaml yml map ttf otf woff woff2 png jpg jpeg webp gif ico avif xml webmanifest br gz";
const CAGE_POLICY_TS: &str = include_str!("templates/cage_policy.ts");
const CAGE_POLICY_TEST_TS: &str = include_str!("templates/cage_policy.test.ts");

pub struct CagePlan {
    pub out_dir: PathBuf,
    pub box_src: PathBuf,
    pub box_installed: PathBuf,
    pub manifest_path: PathBuf,
    pub service_name: String,
    pub port: u16,
    pub framework: Framework,
    pub bridge_kind: BridgeKind,
    pub no_install: bool,
    pub summary: String,
}

struct CageArgs {
    raw_dir: String,
    dir: PathBuf,
    out: Option<PathBuf>,
    name: Option<String>,
    port: u16,
    no_install: bool,
}

fn valid_service_name(name: &str) -> bool {
    let b = name.as_bytes();
    !b.is_empty()
        && b.len() <= 64
        && b[0].is_ascii_alphanumeric()
        && b.iter()
            .all(|&c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        && name != "__codemode"
        && name != "execute_code"
}

fn sanitize_name(raw: &str) -> String {
    let trimmed = raw
        .strip_prefix('@')
        .and_then(|s| s.split_once('/'))
        .map_or(raw, |(_, rest)| rest);
    let mut out = String::new();
    for ch in trimmed.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else if !out.is_empty() && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() >= 64 {
            break;
        }
    }
    let out = out.trim_matches(|c| c == '-' || c == '_').to_string();
    if valid_service_name(&out) {
        out
    } else {
        "app".into()
    }
}

fn parse_args(args: &[OsString]) -> Result<CageArgs, String> {
    let (mut raw_dir, mut out, mut name, mut port, mut no_install) =
        (None::<String>, None, None, None, false);
    for arg in args {
        let s = arg.to_str().ok_or("cage arguments must be valid UTF-8")?;
        if let Some(v) = s.strip_prefix("--out=") {
            if v.is_empty() || out.replace(PathBuf::from(v)).is_some() {
                return Err("invalid or duplicate --out".into());
            }
        } else if let Some(v) = s.strip_prefix("--name=") {
            if !valid_service_name(v) || name.replace(v.to_string()).is_some() {
                return Err(format!("invalid or duplicate --name {v:?}"));
            }
        } else if let Some(v) = s.strip_prefix("--port=") {
            let parsed = (!v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
                .then(|| v.parse::<u16>().ok())
                .flatten()
                .filter(|&p| p >= 1)
                .ok_or_else(|| format!("--port must be an integer in 1..=65535, got {v:?}"))?;
            if port.replace(parsed).is_some() {
                return Err("--port given twice".into());
            }
        } else if s == "--no-install" {
            if std::mem::replace(&mut no_install, true) {
                return Err("--no-install given twice".into());
            }
        } else if s.starts_with('-') || s.is_empty() || raw_dir.replace(s.to_string()).is_some() {
            return Err(format!("invalid cage argument {s:?}"));
        }
    }
    let raw_dir = raw_dir.ok_or("cage requires a source <dir>")?;
    let dir = PathBuf::from(&raw_dir);
    Ok(CageArgs {
        raw_dir,
        dir,
        out,
        name,
        port: port.unwrap_or(8080),
        no_install,
    })
}

fn ioe(path: &Path) -> impl FnOnce(std::io::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

fn read_regular_file(path: &Path) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path).map_err(ioe(path))?;
    if !meta.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let mut file = File::open(path).map_err(ioe(path))?;
    if !file.metadata().map_err(ioe(path))?.file_type().is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(ioe(path))?;
    Ok(bytes)
}

fn should_skip_source_entry(name: &str, is_root: bool, is_dir: bool, skip_jsx: bool) -> bool {
    if name.starts_with('.') || name == "node_modules" {
        return true;
    }
    if is_root
        && !is_dir
        && matches!(
            name,
            "package.json"
                | "package-lock.json"
                | "tsconfig.json"
                | "README.md"
                | "adapter.mjs"
                | "bridge.json"
        )
    {
        return true;
    }
    if !is_dir && skip_jsx && is_jsx_path(name) {
        return true;
    }
    false
}

fn collect_app_files(
    dir: &Path,
    rel: &str,
    depth: usize,
    skip_jsx: bool,
    total: &mut usize,
    out: &mut Vec<(String, Vec<u8>)>,
) -> Result<(), String> {
    let entries = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let path = entry.path();
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| format!("{}: file name is not valid UTF-8", path.display()))?;
        let meta = fs::symlink_metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        let ft = meta.file_type();
        if should_skip_source_entry(&name, depth == 0, ft.is_dir(), skip_jsx) || ft.is_symlink() {
            continue;
        }
        if depth + 1 > MAX_APP_DEPTH {
            return Err(format!(
                "{}: app/ nesting depth exceeds {MAX_APP_DEPTH}",
                path.display()
            ));
        }
        let rel_path = format!("{rel}/{name}");
        if ft.is_dir() {
            collect_app_files(&path, &rel_path, depth + 1, skip_jsx, total, out)?;
        } else if ft.is_file() {
            let ext_ok = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| APP_EXTS.split(' ').any(|x| x == e));
            if !ext_ok {
                continue;
            }
            if out.len() >= MAX_APP_FILES {
                return Err(format!("app/ exceeds maximum of {MAX_APP_FILES} files"));
            }
            let bytes = read_regular_file(&path)?;
            if bytes.len() > MAX_APP_BYTES - *total {
                return Err("app/ exceeds 16 MiB size limit".into());
            }
            *total += bytes.len();
            out.push((rel_path, bytes));
        }
    }
    Ok(())
}

fn render_box_package_json(name: &str, deps: &BTreeMap<String, String>) -> String {
    let mut out = format!(
        "{{\n  \"name\": {},\n  \"private\": true,\n  \"dependencies\": {{",
        ts_string(name)
    );
    if !deps.is_empty() {
        out.push('\n');
        for (i, (k, v)) in deps.iter().enumerate() {
            let comma = if i + 1 < deps.len() { "," } else { "" };
            out.push_str(&format!("    {}: {}{comma}\n", ts_string(k), ts_string(v)));
        }
        out.push_str("  ");
    }
    out.push_str("}\n}\n");
    out
}

fn render_zero_dep_lockfile(name: &str) -> String {
    format!(
        "{{\n  \"name\": {n},\n  \"lockfileVersion\": 3,\n  \"requires\": true,\n  \"packages\": {{\n    \"\": {{\n      \"name\": {n},\n      \"dependencies\": {{}}\n    }}\n  }}\n}}\n",
        n = ts_string(name),
    )
}

fn render_bridge_json(kind: BridgeKind, entry: &str) -> String {
    format!(
        "{{\"kind\":{},\"entry\":{}}}\n",
        ts_string(kind.as_str()),
        ts_string(entry),
    )
}

fn render_manifest_json(
    service_name: &str,
    framework: Framework,
    port: u16,
    stamp: &str,
    read_grants: &[PathBuf],
) -> String {
    let reads: Vec<String> = read_grants
        .iter()
        .map(|p| ts_string(&p.to_string_lossy()))
        .collect();
    let desc = format!(
        "Verified gatekeeper fronting caged {} box.",
        framework.as_str()
    );
    format!(
        r#"{{
  "processes": [
    {{
      "name": {name},
      "program": "policy.ts",
      "description": {desc},
      "boxes": ["web"]
    }}
  ],
  "boxes": [
    {{
      "name": "web",
      "folder": "box/installed",
      "lockfile": {stamp},
      "grant": {{
        "read": [{reads}],
        "write": [],
        "env": [],
        "net": false
      }}
    }}
  ],
  "listen": [
    {{
      "name": "edge",
      "bind": "127.0.0.1:{port}",
      "mode": "http",
      "routes": [
        {{ "prefix": "/binary", "to": {name}, "parse": "base64" }},
        {{ "prefix": "/", "to": {name}, "parse": "text" }}
      ]
    }}
  ],
  "limits": {{
    "deadline": 8000,
    "waiting": 32
  }}
}}
"#,
        name = ts_string(service_name),
        desc = ts_string(&desc),
        stamp = ts_string(stamp),
        reads = reads.join(", "),
    )
}

fn compute_bridge_stamp(lock: &[u8], bridge: &[u8], app_files: &[(String, Vec<u8>)]) -> String {
    let mut combined = format!("bridge\n{}\n{}\n", sha256_hex(lock), sha256_hex(bridge));
    for (rel, bytes) in app_files {
        combined.push_str(rel);
        combined.push('\t');
        combined.push_str(&sha256_hex(bytes));
        combined.push('\n');
    }
    sha256_hex(combined.as_bytes())
}

fn assert_no_adapter_mjs(root: &Path) -> Result<(), String> {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
            let path = entry.path();
            if entry.file_name() == "adapter.mjs" {
                return Err(format!(
                    "unexpected adapter.mjs generated at {}",
                    path.display()
                ));
            }
            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_dir()) {
                stack.push(path);
            }
        }
    }
    Ok(())
}

fn run_in_process_policy_tests(test_file: &Path) -> Result<(), String> {
    if !region::reserved() {
        return Err("cannot reserve address space for policy test verification".into());
    }
    let mut names = Names::default();
    let (program, test_fns) = compile_test_file(test_file, &mut names)?;
    for (fn_name, fn_idx) in test_fns {
        let region = Region::map(4_194_304, program.spare(10_000))
            .ok_or_else(|| format!("policy test {fn_name}: failed to map region"))?;
        let mut machine = Machine::new(region, Meter::new(4_194_304, 1_048_576), 10_000);
        machine
            .start_fn(&program, fn_idx, &[])
            .map_err(|end| format!("policy test {fn_name} faulted: {end:?}"))?;
        let mut fuel = 10_000_000i64;
        match machine.run_with_names(&program, &names, &mut fuel) {
            Step::Returned(v)
                if v == Value::boolean(true) || v == Value::NULL || v == Value::UNDEFINED => {}
            _ => return Err(format!("policy test {fn_name} failed")),
        }
    }
    Ok(())
}

fn render_readme(out_display: &str, framework: Framework, bridge_kind: BridgeKind) -> String {
    format!(
        "# trusted-ts cage ({fw} / {kind})\n\n\
         Generated zero-glue sandbox scaffold (zero `adapter.mjs`).\n\n\
         ## Verify\n\n\
         ```sh\n\
         tts check {d}/policy.ts {d}/policy.test.ts\n\
         tts test --compare-node {d}/policy.test.ts\n\
         tts prove {d}/policy.ts\n\
         tts-box audit --offline {d}/box\n\
         ```\n\n\
         ## Run\n\n\
         ```sh\n\
         tts-box install {d}/box {d}/box/installed\n\
         tts-box dev {d}/manifest.json\n\
         tts-box serve {d}/manifest.json\n\
         ```\n",
        fw = framework.as_str(),
        kind = bridge_kind.as_str(),
        d = out_display,
    )
}

fn render_summary(
    out_display: &str,
    framework: Framework,
    bridge_kind: BridgeKind,
    installed: bool,
) -> String {
    let install_line = if installed {
        String::new()
    } else {
        format!("  tts-box install {out_display}/box {out_display}/box/installed\n")
    };
    format!(
        "Caged {fw} app ({kind} bridge, zero adapter.mjs) in {d}:\n\
         \x20 {d}/policy.ts\n\
         \x20 {d}/policy.test.ts\n\
         \x20 {d}/manifest.json\n\
         \x20 {d}/box/bridge.json\n\
         \x20 {d}/box/package.json\n\
         \x20 {d}/box/package-lock.json\n\
         \x20 {d}/box/app/\n\
         \x20 {d}/README.md\n\n\
         Next steps:\n\
         {install_line}\x20 tts prove {d}/policy.ts\n\
         \x20 tts-box dev {d}/manifest.json\n\
         \x20 tts-box serve {d}/manifest.json",
        fw = framework.as_str(),
        kind = bridge_kind.as_str(),
        d = out_display,
    )
}

pub fn prepare(args: &[OsString]) -> Result<CagePlan, String> {
    let parsed = parse_args(args)?;
    let meta = fs::metadata(&parsed.dir).map_err(|e| format!("{}: {e}", parsed.dir.display()))?;
    if !meta.is_dir() {
        return Err(format!("{}: not a directory", parsed.dir.display()));
    }
    let source_dir = parsed
        .dir
        .canonicalize()
        .map_err(|e| format!("{}: {e}", parsed.dir.display()))?;

    let out_dir = match parsed.out {
        Some(p) => p,
        None => source_dir.join(".tts-cage"),
    };
    if fs::symlink_metadata(&out_dir).is_ok() {
        return Err(format!("{}: output path already exists", out_dir.display()));
    }
    let out_parent = out_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if !fs::metadata(out_parent).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "{}: parent {} does not exist",
            out_dir.display(),
            out_parent.display()
        ));
    }

    let (detected, pkg_name) = detect_app(&source_dir, &parsed.raw_dir)?;
    let service_name = parsed.name.unwrap_or_else(|| {
        pkg_name
            .as_deref()
            .or_else(|| source_dir.file_name().and_then(|n| n.to_str()))
            .map(sanitize_name)
            .unwrap_or_else(|| "app".into())
    });

    let mut app_files: Vec<(String, Vec<u8>)> = Vec::new();
    let app_pkg_bytes = format!("{{\"type\":{}}}\n", ts_string(detected.module_type)).into_bytes();
    let mut total_bytes = app_pkg_bytes.len();
    app_files.push(("app/package.json".into(), app_pkg_bytes));
    if let Some((rel, content)) = &detected.generated_entry {
        total_bytes += content.len();
        app_files.push((format!("app/{rel}"), content.as_bytes().to_vec()));
    }
    if let Some(copy_root) = &detected.copy_root {
        collect_app_files(
            copy_root,
            "app",
            0,
            detected.skip_jsx_in_copy,
            &mut total_bytes,
            &mut app_files,
        )?;
    }
    app_files.sort_by(|a, b| a.0.cmp(&b.0));

    let entry_in_box = format!("app/{}", detected.entry_rel_in_app);
    if !app_files.iter().any(|(rel, _)| rel == &entry_in_box) {
        return Err(format!(
            "detected entrypoint {} could not be staged into box/app/",
            detected.entry_rel_in_app
        ));
    }

    let box_pkg_bytes = render_box_package_json(&service_name, &detected.deps).into_bytes();
    let (lock_bytes, tarballs) = if detected.deps.is_empty() {
        (
            render_zero_dep_lockfile(&service_name).into_bytes(),
            Vec::new(),
        )
    } else {
        let lock_src = source_dir.join("package-lock.json");
        if !lock_src.is_file() {
            return Err(format!(
                "{}: missing package-lock.json for {} dependencies; run 'npm install --package-lock-only' first",
                source_dir.display(),
                detected.deps.len()
            ));
        }
        let lock_b = read_regular_file(&lock_src)?;
        let mut tgzs = Vec::new();
        for entry in
            fs::read_dir(&source_dir).map_err(|e| format!("{}: {e}", source_dir.display()))?
        {
            let entry = entry.map_err(|e| format!("{}: {e}", source_dir.display()))?;
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "tgz")
                && fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_file())
            {
                let name = entry
                    .file_name()
                    .into_string()
                    .map_err(|_| format!("{}: invalid UTF-8 tarball name", path.display()))?;
                tgzs.push((name, read_regular_file(&path)?));
            }
        }
        (lock_b, tgzs)
    };

    let bridge_bytes = render_bridge_json(detected.bridge_kind, &entry_in_box).into_bytes();
    let stamp = compute_bridge_stamp(&lock_bytes, &bridge_bytes, &app_files);
    let manifest_text = render_manifest_json(
        &service_name,
        detected.framework,
        parsed.port,
        &stamp,
        &detected.read_grants,
    );
    let out_display = out_dir.display().to_string();
    let readme_text = render_readme(&out_display, detected.framework, detected.bridge_kind);

    let box_src = out_dir.join("box");
    let box_installed = box_src.join("installed");
    let manifest_path = out_dir.join("manifest.json");
    let policy_path = out_dir.join("policy.ts");
    let policy_test_path = out_dir.join("policy.test.ts");

    let write_file = |path: &Path, bytes: &[u8]| fs::write(path, bytes).map_err(ioe(path));
    let write_all = || -> Result<(), String> {
        fs::create_dir(&out_dir).map_err(ioe(&out_dir))?;
        fs::create_dir_all(box_src.join("app")).map_err(ioe(&box_src))?;
        write_file(&policy_path, CAGE_POLICY_TS.as_bytes())?;
        write_file(&policy_test_path, CAGE_POLICY_TEST_TS.as_bytes())?;
        write_file(&manifest_path, manifest_text.as_bytes())?;
        write_file(&out_dir.join("README.md"), readme_text.as_bytes())?;
        write_file(&box_src.join("package.json"), &box_pkg_bytes)?;
        write_file(&box_src.join("package-lock.json"), &lock_bytes)?;
        write_file(&box_src.join("bridge.json"), &bridge_bytes)?;
        for (name, bytes) in &tarballs {
            write_file(&box_src.join(name), bytes)?;
        }
        for (rel, bytes) in &app_files {
            let dst = box_src.join(rel);
            if let Some(parent) = dst.parent() {
                fs::create_dir_all(parent).map_err(ioe(parent))?;
            }
            write_file(&dst, bytes)?;
        }
        assert_no_adapter_mjs(&out_dir)?;
        load_manifest_spec(&manifest_path)?;
        let (ok, diag_json) = check_files_json(&[
            policy_path.as_os_str().to_os_string(),
            policy_test_path.as_os_str().to_os_string(),
        ])?;
        if !ok {
            return Err(format!("generated policy failed tts check: {diag_json}"));
        }
        run_in_process_policy_tests(&policy_test_path)
    };

    if let Err(err) = write_all() {
        let _ = fs::remove_dir_all(&out_dir);
        return Err(err);
    }

    let summary = render_summary(
        &out_display,
        detected.framework,
        detected.bridge_kind,
        !parsed.no_install,
    );
    Ok(CagePlan {
        out_dir,
        box_src,
        box_installed,
        manifest_path,
        service_name,
        port: parsed.port,
        framework: detected.framework,
        bridge_kind: detected.bridge_kind,
        no_install: parsed.no_install,
        summary,
    })
}
