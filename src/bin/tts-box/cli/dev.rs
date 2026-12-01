//! Local development watch supervisor (`tts-box dev`, `contract/boxes.md` §1, §3.9).

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use std::{env, fs, thread};
use tts_kernel::crypto::sha256_hex;

use super::super::json::{DEPTH, Json, quoted};
use super::super::listen::log::LogFormat;
use super::super::listen::{install_signal_handlers, stop_count};
use super::super::pkg::lockfile::run_tts_dx_sync;
#[cfg(target_os = "linux")]
use super::super::pkg::{
    install::stamp,
    lockfile::{Failed, optional_adapter, optional_app},
};
#[cfg(target_os = "linux")]
use super::super::sandbox::path::beside;
use super::super::sandbox::path::real;

type FpMap = BTreeMap<PathBuf, String>;
type WatchBox = (String, PathBuf, PathBuf);
type Plan = (BTreeSet<PathBuf>, BTreeSet<PathBuf>, Vec<WatchBox>);
type Parsed = (PathBuf, Vec<OsString>, BTreeMap<String, PathBuf>, bool);

fn ioe(p: &Path, e: std::io::Error) -> String {
    format!("{}: {e}", p.display())
}

fn parse_args(args: &[OsString]) -> Result<Parsed, String> {
    let (mut m, mut db, mut fmt) = (None, false, false);
    let mut sync = false;
    let (mut flags, mut srcs) = (Vec::new(), BTreeMap::new());
    for arg in args {
        let s = arg.to_str().ok_or("dev arguments must be valid UTF-8")?;
        if let Some(v) = s.strip_prefix("--db=") {
            if v.is_empty() || std::mem::replace(&mut db, true) {
                return Err("invalid or duplicate --db".into());
            }
            flags.push(arg.clone());
        } else if let Some(v) = s.strip_prefix("--log-format=") {
            if LogFormat::from_flag(v).is_none() || std::mem::replace(&mut fmt, true) {
                return Err("invalid or duplicate --log-format".into());
            }
            flags.push(arg.clone());
        } else if let Some(v) = s.strip_prefix("--box-src=") {
            let (n, d) = v.split_once('=').ok_or("invalid --box-src")?;
            if n.is_empty() || d.is_empty() || srcs.insert(n.into(), d.into()).is_some() {
                return Err(format!("invalid --box-src {v:?}"));
            }
        } else if s == "--sync" && !std::mem::replace(&mut sync, true) {
        } else if s.starts_with('-') || s.is_empty() || m.replace(s.into()).is_some() {
            return Err(format!("invalid dev argument {s:?}"));
        }
    }
    Ok((m.ok_or("dev requires a <manifest>")?, flags, srcs, sync))
}

fn collect_ts(path: &Path, seen: &mut BTreeSet<PathBuf>) {
    let norm = fs::canonicalize(path).unwrap_or_else(|_| path.into());
    if seen.len() >= 256 || !seen.insert(norm.clone()) {
        return;
    }
    let (Ok(text), Some(dir)) = (fs::read_to_string(&norm), norm.parent()) else {
        return;
    };
    for pat in ["\"./", "\"../", "'./", "'../"] {
        let mut rest = text.as_str();
        while let Some((_, after)) = rest.split_once(pat) {
            let Some((mid, tail)) = after.split_once(&pat[..1]) else {
                break;
            };
            let mut c = dir.join(format!("{}{mid}", &pat[1..]));
            if !c.is_file() {
                c.set_extension("ts");
            }
            if c.is_file() {
                collect_ts(&c, seen);
            }
            rest = tail;
        }
    }
}

fn parse_plan(m: &Path, srcs: &BTreeMap<String, PathBuf>) -> Result<Plan, String> {
    let raw = fs::read_to_string(m).map_err(|e| ioe(m, e))?;
    let json = Json::parse(&raw, DEPTH).ok_or("manifest is not valid JSON")?;
    let base = m.parent().unwrap_or(Path::new("."));
    let procs = json
        .get("processes")
        .and_then(Json::items)
        .ok_or("no processes")?;
    let pools = json.get("pools").and_then(Json::items).unwrap_or(&[]);
    let canon = |p: PathBuf| fs::canonicalize(&p).unwrap_or(p);
    let (mut progs, mut ts, mut boxes) = (BTreeSet::new(), BTreeSet::new(), Vec::new());
    for e in procs.iter().chain(pools) {
        if let Some(p) = e.get("program").and_then(Json::text) {
            let norm = canon(base.join(p));
            collect_ts(&norm, &mut ts);
            progs.insert(norm);
        }
    }
    for e in json.get("boxes").and_then(Json::items).unwrap_or(&[]) {
        let Some(n) = e.get("name").and_then(Json::text) else {
            continue;
        };
        let Some(f) = e.get("folder").and_then(Json::text) else {
            continue;
        };
        let folder = canon(base.join(f));
        let sib = (folder.file_name() == Some(OsStr::new("installed")))
            .then(|| folder.parent())
            .flatten()
            .filter(|p| p.join("adapter.mjs").exists() || p.join("package-lock.json").exists());
        let src = srcs
            .get(n)
            .map(|p| canon(p.clone()))
            .or_else(|| sib.map(Path::to_path_buf));
        if let Some(s) = src {
            boxes.push((n.into(), folder, s));
        }
    }
    Ok((progs, ts, boxes))
}

fn fp(p: &Path, d: usize, out: &mut FpMap) {
    let Ok(m) = fs::symlink_metadata(p) else {
        out.insert(p.into(), "!".into());
        return;
    };
    if m.is_dir() {
        out.insert(p.into(), "d".into());
        if d < 16 {
            for e in fs::read_dir(p).into_iter().flatten().flatten() {
                fp(&e.path(), d + 1, out);
            }
        }
    } else if m.is_symlink() {
        let t = fs::read_link(p).map_or_else(|_| String::new(), |x| x.to_string_lossy().into());
        out.insert(p.into(), format!("l:{t}"));
    } else {
        out.insert(
            p.into(),
            fs::read(p).map_or_else(|_| String::new(), |b| sha256_hex(&b)),
        );
    }
}

fn snap_fps(m: &Path, plan: &Plan) -> (FpMap, BTreeMap<String, (FpMap, FpMap)>) {
    let (mut core, mut boxes) = (BTreeMap::new(), BTreeMap::new());
    fp(m, 16, &mut core);
    for f in &plan.1 {
        fp(f, 16, &mut core);
    }
    for (n, _, src) in &plan.2 {
        let (mut lm, mut cm) = (BTreeMap::new(), BTreeMap::new());
        fp(&src.join("package-lock.json"), 16, &mut lm);
        fp(&src.join("adapter.mjs"), 16, &mut cm);
        fp(&src.join("app"), 0, &mut cm);
        boxes.insert(n.clone(), (lm, cm));
    }
    (core, boxes)
}

fn run_cmd(bin: &Path, args: &[&OsStr]) -> Result<(), String> {
    let out = Command::new(bin).args(args).stdin(Stdio::null()).output();
    let out = out.map_err(|e| ioe(bin, e))?;
    if out.status.success() {
        return Ok(());
    }
    let has_e = out.stderr.iter().any(|b| !b.is_ascii_whitespace());
    let raw = if has_e { &out.stderr } else { &out.stdout };
    Err(String::from_utf8_lossy(raw).trim().into())
}

#[cfg(target_os = "linux")]
fn sync_box(
    exe: &Path,
    b: &WatchBox,
    is_lock: bool,
    child: &mut Option<Child>,
) -> Result<String, String> {
    let (_, folder, src) = b;
    let mv = |a: &Path, b: &Path| fs::rename(a, b).map_err(|e| ioe(b, e));
    let put = |p: &Path, d: &[u8]| {
        let t = beside(p, ".t");
        fs::write(&t, d)
            .map_err(|e| ioe(&t, e))
            .and_then(|()| mv(&t, p))
    };
    run_cmd(
        exe,
        &[
            OsStr::new("audit"),
            OsStr::new("--offline"),
            src.as_os_str(),
        ],
    )?;
    if is_lock {
        let tmp = beside(folder, ".dev-i");
        let st = beside(&tmp, ".stamp");
        let _ = (fs::remove_dir_all(&tmp), fs::remove_file(&st));
        if let Err(e) = run_cmd(
            exe,
            &[OsStr::new("install"), src.as_os_str(), tmp.as_os_str()],
        ) {
            let _ = (fs::remove_dir_all(&tmp), fs::remove_file(&st));
            return Err(e);
        }
        let raw = fs::read_to_string(&st).map_err(|e| ioe(&st, e))?;
        stop_child(child);
        let _ = fs::remove_dir_all(folder);
        mv(&tmp, folder)?;
        mv(&st, &beside(folder, ".stamp"))?;
        return Ok(raw.trim().into());
    }
    let lock = fs::read(src.join("package-lock.json")).map_err(|e| ioe(src, e))?;
    let ad = optional_adapter(src).map_err(Failed::into_msg)?;
    let app = optional_app(src, ad.is_some()).map_err(Failed::into_msg)?;
    let (dst_app, staged) = (folder.join("app"), beside(folder, ".dev-a"));
    let _ = (fs::remove_dir_all(&staged), fs::remove_dir_all(&dst_app));
    if !app.is_empty() {
        for (rel, bytes) in &app {
            let dst = staged.join(rel.strip_prefix("app/").unwrap_or(rel));
            if let Some(p) = dst.parent() {
                fs::create_dir_all(p).map_err(|e| ioe(p, e))?;
            }
            fs::write(&dst, bytes).map_err(|e| ioe(&dst, e))?;
        }
        mv(&staged, &dst_app)?;
    }
    let lh = stamp(&lock, ad.as_deref(), &app);
    match &ad {
        Some(b) => put(&folder.join("adapter.mjs"), b)?,
        None => {
            let _ = fs::remove_file(folder.join("adapter.mjs"));
        }
    }
    put(&beside(folder, ".stamp"), format!("{lh}\n").as_bytes())?;
    Ok(lh)
}

fn render_dev_manifest(raw: &str, ov: &BTreeMap<String, String>) -> Result<Option<String>, String> {
    if ov.is_empty() {
        return Ok(None);
    }
    let json = Json::parse(raw, DEPTH).ok_or("manifest is not valid JSON")?;
    let (mut reps, base) = (Vec::new(), raw.as_ptr() as usize);
    for item in json.get("boxes").and_then(Json::items).unwrap_or(&[]) {
        let Some(n) = item.get("name").and_then(Json::text) else {
            continue;
        };
        let Some(st) = ov.get(n) else { continue };
        if let Some(lf) = item.get("lockfile")
            && lf.text() != Some(st.as_str())
        {
            reps.push((lf.raw.as_ptr() as usize - base, lf.raw.len(), quoted(st)));
        }
    }
    if reps.is_empty() {
        return Ok(None);
    }
    reps.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut out = raw.to_string();
    for (off, len, rep) in reps {
        out.replace_range(off..off + len, &rep);
    }
    Ok(Some(out))
}

fn stop_child(child: &mut Option<Child>) {
    let Some(mut c) = child.take() else { return };
    if c.try_wait().ok().flatten().is_some() {
        return;
    }
    // SAFETY: `c.id()` is the live child PID spawned by this supervisor and not yet reaped.
    unsafe { libc::kill(c.id() as libc::pid_t, libc::SIGTERM) };
    let dl = Instant::now() + Duration::from_secs(5);
    while Instant::now() < dl && c.try_wait().ok().flatten().is_none() {
        thread::sleep(Duration::from_millis(20));
    }
    if c.try_wait().ok().flatten().is_none() {
        let _ = (c.kill(), c.wait());
    }
}

fn spawn_serve(exe: &Path, flags: &[OsString], m: &Path) -> Result<Child, String> {
    if let Some(p) = env::var_os("TTS_BOX_LISTEN_FILE").filter(|v| !v.is_empty()) {
        let _ = fs::remove_file(p);
    }
    let mut c = Command::new(exe);
    c.arg("serve").args(flags).arg(m).stdin(Stdio::null());
    c.spawn().map_err(|e| format!("spawn serve: {e}"))
}

pub(crate) fn run_cli(raw_args: &[OsString]) -> Result<i32, String> {
    let (m_arg, flags, srcs, sync_flag) = parse_args(raw_args)?;
    let manifest = real(&m_arg)?;
    let exe = env::current_exe().map_err(|e| e.to_string())?;
    let tts = real(&exe.with_file_name("tts"))?;
    let check = |progs: &BTreeSet<PathBuf>| -> Result<(), String> {
        let mut a = vec![OsStr::new("check")];
        a.extend(progs.iter().map(|p| p.as_os_str()));
        if a.len() > 1 {
            run_cmd(&tts, &a)
        } else {
            Ok(())
        }
    };
    let caps_path = manifest
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".tts/caps.ts");
    let should_sync = || sync_flag || caps_path.is_file();
    if should_sync() {
        run_tts_dx_sync(&manifest)?;
    }
    let mut plan = parse_plan(&manifest, &srcs)?;
    check(&plan.0)?;

    install_signal_handlers(-1);
    let tmp_name = format!(".tts-box-dev.{}.manifest.json", std::process::id());
    let tmp_m = manifest.parent().unwrap_or(Path::new(".")).join(tmp_name);
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut ov = BTreeMap::new();
    let mut child = Some(spawn_serve(&exe, &flags, &manifest)?);
    let mut prev = snap_fps(&manifest, &plan);

    loop {
        for _ in 0..3 {
            if stop_count() > 0 {
                stop_child(&mut child);
                let _ = fs::remove_file(&tmp_m);
                return Ok(0);
            }
            thread::sleep(Duration::from_millis(50));
        }
        let cur = snap_fps(&manifest, &plan);
        let core_chg = cur.0 != prev.0;
        if !core_chg && cur.1 == prev.1 {
            continue;
        }
        let old = std::mem::replace(&mut prev, cur);
        let step = (|| -> Result<(), String> {
            #[cfg(target_os = "linux")]
            for b in &plan.2 {
                let (n_fp, o_fp) = (prev.1.get(&b.0), old.1.get(&b.0));
                let is_lock = n_fp.map(|x| &x.0) != o_fp.map(|x| &x.0);
                if is_lock || n_fp.map(|x| &x.1) != o_fp.map(|x| &x.1) {
                    ov.insert(b.0.clone(), sync_box(&exe, b, is_lock, &mut child)?);
                }
            }
            #[cfg(not(target_os = "linux"))]
            let _ = &old;
            if core_chg {
                if should_sync() {
                    run_tts_dx_sync(&manifest)?;
                }
                let new_plan = parse_plan(&manifest, &srcs)?;
                check(&new_plan.0)?;
                plan = new_plan;
                prev = snap_fps(&manifest, &plan);
            }
            let raw = fs::read_to_string(&manifest).map_err(|e| ioe(&manifest, e))?;
            let eff = if let Some(txt) = render_dev_manifest(&raw, &ov)? {
                fs::write(&tmp_m, txt).map_err(|e| ioe(&tmp_m, e))?;
                &tmp_m
            } else {
                let _ = fs::remove_file(&tmp_m);
                &manifest
            };
            stop_child(&mut child);
            child = Some(spawn_serve(&exe, &flags, eff)?);
            Ok(())
        })();
        if let Err(e) = step {
            eprintln!("tts-box dev: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::ffi::OsString;

    use super::{parse_args, render_dev_manifest};

    #[test]
    fn parses_dev_cli_args_and_rewrites_manifest() {
        let (m, flags, srcs, sync) = parse_args(&[
            OsString::from("--db=state.db"),
            OsString::from("--log-format=json"),
            OsString::from("--box-src=web=box"),
            OsString::from("manifest.json"),
        ])
        .unwrap();
        assert_eq!(m.to_str(), Some("manifest.json"));
        assert_eq!(flags.len(), 2);
        assert_eq!(srcs.get("web").and_then(|p| p.to_str()), Some("box"));
        assert!(!sync);

        for bad in [
            vec![],
            vec!["--db=", "m.json"],
            vec!["--db=a.db", "--db=b.db", "m.json"],
            vec!["--log-format=xml", "m.json"],
            vec!["--log-format=plain", "--log-format=json", "m.json"],
            vec!["--box-src=bad", "m.json"],
            vec!["--box-src==dir", "m.json"],
            vec!["--box-src=web=", "m.json"],
            vec!["--box-src=web=a", "--box-src=web=b", "m.json"],
            vec!["--bogus", "m.json"],
            vec![""],
            vec!["a.json", "b.json"],
        ] {
            let os: Vec<OsString> = bad.into_iter().map(OsString::from).collect();
            assert!(parse_args(&os).is_err());
        }

        let manifest = r#"{"processes":[{"name":"p","program":"p.ts"}],"boxes":[{"name":"web","folder":"box/installed","lockfile":"old","grant":{"read":[],"write":[],"env":[],"net":false}}]}"#;
        let mut ov = BTreeMap::new();
        assert!(render_dev_manifest(manifest, &ov).unwrap().is_none());
        ov.insert("web".into(), "old".into());
        assert!(render_dev_manifest(manifest, &ov).unwrap().is_none());
        ov.insert("web".into(), "newstamp".into());
        let rewritten = render_dev_manifest(manifest, &ov).unwrap().unwrap();
        assert!(rewritten.contains(r#""lockfile":"newstamp""#));
        assert!(rewritten.contains(r#""program":"p.ts""#));
    }
}
