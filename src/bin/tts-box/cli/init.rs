//! Strict TypeScript project scaffolder (`tts-box init`, `contract/boxes.md` §1, §3.7).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

macro_rules! act {
    ($p:literal) => {{
        const A: &str = include_str!(concat!("templates/", $p, "_actor.ts"));
        const T: &str = include_str!(concat!("templates/", $p, "_actor.test.ts"));
        const M: &str = include_str!(concat!("templates/", $p, "_manifest.json"));
        const R: &str = include_str!(concat!("templates/", $p, "_readme.md"));
        const S: &str = include_str!(concat!("templates/", $p, "_summary.txt"));
        (
            &[("actor.ts", A), ("actor.test.ts", T), ("manifest.json", M)][..],
            R,
            S,
        )
    }};
}
macro_rules! fw {
    ($x:literal, $f:literal, $p:literal) => {{
        const P: &str = include_str!(concat!("../../../../examples/", $x, "/policy.ts"));
        const T: &str = include_str!(concat!("../../../../examples/", $x, "/policy.test.ts"));
        const M: &str = include_str!(concat!("../../../../examples/", $x, "/manifest.json"));
        const B: &str = include_str!(concat!("../../../../examples/", $x, "/box/bridge.json"));
        const G: &str = include_str!(concat!(
            "../../../../examples/",
            $x,
            "/box/app/package.json"
        ));
        const A: &str = include_str!(concat!("../../../../examples/", $x, "/", $f));
        const R: &str = include_str!(concat!("templates/", $p, "_readme.md"));
        const S: &str = include_str!(concat!("templates/", $p, "_summary.txt"));
        (
            &[
                ("policy.ts", P),
                ("policy.test.ts", T),
                ("manifest.json", M),
                ("box/bridge.json", B),
                ("box/app/package.json", G),
                ($f, A),
            ][..],
            R,
            S,
        )
    }};
}

pub(crate) fn run_cli(args: &[OsString]) -> Result<String, String> {
    let (mut dir, mut tpl) = (None::<PathBuf>, None);
    for arg in args {
        let s = arg.to_str().ok_or("init arguments must be valid UTF-8")?;
        if let Some(v) = s.strip_prefix("--template=") {
            if !matches!(v, "basic" | "webhook" | "mcp" | "hono" | "express") {
                let exp = "expected basic, webhook, mcp, hono or express";
                return Err(format!("invalid --template {v:?} ({exp})"));
            }
            if tpl.replace(v).is_some() {
                return Err("--template given twice".into());
            }
        } else if s.starts_with('-') || s.is_empty() || dir.replace(s.into()).is_some() {
            return Err(format!("invalid init argument {s:?}"));
        }
    }
    let dir = dir.ok_or("init requires a target <dir>")?;
    let d = dir.display().to_string();
    if fs::symlink_metadata(&dir).is_ok() {
        return Err(format!("{d}: path already exists"));
    }
    let par = dir.parent().ok_or_else(|| format!("{d}: invalid target"))?;
    let par = if par.as_os_str().is_empty() {
        Path::new(".")
    } else {
        par
    };
    if !fs::metadata(par).is_ok_and(|m| m.is_dir()) {
        return Err(format!("{d}: parent {} does not exist", par.display()));
    }
    let (files, rm, sum) = match tpl.unwrap_or("basic") {
        "basic" => act!("basic"),
        "webhook" => act!("webhook"),
        "mcp" => act!("mcp"),
        "hono" => fw!("hono-api", "box/app/routes.ts", "hono"),
        _ => fw!("express-app", "box/app/server.ts", "express"),
    };
    let readme = rm.replace("{{DIR}}", &d);
    fs::create_dir(&dir).map_err(|e| format!("{d}: {e}"))?;
    for &(rel, body) in files.iter().chain(&[("README.md", readme.as_str())]) {
        let p = dir.join(rel);
        let ok = p.parent().map(fs::create_dir_all).transpose();
        if let Err(e) = ok.and_then(|_| fs::write(&p, body)) {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!("{}: {e}", p.display()));
        }
    }
    Ok(sum.replace("{{DIR}}", &d))
}
