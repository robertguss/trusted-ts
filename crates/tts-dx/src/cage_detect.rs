//! Read-only web application framework and entrypoint detector for `tts-box cage`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::sync::ts_string;

pub(crate) const MAX_DEPS: usize = 64;
pub(crate) const MAX_APP_DEPTH: usize = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeKind {
    Fetch,
    NodeHttp,
}

impl BridgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fetch => "fetch",
            Self::NodeHttp => "node-http",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framework {
    Hono,
    Express,
    Fastify,
    Astro,
    SvelteKit,
    NextJs,
    Fetch,
    NodeHttp,
}

impl Framework {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hono => "hono",
            Self::Express => "express",
            Self::Fastify => "fastify",
            Self::Astro => "astro",
            Self::SvelteKit => "sveltekit",
            Self::NextJs => "nextjs",
            Self::Fetch => "fetch",
            Self::NodeHttp => "node-http",
        }
    }
}

pub(crate) struct DetectedApp {
    pub(crate) framework: Framework,
    pub(crate) bridge_kind: BridgeKind,
    pub(crate) module_type: &'static str,
    pub(crate) entry_rel_in_app: String,
    pub(crate) copy_root: Option<PathBuf>,
    pub(crate) generated_entry: Option<(String, String)>,
    pub(crate) read_grants: Vec<PathBuf>,
    pub(crate) deps: BTreeMap<String, String>,
    pub(crate) skip_jsx_in_copy: bool,
}

pub(crate) fn is_jsx_path(rel: &str) -> bool {
    rel.ends_with(".tsx") || rel.ends_with(".jsx")
}

fn is_ts_path(rel: &str) -> bool {
    rel.ends_with(".ts") || rel.ends_with(".mts") || rel.ends_with(".cts")
}

fn strip_jsonc(input: &str) -> String {
    let b = input.as_bytes();
    let mut no_comments = Vec::with_capacity(b.len());
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        if in_str {
            no_comments.push(b[i]);
            if b[i] == b'\\' && i + 1 < b.len() {
                no_comments.push(b[i + 1]);
                i += 2;
                continue;
            }
            in_str = b[i] != b'"';
            i += 1;
        } else if b[i] == b'"' {
            in_str = true;
            no_comments.push(b'"');
            i += 1;
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'/') {
            i += 2;
            while i < b.len() && b[i] != b'\n' {
                i += 1;
            }
        } else if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < b.len() && !(b[i] == b'*' && b[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(b.len());
        } else {
            no_comments.push(b[i]);
            i += 1;
        }
    }
    let mut out = Vec::with_capacity(no_comments.len());
    let (mut j, mut s) = (0, false);
    while j < no_comments.len() {
        let c = no_comments[j];
        if s {
            out.push(c);
            if c == b'\\' && j + 1 < no_comments.len() {
                out.push(no_comments[j + 1]);
                j += 2;
                continue;
            }
            s = c != b'"';
        } else if c == b'"' {
            s = true;
            out.push(c);
        } else if c == b',' {
            let next = no_comments[j + 1..]
                .iter()
                .find(|&&x| !x.is_ascii_whitespace());
            if !matches!(next, Some(b'}' | b']')) {
                out.push(c);
            }
        } else {
            out.push(c);
        }
        j += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn json_obj(val: &JsonVal) -> Option<&[(String, JsonVal)]> {
    match val {
        JsonVal::Obj(entries) => Some(entries.as_slice()),
        _ => None,
    }
}

fn has_tsconfig_paths(source_dir: &Path) -> Result<bool, String> {
    let path = source_dir.join("tsconfig.json");
    if !path.is_file() {
        return Ok(false);
    }
    let raw = fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
    let stripped = strip_jsonc(&raw);
    let Ok(val) = parse_json(&stripped) else {
        return Ok(false);
    };
    Ok(val
        .get("compilerOptions")
        .and_then(|co| co.get("paths"))
        .and_then(json_obj)
        .is_some_and(|paths| !paths.is_empty()))
}

fn build_refusal(reason: &str, raw_dir: &str) -> String {
    format!("{reason}. Run 'npm run build' first, then re-run 'tts-box cage {raw_dir}'")
}

fn extract_pkg_entry(pkg: &JsonVal) -> Option<String> {
    let pick = |v: &JsonVal| -> Option<String> {
        let s = v.as_str()?.trim();
        let norm = s.strip_prefix("./").unwrap_or(s);
        (!norm.is_empty() && !norm.starts_with('/') && !norm.contains(".."))
            .then(|| norm.to_string())
    };
    if let Some(m) = pkg.get("main").and_then(pick) {
        return Some(m);
    }
    if let Some(m) = pkg.get("module").and_then(pick) {
        return Some(m);
    }
    if let Some(exp) = pkg.get("exports") {
        if let Some(s) = pick(exp) {
            return Some(s);
        }
        if let Some(dot) = exp.get(".") {
            if let Some(s) = pick(dot) {
                return Some(s);
            }
            for key in ["import", "node", "default", "require"] {
                if let Some(s) = dot.get(key).and_then(pick) {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn find_jsx_file(root: &Path, rel: &str, depth: usize) -> Option<String> {
    if depth > MAX_APP_DEPTH {
        return None;
    }
    let entries = fs::read_dir(root).ok()?;
    let mut sorted: Vec<_> = entries.flatten().collect();
    sorted.sort_by_key(|e| e.file_name());
    for entry in sorted {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        if name.starts_with('.') || name == "node_modules" {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let child_rel = if rel.is_empty() {
            name.clone()
        } else {
            format!("{rel}/{name}")
        };
        if meta.file_type().is_dir() {
            if let Some(found) = find_jsx_file(&path, &child_rel, depth + 1) {
                return Some(found);
            }
        } else if meta.file_type().is_file() && is_jsx_path(&child_rel) {
            return Some(child_rel);
        }
    }
    None
}

fn looks_like_fetch(src: &str) -> bool {
    src.contains("async fetch(")
        || src.contains("fetch(req")
        || src.contains("fetch(request")
        || src.contains("fetch (req")
        || src.contains("export function fetch")
        || src.contains("export async function fetch")
        || src.contains("export const fetch")
        || src.contains("fetch:")
        || (src.contains("new Response(") && !looks_like_node_http(src))
}

fn looks_like_node_http(src: &str) -> bool {
    src.contains("res.end(")
        || src.contains("res.writeHead(")
        || src.contains("res.setHeader(")
        || src.contains("res.write(")
        || src.contains("IncomingMessage")
        || src.contains("ServerResponse")
        || src.contains("createServer(")
        || src.contains("app.routing")
        || (src.contains("ready(") && src.contains("routing("))
        || (src.contains("req") && src.contains("res") && src.contains("module.exports"))
}

fn imports_pkg(src: &str, name: &str) -> bool {
    src.contains(&format!("\"{name}\"")) || src.contains(&format!("'{name}'"))
}

fn pick_first_file(source_dir: &Path, candidates: &[String]) -> Option<String> {
    candidates.iter().find_map(|rel| {
        let path = source_dir.join(rel);
        fs::symlink_metadata(&path)
            .ok()
            .filter(|m| m.file_type().is_file())
            .map(|_| rel.clone())
    })
}

fn split_built_root(source_dir: &Path, found: &str) -> (PathBuf, String) {
    if let Some(rest) = found.strip_prefix("dist/") {
        (source_dir.join("dist"), rest.to_string())
    } else if let Some(rest) = found.strip_prefix("build/") {
        (source_dir.join("build"), rest.to_string())
    } else {
        (source_dir.to_path_buf(), found.to_string())
    }
}

struct InspectCtx<'a> {
    source_dir: &'a Path,
    raw_dir: &'a str,
    pkg_entry: Option<&'a str>,
    module_type: &'static str,
}

fn detect_nextjs(
    ctx: &InspectCtx<'_>,
    deps: BTreeMap<String, String>,
    dot_next: &Path,
    has_dot_next: bool,
) -> Result<DetectedApp, String> {
    if !has_dot_next {
        return Err(build_refusal(
            "Next.js project has no built .next/ directory",
            ctx.raw_dir,
        ));
    }
    let canon_next = dot_next
        .canonicalize()
        .map_err(|e| format!("{}: {e}", dot_next.display()))?;
    let mut cands = Vec::new();
    if let Some(e) = ctx.pkg_entry {
        cands.push(e.to_string());
    }
    for c in ["server.mjs", "server.js", "index.mjs", "index.js"] {
        cands.push(c.into());
    }
    if let Some(found) = pick_first_file(ctx.source_dir, &cands)
        && !is_jsx_path(&found)
    {
        return Ok(DetectedApp {
            framework: Framework::NextJs,
            bridge_kind: BridgeKind::NodeHttp,
            module_type: ctx.module_type,
            entry_rel_in_app: found,
            copy_root: Some(ctx.source_dir.to_path_buf()),
            generated_entry: None,
            read_grants: vec![canon_next],
            deps,
            skip_jsx_in_copy: true,
        });
    }
    let dir_lit = ts_string(&ctx.source_dir.to_string_lossy());
    let stub = format!(
        "import next from \"next\";\nconst app = next({{ dev: false, dir: {dir_lit} }});\nexport default app;\n"
    );
    Ok(DetectedApp {
        framework: Framework::NextJs,
        bridge_kind: BridgeKind::NodeHttp,
        module_type: "module",
        entry_rel_in_app: "server.mjs".into(),
        copy_root: None,
        generated_entry: Some(("server.mjs".into(), stub)),
        read_grants: vec![canon_next],
        deps,
        skip_jsx_in_copy: true,
    })
}

fn detect_metaframework(
    ctx: &InspectCtx<'_>,
    deps: BTreeMap<String, String>,
    framework: Framework,
    defaults: &[&str],
    missing_reason: &str,
) -> Result<DetectedApp, String> {
    let mut cands: Vec<String> = defaults.iter().map(|s| (*s).to_string()).collect();
    if let Some(e) = ctx.pkg_entry {
        cands.insert(0, e.to_string());
    }
    let Some(found) = pick_first_file(ctx.source_dir, &cands) else {
        return Err(build_refusal(missing_reason, ctx.raw_dir));
    };
    let src = fs::read_to_string(ctx.source_dir.join(&found)).unwrap_or_default();
    let kind = if looks_like_fetch(&src) && !src.contains("handler") {
        BridgeKind::Fetch
    } else {
        BridgeKind::NodeHttp
    };
    let (copy_root, entry_rel_in_app) = split_built_root(ctx.source_dir, &found);
    Ok(DetectedApp {
        framework,
        bridge_kind: kind,
        module_type: ctx.module_type,
        entry_rel_in_app,
        copy_root: Some(copy_root),
        generated_entry: None,
        read_grants: Vec::new(),
        deps,
        skip_jsx_in_copy: false,
    })
}

pub(crate) fn detect_app(
    source_dir: &Path,
    raw_dir: &str,
) -> Result<(DetectedApp, Option<String>), String> {
    let pkg_path = source_dir.join("package.json");
    let pkg_val = if pkg_path.is_file() {
        let raw =
            fs::read_to_string(&pkg_path).map_err(|e| format!("{}: {e}", pkg_path.display()))?;
        Some(
            parse_json(&raw)
                .map_err(|e| format!("{}: invalid package.json: {e}", pkg_path.display()))?,
        )
    } else {
        None
    };

    let pkg_name = pkg_val
        .as_ref()
        .and_then(|v| v.get("name"))
        .and_then(JsonVal::as_str)
        .map(str::to_string);
    let module_type = if pkg_val
        .as_ref()
        .and_then(|v| v.get("type"))
        .and_then(JsonVal::as_str)
        == Some("module")
    {
        "module"
    } else {
        "commonjs"
    };

    let mut deps = BTreeMap::new();
    if let Some(d_val) = pkg_val.as_ref().and_then(|v| v.get("dependencies")) {
        let obj = json_obj(d_val).ok_or("package.json dependencies must be an object")?;
        if obj.len() > MAX_DEPS {
            return Err(format!(
                "package.json declares {} dependencies (maximum {MAX_DEPS})",
                obj.len()
            ));
        }
        for (k, v) in obj {
            let ver = v
                .as_str()
                .ok_or_else(|| format!("package.json dependency {k:?} must be a string"))?;
            deps.insert(k.clone(), ver.to_string());
        }
    }

    let mut all_dep_names: BTreeSet<String> = deps.keys().cloned().collect();
    if let Some(dev_obj) = pkg_val
        .as_ref()
        .and_then(|v| v.get("devDependencies"))
        .and_then(json_obj)
    {
        all_dep_names.extend(dev_obj.iter().map(|(k, _)| k.clone()));
    }

    let pkg_entry = pkg_val.as_ref().and_then(extract_pkg_entry);
    let has_paths = has_tsconfig_paths(source_dir)?;
    let dot_next = source_dir.join(".next");
    let has_dot_next = fs::symlink_metadata(&dot_next).is_ok_and(|m| m.file_type().is_dir());

    let ctx = InspectCtx {
        source_dir,
        raw_dir,
        pkg_entry: pkg_entry.as_deref(),
        module_type,
    };

    if all_dep_names.contains("next") || has_dot_next {
        let app = detect_nextjs(&ctx, deps, &dot_next, has_dot_next)?;
        return Ok((app, pkg_name));
    }

    if all_dep_names.contains("astro") {
        let app = detect_metaframework(
            &ctx,
            deps,
            Framework::Astro,
            &[
                "dist/server/entry.mjs",
                "dist/server/entry.js",
                "dist/index.mjs",
                "dist/index.js",
            ],
            "Astro project has no built server entry (expected dist/server/entry.mjs)",
        )?;
        return Ok((app, pkg_name));
    }

    if all_dep_names.contains("@sveltejs/kit") {
        let app = detect_metaframework(
            &ctx,
            deps,
            Framework::SvelteKit,
            &[
                "build/handler.js",
                "build/handler.mjs",
                "build/index.js",
                "dist/handler.js",
                "dist/index.js",
            ],
            "SvelteKit project has no built server entry (expected build/handler.js)",
        )?;
        return Ok((app, pkg_name));
    }

    let mut cands = Vec::new();
    if let Some(e) = &pkg_entry {
        cands.push(e.clone());
    }
    for c in [
        "dist/index.mjs",
        "dist/index.js",
        "dist/server.mjs",
        "dist/server.js",
        "dist/app.mjs",
        "dist/app.js",
        "build/index.mjs",
        "build/index.js",
        "build/server.mjs",
        "build/server.js",
        "src/index.tsx",
        "src/index.jsx",
        "src/server.tsx",
        "src/server.jsx",
        "src/app.tsx",
        "src/app.jsx",
        "index.tsx",
        "index.jsx",
        "server.tsx",
        "server.jsx",
        "src/index.ts",
        "src/index.mts",
        "src/index.mjs",
        "src/index.js",
        "src/server.ts",
        "src/server.mts",
        "src/server.mjs",
        "src/server.js",
        "src/app.ts",
        "src/app.mjs",
        "src/app.js",
        "src/routes.ts",
        "index.ts",
        "index.mts",
        "index.cts",
        "index.mjs",
        "index.js",
        "index.cjs",
        "server.ts",
        "server.mts",
        "server.cts",
        "server.mjs",
        "server.js",
        "server.cjs",
        "app.ts",
        "app.mts",
        "app.mjs",
        "app.js",
        "app.cjs",
        "routes.ts",
        "routes.mjs",
        "routes.js",
    ] {
        if !cands.iter().any(|existing| existing == c) {
            cands.push(c.into());
        }
    }

    let Some(found) = pick_first_file(source_dir, &cands) else {
        if let Some(jsx) = find_jsx_file(source_dir, "", 0) {
            return Err(build_refusal(
                &format!("unbuilt JSX/TSX source detected ({jsx})"),
                raw_dir,
            ));
        }
        return Err(
            "could not detect a supported framework (Hono, Express, Fastify, Astro, SvelteKit, Next.js) or Fetch/Node-HTTP entrypoint"
                .into(),
        );
    };

    if is_jsx_path(&found) {
        return Err(build_refusal(
            &format!("unbuilt JSX/TSX entrypoint detected ({found})"),
            raw_dir,
        ));
    }

    let (copy_root, entry_rel_in_app) = split_built_root(source_dir, &found);
    let is_built_js = (found.starts_with("dist/") || found.starts_with("build/"))
        && !is_ts_path(&found)
        && !is_jsx_path(&found);

    if !is_built_js && let Some(jsx) = find_jsx_file(&copy_root, "", 0) {
        return Err(build_refusal(
            &format!("unbuilt JSX/TSX file detected ({jsx})"),
            raw_dir,
        ));
    }

    if has_paths && !is_built_js {
        return Err(build_refusal(
            "tsconfig.json compilerOptions.paths aliases require a build before caging",
            raw_dir,
        ));
    }

    let entry_path = source_dir.join(&found);
    let src =
        fs::read_to_string(&entry_path).map_err(|e| format!("{}: {e}", entry_path.display()))?;

    let (framework, bridge_kind) = if all_dep_names.contains("hono") || imports_pkg(&src, "hono") {
        (Framework::Hono, BridgeKind::Fetch)
    } else if all_dep_names.contains("express") || imports_pkg(&src, "express") {
        (Framework::Express, BridgeKind::NodeHttp)
    } else if all_dep_names.contains("fastify") || imports_pkg(&src, "fastify") {
        (Framework::Fastify, BridgeKind::NodeHttp)
    } else if looks_like_node_http(&src) && !looks_like_fetch(&src) {
        let fw = if src.contains("routing(") && src.contains("ready(") {
            Framework::Fastify
        } else {
            Framework::NodeHttp
        };
        (fw, BridgeKind::NodeHttp)
    } else if looks_like_fetch(&src) {
        (Framework::Fetch, BridgeKind::Fetch)
    } else if looks_like_node_http(&src) {
        (Framework::NodeHttp, BridgeKind::NodeHttp)
    } else {
        return Err(format!(
            "entrypoint {found} does not export a recognizable Fetch or Node HTTP handler"
        ));
    };

    Ok((
        DetectedApp {
            framework,
            bridge_kind,
            module_type,
            entry_rel_in_app,
            copy_root: Some(copy_root),
            generated_entry: None,
            read_grants: Vec::new(),
            deps,
            skip_jsx_in_copy: false,
        },
        pkg_name,
    ))
}
