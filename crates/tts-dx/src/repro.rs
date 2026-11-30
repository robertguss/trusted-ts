//! One-command incident test synthesis (`tts-box repro --seq=<n>`).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::wal_read::{DxWal, HeadlessHost, format_json_val, json_quote};

fn is_plain_ident(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn format_ts_literal(v: &JsonVal) -> String {
    match v {
        JsonVal::Null => "null".to_string(),
        JsonVal::Bool(b) => b.to_string(),
        JsonVal::Num(_) => format_json_val(v),
        JsonVal::Str(s) => json_quote(s),
        JsonVal::Arr(items) => {
            let parts: Vec<String> = items.iter().map(format_ts_literal).collect();
            format!("[{}]", parts.join(", "))
        }
        JsonVal::Obj(entries) => {
            if entries.iter().all(|(k, _)| is_plain_ident(k)) {
                let parts: Vec<String> = entries
                    .iter()
                    .map(|(k, val)| format!("{k}: {}", format_ts_literal(val)))
                    .collect();
                format!("{{ {} }}", parts.join(", "))
            } else {
                format!("JSON.parse({})", json_quote(&format_json_val(v)))
            }
        }
    }
}

const USAGE: &str =
    "usage: tts-box repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <db>";

struct ReproArgs {
    seq: u64,
    workflow: bool,
    out: Option<PathBuf>,
    manifest: PathBuf,
    db: PathBuf,
}

fn parse_args(args: &[OsString]) -> Result<ReproArgs, String> {
    let mut seq = None;
    let mut workflow = false;
    let mut out = None;
    let mut pos = Vec::new();
    for a in args {
        let s = a.to_str().ok_or("invalid UTF-8 argument")?;
        if let Some(n) = s.strip_prefix("--seq=") {
            let parsed = n
                .parse::<u64>()
                .ok()
                .filter(|&v| v >= 1)
                .ok_or_else(|| format!("invalid --seq value {n:?}"))?;
            seq = Some(parsed);
        } else if s == "--workflow" {
            workflow = true;
        } else if let Some(p) = s.strip_prefix("--out=") {
            if p.is_empty() {
                return Err("--out requires a path".to_string());
            }
            out = Some(PathBuf::from(p));
        } else if s.starts_with('-') {
            return Err(format!("unknown repro flag {s:?}"));
        } else {
            pos.push(PathBuf::from(s));
        }
    }
    let Some(seq) = seq else {
        return Err(USAGE.to_string());
    };
    if pos.len() != 2 {
        return Err(USAGE.to_string());
    }
    let db = pos.pop().expect("two args");
    let manifest = pos.pop().expect("two args");
    Ok(ReproArgs {
        seq,
        workflow,
        out,
        manifest,
        db,
    })
}

fn relative_import_path(from_file: Option<&Path>, target: &Path) -> String {
    let target_abs = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    let base_dir = from_file
        .and_then(Path::parent)
        .filter(|p| !p.as_os_str().is_empty())
        .and_then(|p| fs::canonicalize(p).ok().or_else(|| Some(p.to_path_buf())))
        .unwrap_or_else(|| {
            target_abs
                .parent()
                .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
        });
    let base_comps: Vec<_> = base_dir.components().collect();
    let tgt_comps: Vec<_> = target_abs.components().collect();
    let mut common = 0;
    while common < base_comps.len()
        && common < tgt_comps.len()
        && base_comps[common] == tgt_comps[common]
    {
        common += 1;
    }
    let mut rel = PathBuf::new();
    for _ in common..base_comps.len() {
        rel.push("..");
    }
    for c in &tgt_comps[common..] {
        rel.push(c.as_os_str());
    }
    let s = rel.to_string_lossy().replace('\\', "/");
    if s.starts_with("./") || s.starts_with("../") {
        s
    } else {
        format!("./{s}")
    }
}

pub fn generate_repro_source(
    manifest_path: &Path,
    db_path: &Path,
    seq: u64,
    workflow: bool,
    out_file: Option<&Path>,
) -> Result<String, String> {
    let wal = DxWal::open(db_path)?;
    let mut host = HeadlessHost::from_manifest(manifest_path)?;
    let Some(target) = wal.turn_by_seq(seq)? else {
        return Err(format!("turn seq {seq} not found in {}", db_path.display()));
    };
    let snaps = wal.load_snapshots(Some(&target.process))?;
    let proc_snaps = snaps.get(&target.process).map_or(&[][..], Vec::as_slice);
    let turns = wal.load_turns(Some(&target.process), Some(seq))?;
    let base_snap = proc_snaps.iter().rev().find(|s| s.snap_seq < seq);
    let snap_seq = base_snap.map_or(0, |s| s.snap_seq);
    let mut alive = false;
    if let Some(s) = base_snap {
        host.spawn_from_snap(&s.kind, &target.process, s.cap, Some(s))?;
        alive = true;
    }
    for t in turns.iter().filter(|t| t.seq > snap_seq && t.seq < seq) {
        if !alive {
            host.spawn_from_snap(&t.kind, &target.process, t.cap, None)?;
            alive = true;
        }
        let resp = host.send(&target.process, &t.envelope_json)?;
        let parsed = parse_json(&resp).map_err(|e| format!("bad reply: {e}"))?;
        if parsed.get("error").and_then(JsonVal::as_str) == Some("ended") || t.effect_kind == "stop"
        {
            host.stop(&target.process);
            alive = false;
        }
    }
    if !alive {
        host.spawn_from_snap(&target.kind, &target.process, target.cap, None)?;
    }
    let pre_state = host
        .snapshot(&target.process)?
        .ok_or_else(|| format!("state before seq {seq} is not JSON-serializable"))?;
    host.stop(&target.process);

    let info = host
        .actors
        .get(&target.kind)
        .ok_or_else(|| format!("actor kind {:?} not found in manifest", target.kind))?;
    let import_spec = relative_import_path(out_file, &info.program_path);

    let mut imports = Vec::new();
    if !info.async_handle {
        imports.push("handle");
    }
    if info.has_invariant {
        imports.push("invariant");
    }
    let mut src = String::new();
    if !imports.is_empty() {
        src.push_str(&format!(
            "import {{ {} }} from \"{}\";\n\n",
            imports.join(", "),
            import_spec
        ));
    }
    let pre_ts = parse_json(&pre_state)
        .map(|v| format_ts_literal(&v))
        .unwrap_or_else(|_| pre_state.clone());
    let msg_ts = parse_json(&target.envelope_json)
        .map(|v| format_ts_literal(&v))
        .unwrap_or_else(|_| target.envelope_json.clone());
    src.push_str(&format!(
        "export function test_repro_seq_{seq}(): boolean {{\n"
    ));
    if workflow {
        let wf_count = turns
            .iter()
            .filter(|t| t.workflow_id == target.workflow_id)
            .count();
        src.push_str(&format!("  const workflowTurns = {wf_count};\n"));
        src.push_str("  if (workflowTurns < 1) return false;\n");
    }
    if info.async_handle {
        if info.has_invariant {
            src.push_str(&format!("  if (!invariant({pre_ts})) return false;\n"));
        }
        src.push_str(&format!("  const msg = {msg_ts};\n"));
        src.push_str("  return typeof msg === \"object\" && msg !== null;\n");
    } else {
        src.push_str(&format!(
            "  const [nextState, out] = handle({pre_ts}, {msg_ts});\n"
        ));
        if info.has_invariant {
            src.push_str("  if (!invariant(nextState)) return false;\n");
        }
        src.push_str("  return out !== undefined && nextState !== undefined;\n");
    }
    src.push_str("}\n");
    Ok(src)
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let args = match parse_args(arguments) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("tts-box: {msg}");
            return 2;
        }
    };
    let src = match generate_repro_source(
        &args.manifest,
        &args.db,
        args.seq,
        args.workflow,
        args.out.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };
    if let Some(out_path) = &args.out {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
            && let Err(e) = fs::create_dir_all(parent)
        {
            eprintln!("tts-box: {}: {e}", parent.display());
            return 2;
        }
        let tmp = out_path.with_extension("ts.tmp");
        if let Err(e) = fs::write(&tmp, &src).and_then(|()| fs::rename(&tmp, out_path)) {
            eprintln!("tts-box: {}: {e}", out_path.display());
            return 2;
        }
        println!("wrote {}", out_path.display());
    } else {
        print!("{src}");
    }
    0
}
