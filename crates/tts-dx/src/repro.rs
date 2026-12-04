//! One-command incident test synthesis (`tts-box repro --seq=<n>`).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::wal_read::{HeadlessHost, WalReader, format_json_val, json_quote};

fn is_literal_key(s: &str) -> bool {
    let mut chars = s.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_' || first == '$')
        && !tts_kernel::message::refused_property(s.encode_utf16())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '$')
}

fn format_snapshot_literal(value: &JsonVal, uses_entries: &mut bool) -> String {
    match value {
        JsonVal::Obj(entries) => {
            if let [(key, JsonVal::Arr(items))] = entries.as_slice() {
                if key == "__tts_set" {
                    return format!(
                        "new Set({})",
                        format_ts_literal(&JsonVal::Arr(items.clone()))
                    );
                }
                if key == "__tts_map" {
                    let pairs = items
                        .iter()
                        .map(|item| match item {
                            JsonVal::Arr(parts) if parts.len() == 1 => {
                                format!("[{}, undefined]", format_ts_literal(&parts[0]))
                            }
                            JsonVal::Arr(parts) if parts.len() == 2 => format!(
                                "[{}, {}]",
                                format_ts_literal(&parts[0]),
                                format_snapshot_literal(&parts[1], uses_entries)
                            ),
                            other => format_ts_literal(other),
                        })
                        .collect::<Vec<_>>();
                    return format!("new Map([{}])", pairs.join(", "));
                }
            }
            let literal = entries.iter().all(|(key, _)| is_literal_key(key));
            let fields = entries
                .iter()
                .map(|(key, value)| {
                    let child = format_snapshot_literal(value, uses_entries);
                    if literal {
                        format!("{key}: {child}")
                    } else {
                        format!("[{}, {child}]", json_quote(key))
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            if literal {
                format!("{{ {fields} }}")
            } else {
                *uses_entries = true;
                format!("reproObject([{fields}])")
            }
        }
        JsonVal::Arr(items) => {
            let parts = items
                .iter()
                .map(|child| format_snapshot_literal(child, uses_entries))
                .collect::<Vec<_>>();
            format!("[{}]", parts.join(", "))
        }
        other => format_ts_literal(other),
    }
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
            if entries.iter().all(|(k, _)| is_literal_key(k)) {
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
    let wal = WalReader::open(db_path)?;
    let mut host = HeadlessHost::from_manifest(manifest_path)?;
    let Some(target) = wal.turn_by_seq(seq)? else {
        return Err(format!("turn seq {seq} not found in {}", db_path.display()));
    };
    if target.effect_kind == "abort" {
        return Err(format!("turn seq {seq} records a host workflow abort"));
    }
    let (turns, pre_state) = host.rewind(&wal, &target)?;
    host.stop(&target.process);

    let info = host
        .actor_info(&target.kind)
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
    let mut uses_entries = false;
    let pre_ts = parse_json(&pre_state)
        .map(|v| format_snapshot_literal(&v, &mut uses_entries))
        .unwrap_or_else(|_| pre_state.clone());
    if uses_entries {
        // A list of dynamic entries preserves even refused property names, without
        // stringifying nested Maps or Sets or requiring an assertion on the result.
        src.push_str("function reproObject(entries: unknown[][]) { return Object.fromEntries(entries); }\n\n");
    }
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
