//! Offline counterfactual WAL replay against a candidate manifest (`tts-box shadow`).

use std::collections::{BTreeMap, HashSet};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Instant;

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::wal_read::{
    HeadlessHost, SnapshotRow, TurnRow, WalReader, format_json_val, json_eq, json_quote,
};

const USAGE: &str = "usage: tts-box shadow [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--fail-on-diff] [--json] <candidate-manifest> <db>";

struct ShadowArgs {
    process: Option<String>,
    from_seq: u64,
    to_seq: Option<u64>,
    fail_on_diff: bool,
    json: bool,
    manifest: PathBuf,
    db: PathBuf,
}

fn parse_args(args: &[OsString]) -> Result<ShadowArgs, String> {
    let mut process = None;
    let mut from_seq = 1u64;
    let mut to_seq = None;
    let mut fail_on_diff = false;
    let mut json = false;
    let mut pos = Vec::new();
    for a in args {
        let s = a.to_str().ok_or("invalid UTF-8 argument")?;
        if let Some(p) = s.strip_prefix("--process=") {
            if p.is_empty() || process.is_some() {
                return Err(USAGE.to_string());
            }
            process = Some(p.to_string());
        } else if let Some(n) = s.strip_prefix("--from-seq=") {
            from_seq = n
                .parse::<u64>()
                .map_err(|_| format!("invalid --from-seq {n:?}"))?;
        } else if let Some(n) = s.strip_prefix("--to-seq=") {
            to_seq = Some(
                n.parse::<u64>()
                    .map_err(|_| format!("invalid --to-seq {n:?}"))?,
            );
        } else if s == "--fail-on-diff" {
            fail_on_diff = true;
        } else if s == "--json" {
            json = true;
        } else if s.starts_with('-') {
            return Err(format!("unknown shadow flag {s:?}"));
        } else {
            pos.push(PathBuf::from(s));
        }
    }
    if pos.len() != 2 {
        return Err(USAGE.to_string());
    }
    let db = pos.pop().expect("two args");
    let manifest = pos.pop().expect("two args");
    Ok(ShadowArgs {
        process,
        from_seq,
        to_seq,
        fail_on_diff,
        json,
        manifest,
        db,
    })
}

fn is_capability_answer_envelope(env_json: &str) -> bool {
    let Ok(v) = parse_json(env_json) else {
        return false;
    };
    matches!(
        v.get("from").and_then(JsonVal::as_str),
        Some("box" | "http" | "timer" | "peer" | "kv" | "crypto")
    )
}

struct DiffItem {
    seq: u64,
    process: String,
    kind: &'static str,
    recorded: String,
    candidate: String,
}

fn replay_process(
    host: &mut HeadlessHost,
    proc_name: &str,
    turns: &[TurnRow],
    snaps: &[SnapshotRow],
    from_seq: u64,
    out: &mut ShadowSummary,
) -> Result<(), String> {
    let base_snap = snaps.iter().rev().find(|s| s.snap_seq < from_seq);
    let snap_seq = base_snap.map_or(0, |s| s.snap_seq);
    let mut alive = false;
    if let Some(s) = base_snap {
        if host.spawn_from_snap(&s.kind, proc_name, s.cap, Some(s))? {
            out.migrated_snapshots += 1;
        }
        alive = true;
    }
    let mut diverged_wfs: HashSet<u64> = HashSet::new();
    for t in turns.iter().filter(|t| t.seq > snap_seq) {
        if !alive {
            host.spawn_from_snap(&t.kind, proc_name, t.cap, None)?;
            alive = true;
        }
        if t.seq >= from_seq
            && diverged_wfs.contains(&t.workflow_id)
            && (t.effect_kind == "abort" || is_capability_answer_envelope(&t.envelope_json))
        {
            out.skipped_diverged_answers += 1;
            continue;
        }
        let resp = host.replay_turn(t)?;
        let parsed = parse_json(&resp).map_err(|e| format!("bad engine reply: {e}"))?;
        let in_window = t.seq >= from_seq;
        if in_window {
            out.turns_replayed += 1;
        }
        if let Some(err_code) = parsed.get("error").and_then(JsonVal::as_str) {
            if err_code == "ended" {
                let reason = parsed
                    .get("reason")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("error");
                host.stop(proc_name);
                alive = false;
                if in_window && (t.effect_kind != "ended" || t.effect_json != reason) {
                    out.new_errors += 1;
                    out.push_diff(DiffItem {
                        seq: t.seq,
                        process: proc_name.to_string(),
                        kind: "new_error",
                        recorded: format!("{}:{}", t.effect_kind, t.effect_json),
                        candidate: format!("ended:{reason}"),
                    });
                }
            } else if err_code == "invariant_violated" {
                if in_window {
                    out.new_invariant_violations += 1;
                    out.push_diff(DiffItem {
                        seq: t.seq,
                        process: proc_name.to_string(),
                        kind: "new_invariant_violation",
                        recorded: format!("{}:{}", t.effect_kind, t.effect_json),
                        candidate: "invariant_violated".to_string(),
                    });
                }
            } else if in_window {
                out.new_errors += 1;
                out.push_diff(DiffItem {
                    seq: t.seq,
                    process: proc_name.to_string(),
                    kind: "new_error",
                    recorded: format!("{}:{}", t.effect_kind, t.effect_json),
                    candidate: err_code.to_string(),
                });
            }
            continue;
        }
        if let Some(JsonVal::Obj(entries)) = parsed.get("reply")
            && let [(ek, ev)] = entries.as_slice()
        {
            if ek == "stop" {
                host.stop(proc_name);
                alive = false;
            }
            if in_window {
                if t.effect_kind == "ended" {
                    out.fixed_errors += 1;
                    out.push_diff(DiffItem {
                        seq: t.seq,
                        process: proc_name.to_string(),
                        kind: "fixed_error",
                        recorded: format!("ended:{}", t.effect_json),
                        candidate: format!("{ek}:{}", format_json_val(ev)),
                    });
                } else if ek != &t.effect_kind {
                    out.diffs += 1;
                    if !matches!(ek.as_str(), "reply" | "stop")
                        || !matches!(t.effect_kind.as_str(), "reply" | "stop" | "abort")
                    {
                        diverged_wfs.insert(t.workflow_id);
                    }
                    out.push_diff(DiffItem {
                        seq: t.seq,
                        process: proc_name.to_string(),
                        kind: "effect_changed",
                        recorded: format!("{}:{}", t.effect_kind, t.effect_json),
                        candidate: format!("{ek}:{}", format_json_val(ev)),
                    });
                } else if let Ok(rec_val) = parse_json(&t.effect_json)
                    && !json_eq(ev, &rec_val)
                {
                    let status_changed = ev
                        .get("status")
                        .zip(rec_val.get("status"))
                        .is_some_and(|(a, b)| !json_eq(a, b));
                    out.diffs += 1;
                    out.push_diff(DiffItem {
                        seq: t.seq,
                        process: proc_name.to_string(),
                        kind: if status_changed {
                            "status_changed"
                        } else {
                            "reply_changed"
                        },
                        recorded: t.effect_json.clone(),
                        candidate: format_json_val(ev),
                    });
                }
            }
        }
    }
    if alive {
        if let Some((used, _)) = host.stats(proc_name) {
            out.peak_used_bytes = out.peak_used_bytes.max(used);
        }
        host.stop(proc_name);
    }
    Ok(())
}

#[derive(Default)]
struct ShadowSummary {
    turns_replayed: u64,
    diffs: u64,
    new_errors: u64,
    fixed_errors: u64,
    new_invariant_violations: u64,
    migrated_snapshots: u64,
    skipped_diverged_answers: u64,
    peak_used_bytes: u64,
    details: Vec<DiffItem>,
}

impl ShadowSummary {
    fn push_diff(&mut self, item: DiffItem) {
        if self.details.len() < 100 {
            self.details.push(item);
        }
    }

    fn has_regression(&self) -> bool {
        self.diffs > 0 || self.new_errors > 0 || self.new_invariant_violations > 0
    }
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let args = match parse_args(arguments) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("tts-box: {msg}");
            return 2;
        }
    };
    let start = Instant::now();
    let wal = match WalReader::open(&args.db) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };
    let mut host = match HeadlessHost::from_manifest(&args.manifest) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };
    let turns = match wal.load_turns(args.process.as_deref(), args.to_seq) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };
    let snaps = match wal.load_snapshots(args.process.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };

    let mut by_proc: BTreeMap<String, Vec<TurnRow>> = BTreeMap::new();
    for t in turns {
        by_proc.entry(t.process.clone()).or_default().push(t);
    }
    let mut summary = ShadowSummary::default();
    for (proc_name, proc_turns) in &by_proc {
        let proc_snaps = snaps.get(proc_name).map_or(&[][..], Vec::as_slice);
        if let Err(e) = replay_process(
            &mut host,
            proc_name,
            proc_turns,
            proc_snaps,
            args.from_seq,
            &mut summary,
        ) {
            eprintln!("tts-box: {e}");
            return 2;
        }
    }
    let elapsed_ms = start.elapsed().as_millis() as u64;
    let ok = !args.fail_on_diff || !summary.has_regression();
    if args.json {
        let dets: Vec<String> = summary
            .details
            .iter()
            .map(|d| {
                format!(
                    r#"{{"seq":{},"process":{},"kind":{},"recorded":{},"candidate":{}}}"#,
                    d.seq,
                    json_quote(&d.process),
                    json_quote(d.kind),
                    json_quote(&d.recorded),
                    json_quote(&d.candidate)
                )
            })
            .collect();
        println!(
            r#"{{"ok":{ok},"turnsReplayed":{},"durationMs":{elapsed_ms},"diffs":{},"newErrors":{},"fixedErrors":{},"newInvariantViolations":{},"migratedSnapshots":{},"skippedDivergedAnswers":{},"peakUsedBytes":{},"details":[{}]}}"#,
            summary.turns_replayed,
            summary.diffs,
            summary.new_errors,
            summary.fixed_errors,
            summary.new_invariant_violations,
            summary.migrated_snapshots,
            summary.skipped_diverged_answers,
            summary.peak_used_bytes,
            dets.join(",")
        );
    } else {
        println!(
            "tts-box shadow: replayed {} turns in {}ms (diffs={}, newErrors={}, fixedErrors={}, newInvariantViolations={}, migratedSnapshots={}, peakUsedBytes={})",
            summary.turns_replayed,
            elapsed_ms,
            summary.diffs,
            summary.new_errors,
            summary.fixed_errors,
            summary.new_invariant_violations,
            summary.migrated_snapshots,
            summary.peak_used_bytes
        );
        for d in &summary.details {
            println!(
                "  seq {} ({}) [{}]: recorded={} candidate={}",
                d.seq, d.process, d.kind, d.recorded, d.candidate
            );
        }
    }
    i32::from(!ok)
}
