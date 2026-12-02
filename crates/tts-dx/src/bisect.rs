//! Declarative WAL history bisection (`tts-box bisect`).

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::PathBuf;

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::wal_read::{HeadlessHost, SnapshotRow, TurnRow, WalReader, json_eq, json_quote};

const USAGE: &str = "usage: tts-box bisect [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--json] (--invariant-fail | --effect=<kind> | --status=<op><code> | --state-path=<path><op><json>) <manifest> <db>";

#[derive(Clone, Copy, Debug)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Debug)]
enum Predicate {
    InvariantFail,
    Effect(String),
    Status(CmpOp, f64),
    StatePath(Vec<String>, CmpOp, JsonVal),
}

struct BisectArgs {
    process: Option<String>,
    from_seq: u64,
    to_seq: Option<u64>,
    json: bool,
    predicate: Predicate,
    manifest: PathBuf,
    db: PathBuf,
}

fn split_op(expr: &str) -> Option<(&str, CmpOp, &str)> {
    for (tok, op) in [
        ("==", CmpOp::Eq),
        ("!=", CmpOp::Ne),
        ("<=", CmpOp::Le),
        (">=", CmpOp::Ge),
        ("<", CmpOp::Lt),
        (">", CmpOp::Gt),
    ] {
        if let Some((l, r)) = expr.split_once(tok) {
            return Some((l.trim(), op, r.trim()));
        }
    }
    None
}

fn parse_status_pred(raw: &str) -> Result<Predicate, String> {
    if let Some((lhs, op, rhs)) = split_op(raw) {
        if !lhs.is_empty() {
            return Err(format!("invalid --status predicate {raw:?}"));
        }
        let code = rhs
            .parse::<f64>()
            .map_err(|_| format!("invalid status code {rhs:?}"))?;
        return Ok(Predicate::Status(op, code));
    }
    let code = raw
        .parse::<f64>()
        .map_err(|_| format!("invalid status code {raw:?}"))?;
    Ok(Predicate::Status(CmpOp::Eq, code))
}

fn parse_state_path_pred(raw: &str) -> Result<Predicate, String> {
    let Some((lhs, op, rhs)) = split_op(raw) else {
        return Err(format!(
            "invalid --state-path {raw:?}: expected <dot.path><op><json-literal>"
        ));
    };
    if lhs.is_empty() || rhs.is_empty() {
        return Err(format!("invalid --state-path {raw:?}"));
    }
    let segs: Vec<String> = lhs.split('.').map(ToString::to_string).collect();
    let target = parse_json(rhs).map_err(|e| format!("invalid JSON literal {rhs:?}: {e}"))?;
    Ok(Predicate::StatePath(segs, op, target))
}

fn parse_args(args: &[OsString]) -> Result<BisectArgs, String> {
    let mut process = None;
    let mut from_seq = 1u64;
    let mut to_seq = None;
    let mut json = false;
    let mut predicate: Option<Predicate> = None;
    let mut pos = Vec::new();
    let mut set_pred = |p: Predicate| -> Result<(), String> {
        if predicate.is_some() {
            return Err("exactly one bisect predicate flag may be supplied".to_string());
        }
        predicate = Some(p);
        Ok(())
    };
    for a in args {
        let s = a.to_str().ok_or("invalid UTF-8 argument")?;
        if let Some(p) = s.strip_prefix("--process=") {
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
        } else if s == "--json" {
            json = true;
        } else if s == "--invariant-fail" {
            set_pred(Predicate::InvariantFail)?;
        } else if let Some(ef) = s.strip_prefix("--effect=") {
            set_pred(Predicate::Effect(ef.to_string()))?;
        } else if let Some(st) = s.strip_prefix("--status=") {
            set_pred(parse_status_pred(st)?)?;
        } else if let Some(sp) = s.strip_prefix("--state-path=") {
            set_pred(parse_state_path_pred(sp)?)?;
        } else if s.starts_with('-') {
            return Err(format!("unknown bisect flag {s:?}"));
        } else {
            pos.push(PathBuf::from(s));
        }
    }
    let Some(predicate) = predicate else {
        return Err(USAGE.to_string());
    };
    if pos.len() != 2 {
        return Err(USAGE.to_string());
    }
    let db = pos.pop().expect("two args");
    let manifest = pos.pop().expect("two args");
    Ok(BisectArgs {
        process,
        from_seq,
        to_seq,
        json,
        predicate,
        manifest,
        db,
    })
}

fn eval_cmp(actual: &JsonVal, op: CmpOp, target: &JsonVal) -> bool {
    match op {
        CmpOp::Eq => json_eq(actual, target),
        CmpOp::Ne => !json_eq(actual, target),
        CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
            let (JsonVal::Num(a), JsonVal::Num(b)) = (actual, target) else {
                return false;
            };
            match op {
                CmpOp::Lt => a < b,
                CmpOp::Le => a <= b,
                CmpOp::Gt => a > b,
                CmpOp::Ge => a >= b,
                _ => false,
            }
        }
    }
}

fn resolve_path(mut cur: &JsonVal, segs: &[String]) -> Option<JsonVal> {
    for seg in segs {
        match cur {
            JsonVal::Obj(_) => cur = cur.get(seg)?,
            JsonVal::Arr(items) => {
                if seg == "length" {
                    return Some(JsonVal::Num(items.len() as f64));
                }
                let idx = seg.parse::<usize>().ok()?;
                cur = items.get(idx)?;
            }
            JsonVal::Str(s) if seg == "length" => {
                return Some(JsonVal::Num(s.encode_utf16().count() as f64));
            }
            _ => return None,
        }
    }
    Some(cur.clone())
}

fn state_at_turn_index(
    host: &mut HeadlessHost,
    proc_name: &str,
    turns: &[TurnRow],
    snaps: &[SnapshotRow],
    target_idx: usize,
) -> Result<(Option<String>, Option<String>), String> {
    let target_seq = turns[target_idx].seq;
    let base_snap = snaps.iter().rev().find(|s| s.snap_seq < target_seq);
    let snap_seq = base_snap.map_or(0, |s| s.snap_seq);
    let mut alive = false;
    if let Some(s) = base_snap {
        host.spawn_from_snap(&s.kind, proc_name, s.cap, Some(s))?;
        alive = true;
    }
    let mut pre_state = if alive {
        host.snapshot(proc_name)?
    } else {
        None
    };
    for t in turns
        .iter()
        .filter(|t| t.seq > snap_seq && t.seq <= target_seq)
    {
        if !alive {
            host.spawn_from_snap(&t.kind, proc_name, t.cap, None)?;
            alive = true;
            if t.seq == target_seq {
                pre_state = host.snapshot(proc_name)?;
            }
        } else if t.seq == target_seq {
            pre_state = host.snapshot(proc_name)?;
        }
        let resp = host.send(proc_name, &t.envelope_json)?;
        let parsed = parse_json(&resp).map_err(|e| format!("bad reply: {e}"))?;
        if parsed.get("error").and_then(JsonVal::as_str) == Some("ended") || t.effect_kind == "stop"
        {
            host.stop(proc_name);
            alive = false;
        }
    }
    let post_state = if alive {
        let s = host.snapshot(proc_name)?;
        host.stop(proc_name);
        s
    } else {
        None
    };
    Ok((pre_state, post_state))
}

struct Culprit {
    seq: u64,
    process: String,
    envelope_json: String,
    effect_kind: String,
    pre_state: Option<String>,
    post_state: Option<String>,
    non_monotonic_fallback: bool,
}

fn eval_state_pred(state_json: Option<&str>, segs: &[String], op: CmpOp, target: &JsonVal) -> bool {
    let Some(raw) = state_json else {
        return false;
    };
    let Ok(val) = parse_json(raw) else {
        return false;
    };
    resolve_path(&val, segs).is_some_and(|v| eval_cmp(&v, op, target))
}

fn find_culprit_for_process(
    host: &mut HeadlessHost,
    proc_name: &str,
    turns: &[TurnRow],
    snaps: &[SnapshotRow],
    from_seq: u64,
    pred: &Predicate,
) -> Result<Option<Culprit>, String> {
    let window_start = turns.partition_point(|t| t.seq < from_seq);
    if window_start >= turns.len() {
        return Ok(None);
    }
    if let Predicate::StatePath(segs, op, target) = pred {
        let last_idx = turns.len() - 1;
        let (_, end_state) = state_at_turn_index(host, proc_name, turns, snaps, last_idx)?;
        if eval_state_pred(end_state.as_deref(), segs, *op, target) {
            let (mut lo, mut hi) = (window_start, last_idx);
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let (_, st) = state_at_turn_index(host, proc_name, turns, snaps, mid)?;
                if eval_state_pred(st.as_deref(), segs, *op, target) {
                    hi = mid;
                } else {
                    lo = mid + 1;
                }
            }
            let (pre, post) = state_at_turn_index(host, proc_name, turns, snaps, lo)?;
            let t = &turns[lo];
            return Ok(Some(Culprit {
                seq: t.seq,
                process: proc_name.to_string(),
                envelope_json: t.envelope_json.clone(),
                effect_kind: t.effect_kind.clone(),
                pre_state: pre,
                post_state: post,
                non_monotonic_fallback: false,
            }));
        }
    }

    // Linear checkpointed scan for event predicates or non-monotonic state blips.
    let base_snap = snaps.iter().rev().find(|s| s.snap_seq < from_seq);
    let snap_seq = base_snap.map_or(0, |s| s.snap_seq);
    let mut alive = false;
    if let Some(s) = base_snap {
        host.spawn_from_snap(&s.kind, proc_name, s.cap, Some(s))?;
        alive = true;
    }
    for t in turns.iter().filter(|t| t.seq > snap_seq) {
        if !alive {
            host.spawn_from_snap(&t.kind, proc_name, t.cap, None)?;
            alive = true;
        }
        let pre = if t.seq >= from_seq {
            host.snapshot(proc_name)?
        } else {
            None
        };
        let resp = host.send(proc_name, &t.envelope_json)?;
        let parsed = parse_json(&resp).map_err(|e| format!("bad reply: {e}"))?;
        let ended = parsed.get("error").and_then(JsonVal::as_str) == Some("ended");
        let inv_fail = parsed.get("error").and_then(JsonVal::as_str) == Some("invariant_violated");
        if ended || t.effect_kind == "stop" {
            host.stop(proc_name);
            alive = false;
        }
        if t.seq < from_seq {
            continue;
        }
        let post = if alive {
            host.snapshot(proc_name)?
        } else {
            None
        };
        let hit = match pred {
            Predicate::InvariantFail => inv_fail || ended,
            Predicate::Effect(want) => {
                if ended {
                    want == "ended"
                } else {
                    parsed
                        .get("reply")
                        .and_then(|r| match r {
                            JsonVal::Obj(es) => es.first().map(|(k, _)| k.as_str()),
                            _ => None,
                        })
                        .is_some_and(|ek| ek == want)
                }
            }
            Predicate::Status(op, want) => parsed
                .get("reply")
                .and_then(|r| r.get("reply"))
                .and_then(|r| r.get("status"))
                .is_some_and(|st| eval_cmp(st, *op, &JsonVal::Num(*want))),
            Predicate::StatePath(segs, op, target) => {
                eval_state_pred(post.as_deref(), segs, *op, target)
            }
        };
        if hit {
            if alive {
                host.stop(proc_name);
            }
            return Ok(Some(Culprit {
                seq: t.seq,
                process: proc_name.to_string(),
                envelope_json: t.envelope_json.clone(),
                effect_kind: t.effect_kind.clone(),
                pre_state: pre,
                post_state: post,
                non_monotonic_fallback: matches!(pred, Predicate::StatePath(..)),
            }));
        }
    }
    if alive {
        host.stop(proc_name);
    }
    Ok(None)
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let args = match parse_args(arguments) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("tts-box: {msg}");
            return 2;
        }
    };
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
    let mut earliest: Option<Culprit> = None;
    for (proc_name, proc_turns) in &by_proc {
        let proc_snaps = snaps.get(proc_name).map_or(&[][..], Vec::as_slice);
        match find_culprit_for_process(
            &mut host,
            proc_name,
            proc_turns,
            proc_snaps,
            args.from_seq,
            &args.predicate,
        ) {
            Ok(Some(c)) => {
                if earliest.as_ref().is_none_or(|e| c.seq < e.seq) {
                    earliest = Some(c);
                }
            }
            Ok(None) => {}
            Err(e) => {
                eprintln!("tts-box: {e}");
                return 2;
            }
        }
    }
    let Some(c) = earliest else {
        if args.json {
            println!(r#"{{"found":false}}"#);
        } else {
            println!("tts-box bisect: predicate did not match any turn");
        }
        return 1;
    };
    let repro_cmd = format!(
        "tts-box repro --seq={} {} {}",
        c.seq,
        args.manifest.display(),
        args.db.display()
    );
    if args.json {
        let pre = c.pre_state.as_deref().unwrap_or("null");
        let post = c.post_state.as_deref().unwrap_or("null");
        println!(
            r#"{{"found":true,"seq":{},"process":{},"effectKind":{},"nonMonotonicFallback":{},"envelope":{},"preState":{pre},"postState":{post},"reproCommand":{}}}"#,
            c.seq,
            json_quote(&c.process),
            json_quote(&c.effect_kind),
            c.non_monotonic_fallback,
            c.envelope_json,
            json_quote(&repro_cmd)
        );
    } else {
        println!(
            "tts-box bisect: culprit seq={} process={} effect={}",
            c.seq, c.process, c.effect_kind
        );
        if let Some(pre) = &c.pre_state {
            println!("  preState:  {pre}");
        }
        if let Some(post) = &c.post_state {
            println!("  postState: {post}");
        }
        println!("  envelope:  {}", c.envelope_json);
        println!("  repro:     {repro_cmd}");
    }
    0
}
