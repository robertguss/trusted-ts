//! Declarative WAL history bisection (`tts-box bisect`).

use std::ffi::OsString;
use std::path::PathBuf;

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use crate::wal_read::{HeadlessHost, TurnRow, WalReader, json_eq, json_quote};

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

fn state_at_turn(
    host: &mut HeadlessHost,
    wal: &WalReader,
    target: &TurnRow,
) -> Result<(Option<String>, Option<String>), String> {
    let pre = host.rewind(wal, target)?;
    let reply = host.replay_turn(target)?;
    let ended = parse_json(&reply)?.get("error").and_then(JsonVal::as_str) == Some("ended");
    let post = if ended || target.effect_kind == "stop" {
        None
    } else {
        host.snapshot(&target.process)?
    };
    host.stop(&target.process);
    Ok((Some(pre), post))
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
    wal: &WalReader,
    from_seq: u64,
    to_seq: u64,
    pred: &Predicate,
) -> Result<Option<Culprit>, String> {
    if let Predicate::StatePath(segs, op, target) = pred
        && let Some(last) = wal.last_turn_before(proc_name, to_seq)?
        && last.seq >= from_seq
    {
        let (_, end_state) = state_at_turn(host, wal, &last)?;
        if eval_state_pred(end_state.as_deref(), segs, *op, target) {
            let mut lo = from_seq;
            let mut found = last;
            while lo < found.seq {
                let mid = lo + (found.seq - lo) / 2;
                let Some(turn) = wal
                    .last_turn_before(proc_name, mid)?
                    .filter(|turn| turn.seq >= lo)
                else {
                    lo = mid + 1;
                    continue;
                };
                let (_, state) = state_at_turn(host, wal, &turn)?;
                if eval_state_pred(state.as_deref(), segs, *op, target) {
                    found = turn;
                } else {
                    lo = mid + 1;
                }
            }
            let (pre_state, post_state) = state_at_turn(host, wal, &found)?;
            return Ok(Some(Culprit {
                seq: found.seq,
                process: found.process,
                envelope_json: found.envelope_json,
                effect_kind: found.effect_kind,
                pre_state,
                post_state,
                non_monotonic_fallback: false,
            }));
        }
    }

    let base_snap = wal.latest_snapshot_before(proc_name, from_seq)?;
    let snap_seq = base_snap.as_ref().map_or(0, |s| s.snap_seq);
    let mut alive = false;
    if let Some(s) = &base_snap {
        host.spawn_from_snap(&s.kind, proc_name, s.cap, Some(s))?;
        alive = true;
    }
    let mut culprit = None;
    wal.for_each_turn_chunk(Some(proc_name), snap_seq + 1, Some(to_seq), 1024, |turns| {
        for t in turns {
            if !alive {
                host.spawn_from_snap(&t.kind, proc_name, t.cap, None)?;
                alive = true;
            }
            let resp = host.replay_turn(t)?;
            let parsed = parse_json(&resp).map_err(|e| format!("bad reply: {e}"))?;
            let ended = parsed.get("error").and_then(JsonVal::as_str) == Some("ended");
            let inv_fail =
                parsed.get("error").and_then(JsonVal::as_str) == Some("invariant_violated");
            if ended || t.effect_kind == "stop" {
                host.stop(proc_name);
                alive = false;
            }
            if t.seq < from_seq {
                continue;
            }
            let post = if alive && matches!(pred, Predicate::StatePath(..)) {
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
                culprit = Some(t.clone());
                return Ok(false);
            }
        }
        Ok(true)
    })?;
    if alive {
        host.stop(proc_name);
    }
    culprit
        .map(|t| {
            let (pre_state, post_state) = state_at_turn(host, wal, &t)?;
            Ok(Culprit {
                seq: t.seq,
                process: t.process,
                envelope_json: t.envelope_json,
                effect_kind: t.effect_kind,
                pre_state,
                post_state,
                non_monotonic_fallback: matches!(pred, Predicate::StatePath(..)),
            })
        })
        .transpose()
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let args = match parse_args(arguments) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("tts-box: {msg}");
            return 2;
        }
    };
    let wal = match WalReader::open_fast_readonly(&args.db) {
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
    let actors = match wal.actor_summaries() {
        Ok(actors) => actors,
        Err(e) => {
            eprintln!("tts-box: {e}");
            return 2;
        }
    };
    let mut earliest: Option<Culprit> = None;
    for actor in actors {
        if args
            .process
            .as_ref()
            .is_some_and(|name| name != &actor.process)
        {
            continue;
        }
        let to_seq = actor
            .last_seq
            .min(args.to_seq.unwrap_or(u64::MAX))
            .min(earliest.as_ref().map_or(u64::MAX, |hit| hit.seq - 1));
        if to_seq < args.from_seq || to_seq < actor.first_seq {
            continue;
        }
        match find_culprit_for_process(
            &mut host,
            &actor.process,
            &wal,
            args.from_seq,
            to_seq,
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
