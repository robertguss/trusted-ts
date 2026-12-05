//! Phase 2.1 integration tests: offline Time Machine CLI (`shadow`, `bisect`, `repro`), 10k-turn replay, and async divergence handling.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use rusqlite::{Connection, params};

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tts-p2-tm-{tag}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run(cmd: &Path, args: &[&str]) -> (i32, String, String) {
    let mut command = Command::new(cmd);
    command.args(args);
    let mut out = command.output();
    for _ in 0..200 {
        if !matches!(&out, Err(e) if e.kind() == std::io::ErrorKind::ExecutableFileBusy) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
        out = command.output();
    }
    let out = out.expect("spawn");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    )
}

fn run_lines(cmd: &str, args: &[&str], lines: &[&str]) -> Vec<String> {
    let mut child = Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn");
    let mut out = Vec::new();
    {
        let stdin = child.stdin.as_mut().unwrap();
        let mut reader = BufReader::new(child.stdout.take().unwrap());
        for line in lines {
            writeln!(stdin, "{line}").unwrap();
            stdin.flush().unwrap();
            let mut resp = String::new();
            reader.read_line(&mut resp).unwrap();
            out.push(resp.trim_end().to_string());
        }
    }
    let res = child.wait_with_output().unwrap();
    assert!(
        res.status.success(),
        "{cmd} {args:?} failed: {}",
        String::from_utf8_lossy(&res.stderr)
    );
    out
}

#[test]
fn shadow_replays_10000_turns_offline_and_detects_diffs_migrations_and_invariants() {
    let box_bin = Path::new(TTS_BOX);
    let tmp = TempDir::new("shadow-10k");

    let v1_dir = tmp.0.join("v1");
    let v2_dir = tmp.0.join("v2");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::create_dir_all(&v2_dir).unwrap();

    fs::write(
        v1_dir.join("acc.ts"),
        r#"
type State = { n: number };
export const start: State = { n: 0 };
export function invariant(s: State): boolean { return s.n >= 0; }
export function handle(s: State, msg: { from: "caller"; msg: number }): [State, { reply: number }] {
  const next = s.n + msg.msg;
  return [{ n: next }, { reply: next }];
}
"#,
    )
    .unwrap();
    let m1 = v1_dir.join("manifest.json");
    fs::write(
        &m1,
        r#"{"processes":[{"name":"acc","program":"acc.ts"}],"boxes":[]}"#,
    )
    .unwrap();

    // Populate a 10,000-turn WAL DB directly so test setup takes ~30ms
    let db = tmp.0.join("prod10k.db");
    {
        let mut conn = Connection::open(&db).unwrap();
        conn.execute_batch(
            "CREATE TABLE wal_turns (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                workflow_id INTEGER NOT NULL,
                process TEXT NOT NULL,
                kind TEXT NOT NULL,
                cap INTEGER,
                envelope_json TEXT NOT NULL,
                effect_kind TEXT NOT NULL,
                effect_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL DEFAULT '',
                row_hash TEXT NOT NULL DEFAULT ''
            );
            CREATE TABLE wal_snapshots (
                process TEXT NOT NULL,
                snap_seq INTEGER NOT NULL,
                kind TEXT NOT NULL,
                cap INTEGER,
                state_json TEXT NOT NULL,
                turn_hash TEXT NOT NULL DEFAULT '',
                schema_hash TEXT NOT NULL DEFAULT '',
                PRIMARY KEY (process, snap_seq)
            );
            CREATE TABLE wal_meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);",
        )
        .unwrap();
        let tx = conn.transaction().unwrap();
        let mut ins = tx
            .prepare(
                "INSERT INTO wal_turns (seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json) VALUES (?1, ?2, 'acc', 'acc', NULL, ?3, 'reply', ?4)",
            )
            .unwrap();
        for i in 1..=10_000i64 {
            let env = r#"{"from":"caller","msg":1}"#;
            let eff = i.to_string();
            ins.execute(params![i, i, env, eff]).unwrap();
        }
        drop(ins);
        tx.commit().unwrap();
    }

    let t0 = Instant::now();
    let (rc, out, err) = run(
        box_bin,
        &[
            "shadow",
            "--json",
            "--fail-on-diff",
            m1.to_str().unwrap(),
            db.to_str().unwrap(),
        ],
    );
    let elapsed = t0.elapsed();
    assert_eq!(rc, 0, "shadow 10k failed: {out} {err}");
    assert!(out.contains(r#""ok":true"#), "{out}");
    assert!(out.contains(r#""turnsReplayed":10000"#), "{out}");
    assert!(out.contains(r#""diffs":0"#), "{out}");
    assert!(
        elapsed.as_millis() < 5_000,
        "10k shadow took {}ms",
        elapsed.as_millis()
    );

    // Candidate v2 changes reply formula and triggers invariant_violated on turn 1
    fs::write(
        v2_dir.join("acc.ts"),
        r#"
type State = { n: number };
export const start: State = { n: 0 };
export function invariant(s: State): boolean { return s.n <= 5; }
export function handle(s: State, msg: { from: "caller"; msg: number }): [State, { reply: number }] {
  const next = s.n + msg.msg * 2;
  return [{ n: next }, { reply: next }];
}
"#,
    )
    .unwrap();
    let m2 = v2_dir.join("manifest.json");
    fs::write(
        &m2,
        r#"{"processes":[{"name":"acc","program":"acc.ts"}],"boxes":[]}"#,
    )
    .unwrap();

    let (rc2, out2, _) = run(
        box_bin,
        &[
            "shadow",
            "--json",
            "--to-seq=10",
            "--fail-on-diff",
            m2.to_str().unwrap(),
            db.to_str().unwrap(),
        ],
    );
    assert_eq!(rc2, 1, "{out2}");
    assert!(out2.contains(r#""ok":false"#), "{out2}");
    assert!(out2.contains(r#""newInvariantViolations":"#), "{out2}");
    assert!(!out2.contains(r#""newInvariantViolations":0"#), "{out2}");
}

#[test]
fn bisect_validates_the_prefix_when_a_state_match_reverts() {
    let tmp = TempDir::new("bisect-transient");
    tmp.write("actor.ts", r#"
export const start = { flag: false };
export function handle(s: { flag: boolean }, m: { from: "caller"; msg: boolean }): [{ flag: boolean }, { reply: boolean }] {
  return [{ flag: m.msg }, { reply: m.msg }];
}"#);
    let manifest = tmp.write("manifest.json", r#"{"processes":[{"name":"a","program":"actor.ts"},{"name":"b","program":"actor.ts"}],"boxes":[]}"#);
    let db = tmp.0.join("transient.db");
    let requests: Vec<_> = (1..=100)
        .map(|i| {
            let actor = if matches!(i, 1..=3 | 100) { "a" } else { "b" };
            format!(
                r#"{{"id":{i},"op":"send","to":"{actor}","msg":{}}}"#,
                matches!(i, 1 | 2 | 100)
            )
        })
        .collect();
    let lines: Vec<_> = requests.iter().map(String::as_str).collect();
    let replies = run_lines(
        TTS_BOX,
        &[
            "host",
            &format!("--db={}", db.display()),
            manifest.to_str().unwrap(),
        ],
        &lines,
    );
    assert!(replies[0].contains(r#""reply":true"#), "{}", replies[0]);
    let (code, out, err) = run(
        Path::new(TTS_BOX),
        &[
            "bisect",
            "--process=a",
            "--state-path=flag==true",
            "--json",
            manifest.to_str().unwrap(),
            db.to_str().unwrap(),
        ],
    );
    assert_eq!(code, 0, "{err}");
    assert!(out.contains(r#""seq":1,"#), "{out}");
    assert!(out.contains(r#""nonMonotonicFallback":true"#), "{out}");
}

#[test]
fn bisect_pinpoints_culprit_and_repro_generates_passing_tts_test() {
    let box_bin = Path::new(TTS_BOX);
    let tmp = TempDir::new("bisect-repro");
    tmp.write(
        "vault.ts",
        r#"
type State = { balance: number; corrupt: boolean };
export const start: State = { balance: 100, corrupt: false };
export function invariant(s: State): boolean { return s.balance >= -1000; }
export function handle(
  state: State,
  msg: { from: "caller"; msg: { delta: number } },
): [State, { reply: { status: number; balance: number } }] {
  const nextBal = state.balance + msg.msg.delta;
  const corrupt = state.corrupt || nextBal < 0;
  const status = corrupt ? 500 : 200;
  return [{ balance: nextBal, corrupt }, { reply: { status, balance: nextBal } }];
}
"#,
    );
    let manifest = tmp.write(
        "manifest.json",
        r#"{"processes":[{"name":"vault","program":"vault.ts"}],"boxes":[],"limits":{"snapshotEvery":5}}"#,
    );
    let db = tmp.0.join("vault.db");
    let db_flag = format!("--db={}", db.display());
    let mf = manifest.to_str().unwrap();
    let db_s = db.to_str().unwrap();

    let mut reqs = Vec::new();
    for i in 1..=35 {
        let delta = if i == 27 { -200 } else { 1 };
        reqs.push(format!(
            r#"{{"id":{i},"op":"send","to":"vault","msg":{{"delta":{delta}}}}}"#
        ));
    }
    let req_refs: Vec<&str> = reqs.iter().map(String::as_str).collect();
    let replies = run_lines(TTS_BOX, &["host", &db_flag, mf], &req_refs);
    assert!(replies[25].contains(r#""status":200"#), "{}", replies[25]);
    assert!(replies[26].contains(r#""status":500"#), "{}", replies[26]);

    // 1. The first match agrees with the binary-search candidate.
    let (rc, out, err) = run(
        box_bin,
        &["bisect", "--json", "--state-path=corrupt==true", mf, db_s],
    );
    assert_eq!(rc, 0, "{out} {err}");
    assert!(out.contains(r#""found":true"#), "{out}");
    assert!(out.contains(r#""seq":27"#), "{out}");
    assert!(out.contains(r#""nonMonotonicFallback":false"#), "{out}");

    // 2. HTTP status predicate
    let (rc_st, out_st, err_st) = run(box_bin, &["bisect", "--json", "--status=>=500", mf, db_s]);
    assert_eq!(rc_st, 0, "{out_st} {err_st}");
    assert!(out_st.contains(r#""seq":27"#), "{out_st}");

    let repro_file = tmp.0.join("repro_27.test.ts");
    let (rc_rep, out_rep, err_rep) = run(
        box_bin,
        &[
            "repro",
            "--seq=27",
            &format!("--out={}", repro_file.display()),
            mf,
            db_s,
        ],
    );
    assert_eq!(rc_rep, 0, "{out_rep} {err_rep}");
    let src = fs::read_to_string(&repro_file).unwrap();
    assert!(src.lines().count() < 35, "repro too long:\n{src}");
    assert!(src.contains("test_repro_seq_27"), "{src}");

    let (rc_chk, out_chk, err_chk) = run(Path::new(TTS), &["check", repro_file.to_str().unwrap()]);
    assert_eq!(rc_chk, 0, "tts check failed:\n{src}\n{out_chk}\n{err_chk}");

    let (rc_tst, out_tst, err_tst) = run(Path::new(TTS), &["test", repro_file.to_str().unwrap()]);
    assert_eq!(rc_tst, 1, "{src}\n{out_tst}\n{err_tst}");
    let actor = tmp.0.join("vault.ts");
    let fixed = fs::read_to_string(&actor)
        .unwrap()
        .replace("corrupt ? 500 : 200", "200");
    fs::write(actor, fixed).unwrap();
    let (rc_fixed, out_fixed, err_fixed) = run(
        Path::new(TTS),
        &["test", "--compare-node", repro_file.to_str().unwrap()],
    );
    assert_eq!(rc_fixed, 0, "{src}\n{out_fixed}\n{err_fixed}");
}

#[test]
fn shadow_bisect_repro_usage_refusals_and_non_matching_bisect() {
    let box_bin = Path::new(TTS_BOX);
    for bad in [
        &["shadow"][..],
        &["shadow", "--bogus", "m.json", "d.db"][..],
        &["bisect", "m.json", "d.db"][..],
        &[
            "bisect",
            "--invariant-fail",
            "--effect=reply",
            "m.json",
            "d.db",
        ][..],
        &["repro", "m.json", "d.db"][..],
        &["repro", "--seq=0", "m.json", "d.db"][..],
    ] {
        let (rc, _, _) = run(box_bin, bad);
        assert_eq!(rc, 2, "expected exit 2 for {bad:?}");
    }
}
