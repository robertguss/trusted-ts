//! Phase 2.1 integration tests: hash-chained WAL tamper detection, Engine v22 `migrate` + Z3 proof + SARIF `TTS006`, and atomic recovery migration.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use rusqlite::Connection;

const TTS: &str = env!("CARGO_BIN_EXE_tts");
const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "tts-p2-mig-{tag}-{}-{}",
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

fn run(cmd: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(cmd).args(args).output().expect("spawn");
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
fn hash_chain_survives_compaction_and_catches_every_tamper_vector() {
    let tmp = TempDir::new("wal-chain");
    tmp.write(
        "counter.ts",
        r#"
type State = { count: number };
export const start: State = { count: 0 };
export function invariant(s: State): boolean { return s.count >= 0; }
export function handle(state: State, msg: { from: "caller"; msg: number }): [State, { reply: number }] {
  const next = state.count + msg.msg;
  return [{ count: next }, { reply: next }];
}
"#,
    );
    let manifest = tmp.write(
        "manifest.json",
        r#"{
  "processes": [{ "name": "counter", "program": "counter.ts" }],
  "boxes": [],
  "limits": { "snapshotEvery": 2 }
}"#,
    );
    let db = tmp.0.join("state.db");
    let db_flag = format!("--db={}", db.display());
    let mf = manifest.to_str().unwrap();
    let db_s = db.to_str().unwrap();

    let replies = run_lines(
        TTS_BOX,
        &["host", &db_flag, mf],
        &[
            r#"{"id":1,"op":"send","to":"counter","msg":1}"#,
            r#"{"id":2,"op":"send","to":"counter","msg":2}"#,
            r#"{"id":3,"op":"send","to":"counter","msg":3}"#,
            r#"{"id":4,"op":"send","to":"counter","msg":4}"#,
            r#"{"id":5,"op":"send","to":"counter","msg":5}"#,
        ],
    );
    assert_eq!(replies.last().unwrap(), r#"{"id":5,"reply":15}"#);

    let (c_pre, out_pre, err_pre) = run(TTS_BOX, &["wal", "verify", "--json", mf, db_s]);
    assert_eq!(c_pre, 0, "{out_pre} {err_pre}");
    assert!(out_pre.contains(r#""ok":true"#), "{out_pre}");
    assert!(out_pre.contains(r#""chain":"verified""#), "{out_pre}");

    let (c_cmp, out_cmp, err_cmp) =
        run(TTS_BOX, &["wal", "compact", "--keep-snapshots=1", mf, db_s]);
    assert_eq!(c_cmp, 0, "{out_cmp} {err_cmp}");

    let more = run_lines(
        TTS_BOX,
        &["host", &db_flag, mf],
        &[
            r#"{"id":6,"op":"send","to":"counter","msg":10}"#,
            r#"{"id":7,"op":"send","to":"counter","msg":20}"#,
            r#"{"id":8,"op":"send","to":"counter","msg":30}"#,
        ],
    );
    assert_eq!(more.last().unwrap(), r#"{"id":8,"reply":75}"#);

    let (c_post, out_post, err_post) = run(TTS_BOX, &["wal", "verify", "--json", mf, db_s]);
    assert_eq!(c_post, 0, "{out_post} {err_post}");
    assert!(out_post.contains(r#""ok":true"#), "{out_post}");
    assert!(out_post.contains(r#""chain":"verified""#), "{out_post}");

    let copy_db = |name: &str| -> PathBuf {
        let dst = tmp.0.join(name);
        let (rc, _, err) = run(TTS_BOX, &["wal", "backup", db_s, dst.to_str().unwrap()]);
        assert_eq!(rc, 0, "backup {name}: {err}");
        dst
    };

    // 1. Mutate 1 byte of effect_json
    let d1 = copy_db("tamper_edit.db");
    {
        let conn = Connection::open(&d1).unwrap();
        conn.execute(
            "UPDATE wal_turns SET effect_json = '999' WHERE seq = (SELECT MIN(seq) FROM wal_turns)",
            [],
        )
        .unwrap();
    }
    let (rc, out, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", mf, d1.to_str().unwrap()],
    );
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains(r#""chain":"broken""#), "{out}");
    assert!(out.contains("row_hash mismatch"), "{out}");

    // 2. Delete mid-chain row
    let d2 = copy_db("tamper_mid.db");
    {
        let conn = Connection::open(&d2).unwrap();
        conn.execute(
            "DELETE FROM wal_turns WHERE seq = (SELECT seq FROM wal_turns ORDER BY seq ASC LIMIT 1 OFFSET 1)",
            [],
        )
        .unwrap();
    }
    let (rc, out, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", mf, d2.to_str().unwrap()],
    );
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains(r#""chain":"broken""#), "{out}");
    assert!(out.contains("prev_hash mismatch"), "{out}");

    // 3. Tail truncation: delete the latest row
    let d3 = copy_db("tamper_tail.db");
    {
        let conn = Connection::open(&d3).unwrap();
        conn.execute(
            "DELETE FROM wal_turns WHERE seq = (SELECT MAX(seq) FROM wal_turns)",
            [],
        )
        .unwrap();
    }
    let (rc, out, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", mf, d3.to_str().unwrap()],
    );
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains(r#""chain":"broken""#), "{out}");
    assert!(out.contains("tail truncation"), "{out}");

    // 4. Forged snapshot turn_hash
    let d4 = copy_db("tamper_snap.db");
    {
        let conn = Connection::open(&d4).unwrap();
        conn.execute(
            "UPDATE wal_snapshots SET turn_hash = 'deadbeef' WHERE snap_seq = (SELECT MIN(snap_seq) FROM wal_snapshots)",
            [],
        )
        .unwrap();
    }
    let (rc, out, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", mf, d4.to_str().unwrap()],
    );
    assert_eq!(rc, 1, "{out}");
    assert!(out.contains(r#""chain":"broken""#), "{out}");
}

#[test]
fn z3_proves_valid_migrate_falsifies_buggy_migrate_and_emits_sarif_tts006() {
    let tmp = TempDir::new("prove-mig");
    let good = tmp.write(
        "good_mig.ts",
        r#"
type PrevState = { balance: number };
type State = { balance: number; version: number };
export const start: State = { balance: 0, version: 2 };
export function invariant(s: State): boolean {
  return s.balance >= 0 && s.version === 2;
}
export function prevInvariant(old: PrevState): boolean {
  return old.balance >= 0;
}
export function migrate(old: PrevState): State {
  return { balance: old.balance, version: 2 };
}
export function handle(state: State, msg: { add: number }): [State, number] {
  const next = msg.add >= 0 ? state.balance + msg.add : state.balance;
  return [{ balance: next, version: 2 }, next];
}
"#,
    );
    let sarif_good = tmp.0.join("good.sarif");
    let cert_good = tmp.0.join("good.md");
    let cache_dir = tmp.0.join("cache");
    let (rc, out, err) = run(
        TTS,
        &[
            "prove",
            "--json",
            &format!("--sarif={}", sarif_good.display()),
            &format!("--cert={}", cert_good.display()),
            &format!("--cache={}", cache_dir.display()),
            good.to_str().unwrap(),
        ],
    );
    assert_eq!(rc, 0, "prove good failed:\nout={out}\nerr={err}");
    assert!(out.contains(r#""ok":true"#), "{out}");
    assert!(out.contains("migrate_no_panic"), "{out}");
    assert!(out.contains("migrate_preserves_invariant"), "{out}");
    let cert_txt = fs::read_to_string(&cert_good).unwrap();
    assert!(
        cert_txt.contains("migrate_preserves_invariant"),
        "{cert_txt}"
    );
    let sarif_txt = fs::read_to_string(&sarif_good).unwrap();
    assert!(sarif_txt.contains("TTS006"), "{sarif_txt}");
    assert!(sarif_txt.contains(r#""results":[]"#), "{sarif_txt}");

    // Warm cache hit
    let (rc_warm, out_warm, err_warm) = run(
        TTS,
        &[
            "prove",
            "--json",
            &format!("--cache={}", cache_dir.display()),
            good.to_str().unwrap(),
        ],
    );
    assert_eq!(rc_warm, 0, "{out_warm} {err_warm}");
    assert!(out_warm.contains(r#""cached":1"#), "{out_warm}");

    // Buggy migrate violating invariant(migrate(old)) -> FALSIFIED + VM confirm + TTS006
    let bad_inv = tmp.write(
        "bad_inv_mig.ts",
        r#"
type PrevState = { balance: number };
type State = { balance: number; version: number };
export const start: State = { balance: 0, version: 2 };
export function invariant(s: State): boolean {
  return s.balance >= 0 && s.version === 2;
}
export function prevInvariant(old: PrevState): boolean {
  return old.balance >= 0;
}
export function migrate(old: PrevState): State {
  return { balance: old.balance - 10, version: 2 };
}
export function handle(state: State, msg: number): [State, number] {
  return [state, msg];
}
"#,
    );
    let sarif_bad = tmp.0.join("bad.sarif");
    let (rc_bad, out_bad, err_bad) = run(
        TTS,
        &[
            "prove",
            &format!("--sarif={}", sarif_bad.display()),
            bad_inv.to_str().unwrap(),
        ],
    );
    assert_eq!(
        rc_bad, 1,
        "expected falsified:\nout={out_bad}\nerr={err_bad}"
    );
    assert!(
        err_bad.contains("FALSIFIED obligation migrate_preserves_invariant"),
        "{err_bad}"
    );
    assert!(err_bad.contains("invariant_violated"), "{err_bad}");
    let bad_sarif_txt = fs::read_to_string(&sarif_bad).unwrap();
    assert!(
        bad_sarif_txt.contains(r#""ruleId":"TTS006""#),
        "{bad_sarif_txt}"
    );

    // Buggy migrate throwing -> FALSIFIED on migrate_no_panic + VM confirm migrate_failed
    let bad_throw = tmp.write(
        "bad_throw_mig.ts",
        r#"
type PrevState = { balance: number };
type State = { balance: number; version: number };
export const start: State = { balance: 0, version: 2 };
export function migrate(old: PrevState): State {
  if (old.balance === 42) throw "boom";
  return { balance: old.balance, version: 2 };
}
export function handle(state: State, msg: number): [State, number] {
  return [state, msg];
}
"#,
    );
    let (rc_th, _, err_th) = run(TTS, &["prove", bad_throw.to_str().unwrap()]);
    assert_eq!(rc_th, 1, "{err_th}");
    assert!(
        err_th.contains("FALSIFIED obligation migrate_no_panic"),
        "{err_th}"
    );
    assert!(err_th.contains("migrate_failed"), "{err_th}");

    // Compile-time refusals
    let orphan_prev = tmp.write(
        "orphan_prev.ts",
        r#"
type State = { n: number };
export const start: State = { n: 0 };
export function prevInvariant(old: State): boolean { return old.n >= 0; }
export function handle(s: State, m: number): [State, number] { return [s, m]; }
"#,
    );
    let (rc_ref, _, err_ref) = run(TTS, &["check", orphan_prev.to_str().unwrap()]);
    assert_eq!(rc_ref, 1, "{err_ref}");
    assert!(
        err_ref.contains("prevInvariant requires export function migrate"),
        "{err_ref}"
    );
}

#[test]
fn migrate_cannot_launder_labels_or_hide_a_diverging_invariant() {
    let tmp = TempDir::new("prove-mig-sound");
    let labelled = |state_field: &str| {
        format!(
            r#"
type PciBrand = {{ readonly __label?: "pci" }};
type Card = string & PciBrand;
type PrevState = {{ card: Card }};
type State = {{ note: {state_field} }};
export const start: State = {{ note: "" }};
export function migrate(old: PrevState): State {{
  return {{ note: old.card }};
}}
export function handle(state: State, msg: {{ kind: "get" }}): [State, number] {{
  return [state, 0];
}}
"#
        )
    };
    let launder = tmp.write("launder.ts", &labelled("string"));
    let (rc, _, err) = run(TTS, &["prove", launder.to_str().unwrap()]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains(r#"label "pci" reaches unapproved crossing sink state.note"#),
        "{err}"
    );
    let keeps = tmp.write("keeps.ts", &labelled("Card"));
    let (rc, out, err) = run(TTS, &["prove", keeps.to_str().unwrap()]);
    assert_eq!(rc, 0, "{out}{err}");

    let diverges = tmp.write(
        "diverges.ts",
        r#"
type PrevState = { n: number };
type State = { n: number; ok: boolean };
export const start: State = { n: 0, ok: true };
export function invariant(s: State): boolean {
  let i = 0;
  while (!s.ok) {
    i = i + 1;
  }
  return true;
}
export function migrate(old: PrevState): State {
  return { n: old.n, ok: false };
}
export function handle(state: State, msg: { kind: "get" }): [State, number] {
  return [state, 0];
}
"#,
    );
    let (rc, _, err) = run(TTS, &["prove", diverges.to_str().unwrap()]);
    assert_eq!(rc, 1, "{err}");
    assert!(
        err.contains("UNPROVED obligation migrate_preserves_invariant"),
        "{err}"
    );
}

#[test]
fn atomic_snapshot_migration_on_recovery_and_node_driver_parity() {
    let tmp = TempDir::new("rec-mig");
    let v2_parity = tmp.write(
        "parity_v2.ts",
        r#"
type PrevState = { balance: number };
type State = { balance: number; version: number };
export const start: State = { balance: 0, version: 2 };
export function invariant(s: State): boolean { return s.balance >= 0 && s.version === 2; }
export function migrate(old: PrevState): State {
  if (old.balance === -999) throw "boom";
  return { balance: old.balance, version: 2 };
}
export function handle(state: State, msg: number): [State, number] {
  return [{ balance: state.balance + msg, version: 2 }, state.balance + msg];
}
"#,
    );
    let script = [
        r#"{"id":1,"op":"spawn","kind":"parity_v2","name":"a","state":{"balance":"bad"},"migrate":true}"#,
        r#"{"id":2,"op":"spawn","kind":"parity_v2","name":"a","state":{"balance":-1},"migrate":true}"#,
        r#"{"id":3,"op":"spawn","kind":"parity_v2","name":"a","state":{"balance":-999},"migrate":true}"#,
        r#"{"id":4,"op":"spawn","kind":"parity_v2","name":"a","state":{"balance":10},"migrate":true}"#,
        r#"{"id":5,"op":"snapshot","name":"a"}"#,
    ];
    let tts_rep = run_lines(TTS, &["run", v2_parity.to_str().unwrap()], &script);
    let node_rep = run_lines(
        "node",
        &["contract/node-driver.mjs", v2_parity.to_str().unwrap()],
        &script,
    );
    assert_eq!(tts_rep, node_rep);

    // End-to-end tts-box v1 -> v2 atomic recovery migration
    let v1_dir = tmp.0.join("v1");
    let v2_no_mig_dir = tmp.0.join("v2_nomig");
    let v2_dir = tmp.0.join("v2");
    fs::create_dir_all(&v1_dir).unwrap();
    fs::create_dir_all(&v2_no_mig_dir).unwrap();
    fs::create_dir_all(&v2_dir).unwrap();

    fs::write(
        v1_dir.join("ledger.ts"),
        r#"
type State = { balance: number };
export const start: State = { balance: 0 };
export function invariant(s: State): boolean { return s.balance >= 0; }
export function handle(s: State, msg: { from: "caller"; msg: number }): [State, { reply: number }] {
  const next = s.balance + msg.msg;
  return [{ balance: next }, { reply: next }];
}
"#,
    )
    .unwrap();
    let m_v1 = v1_dir.join("manifest.json");
    fs::write(
        &m_v1,
        r#"{"processes":[{"name":"ledger","program":"ledger.ts"}],"boxes":[],"limits":{"snapshotEvery":2}}"#,
    )
    .unwrap();

    let db = tmp.0.join("prod.db");
    let db_flag = format!("--db={}", db.display());
    let rep1 = run_lines(
        TTS_BOX,
        &["host", &db_flag, m_v1.to_str().unwrap()],
        &[
            r#"{"id":1,"op":"send","to":"ledger","msg":25}"#,
            r#"{"id":2,"op":"send","to":"ledger","msg":15}"#,
            r#"{"id":3,"op":"send","to":"ledger","msg":0}"#,
        ],
    );
    assert_eq!(rep1.last().unwrap(), r#"{"id":3,"reply":40}"#);

    // Upgrade to v2 WITHOUT migrate -> must fail closed (exit 2)
    fs::write(
        v2_no_mig_dir.join("ledger.ts"),
        r#"
type State = { balance: number; version: number };
export const start: State = { balance: 0, version: 2 };
export function invariant(s: State): boolean { return s.balance >= 0 && s.version === 2; }
export function handle(s: State, msg: { from: "caller"; msg: number }): [State, { reply: { balance: number; version: number } }] {
  const next = { balance: s.balance + msg.msg, version: 2 };
  return [next, { reply: next }];
}
"#,
    )
    .unwrap();
    let m_v2_nomig = v2_no_mig_dir.join("manifest.json");
    fs::write(
        &m_v2_nomig,
        r#"{"processes":[{"name":"ledger","program":"ledger.ts"}],"boxes":[],"limits":{"snapshotEvery":1}}"#,
    )
    .unwrap();
    let (rc_nomig, _, err_nomig) = run(TTS_BOX, &["host", &db_flag, m_v2_nomig.to_str().unwrap()]);
    assert_eq!(rc_nomig, 2, "{err_nomig}");
    assert!(err_nomig.contains("export function migrate"), "{err_nomig}");

    // Upgrade to v2 WITH Z3-proved migrate -> atomically migrates snapshot and persists schema_hash
    fs::write(
        v2_dir.join("ledger.ts"),
        r#"
type PrevState = { balance: number };
type State = { balance: number; version: number };
export const start: State = { balance: 0, version: 2 };
export function invariant(s: State): boolean { return s.balance >= 0 && s.version === 2; }
export function prevInvariant(old: PrevState): boolean { return old.balance >= 0; }
export function migrate(old: PrevState): State { return { balance: old.balance, version: 2 }; }
export function handle(s: State, msg: { from: "caller"; msg: number }): [State, { reply: { balance: number; version: number } }] {
  const next = { balance: s.balance + msg.msg, version: 2 };
  return [next, { reply: next }];
}
"#,
    )
    .unwrap();
    let m_v2 = v2_dir.join("manifest.json");
    fs::write(
        &m_v2,
        r#"{"processes":[{"name":"ledger","program":"ledger.ts"}],"boxes":[],"limits":{"snapshotEvery":1}}"#,
    )
    .unwrap();

    let rep2 = run_lines(
        TTS_BOX,
        &["host", &db_flag, m_v2.to_str().unwrap()],
        &[r#"{"id":3,"op":"send","to":"ledger","msg":2}"#],
    );
    assert_eq!(rep2[0], r#"{"id":3,"reply":{"balance":42,"version":2}}"#);

    // Verify migration audit key recorded in wal_meta and second restart works directly without re-migrating
    let conn = Connection::open(&db).unwrap();
    let mig_count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM wal_meta WHERE k = 'migrated:ledger:2' AND v LIKE '%@3'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        mig_count, 1,
        "expected the migration of snapshot 2 with turn 3 as the last earlier turn"
    );
    drop(conn);

    let rep3 = run_lines(
        TTS_BOX,
        &["host", &db_flag, m_v2.to_str().unwrap()],
        &[r#"{"id":4,"op":"send","to":"ledger","msg":8}"#],
    );
    assert_eq!(rep3[0], r#"{"id":4,"reply":{"balance":50,"version":2}}"#);

    let db_s = db.to_str().unwrap();
    let (rc_ok, out_ok, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", m_v2.to_str().unwrap(), db_s],
    );
    assert_eq!(rc_ok, 0, "{out_ok}");
    assert!(out_ok.contains(r#""ok":true"#), "{out_ok}");
    assert!(out_ok.contains(r#""chain":"verified""#), "{out_ok}");

    let drift_dir = tmp.0.join("v2_drift");
    fs::create_dir_all(&drift_dir).unwrap();
    let drifted = fs::read_to_string(v2_dir.join("ledger.ts"))
        .unwrap()
        .replace("s.balance + msg.msg,", "s.balance + msg.msg + 1,");
    fs::write(drift_dir.join("ledger.ts"), drifted).unwrap();
    let m_drift = drift_dir.join("manifest.json");
    fs::copy(&m_v2, &m_drift).unwrap();
    let (rc_drift, out_drift, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", m_drift.to_str().unwrap(), db_s],
    );
    assert_eq!(rc_drift, 1, "{out_drift}");
    assert!(out_drift.contains(r#""chain":"verified""#), "{out_drift}");
    assert!(out_drift.contains("turn seq 4 on"), "{out_drift}");
    for earlier in ["turn seq 1 on", "turn seq 2 on", "turn seq 3 on"] {
        assert!(!out_drift.contains(earlier), "{out_drift}");
    }

    let conn = Connection::open(&db).unwrap();
    conn.execute(
        "UPDATE wal_turns SET envelope_json = '{\"from\":\"caller\",\"msg\":26}' WHERE seq = 1",
        [],
    )
    .unwrap();
    drop(conn);
    let (rc_edit, out_edit, _) = run(
        TTS_BOX,
        &["wal", "verify", "--json", m_v2.to_str().unwrap(), db_s],
    );
    assert_eq!(rc_edit, 1, "{out_edit}");
    assert!(out_edit.contains(r#""chain":"broken""#), "{out_edit}");
}
