//! Read-write SQLite WAL store, crash-recovery planner, and offline/online compaction (`contract/boxes.md` §6.9, §8.2–§8.3).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};

use crate::chain::{
    GENESIS_HASH, compute_turn_hash, ensure_v26_columns, has_column, load_last_hashes,
    load_next_seq, write_compaction_anchor,
};
use crate::counters::KvCounters;
use crate::group::{
    KvCodec, KvRequest, PendingKvOp, PendingKvOutcome, PendingWalTurn, PlainKv,
    apply_mutations_sql, clear_kv_tail, ensure_v29_kv_columns, kv_get_in, kv_now_ms, query_sql,
    save_kv_tail,
};
use crate::json_scan::parse_schedule_envelope;
use crate::workflows::{PendingWorkflow, TurnRow, Workflows};

#[derive(Clone, Debug)]
pub struct SnapshotRow {
    pub process: String,
    pub snap_seq: u64,
    pub kind: String,
    pub cap: Option<u64>,
    pub state_json: String,
    pub turn_hash: String,
    pub schema_hash: String,
    pub cps_state_json: Option<String>,
}

pub struct RecoveryPlan {
    pub snapshots: HashMap<String, SnapshotRow>,
    pub replay_turns: Vec<TurnRow>,
    pub pending_workflows: Vec<PendingWorkflow>,
}

pub type ProcessPlan = (Option<SnapshotRow>, Vec<TurnRow>);

pub struct WalStats {
    pub kv_total_bytes: u64,
    pub wal_turns: u64,
    pub wal_snapshots: u64,
    pub wal_bytes: u64,
}

pub struct WalStore {
    path: PathBuf,
    conn: Connection,
    kv_counters: KvCounters,
    workflows: Workflows,
    counts: (u64, u64),
    turns_since_snap: HashMap<String, u64>,
    last_seq: HashMap<String, u64>,
    last_snap_seq: HashMap<String, u64>,
    last_hash: HashMap<String, String>,
    schedule_ticks: HashMap<String, u64>,
    unprunable: HashSet<String>,
    next_seq: u64,
    pub(crate) next_workflow: u64,
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS wal_turns (
    seq            INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id    INTEGER NOT NULL,
    process        TEXT NOT NULL,
    kind           TEXT NOT NULL,
    cap            INTEGER,
    envelope_json  TEXT NOT NULL,
    effect_kind    TEXT NOT NULL,
    effect_json    TEXT NOT NULL,
    prev_hash      TEXT NOT NULL DEFAULT '',
    row_hash       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_wal_turns_proc_seq ON wal_turns(process, seq);
CREATE INDEX IF NOT EXISTS idx_wal_turns_wf_seq ON wal_turns(workflow_id, seq);

CREATE TABLE IF NOT EXISTS wal_snapshots (
    process        TEXT NOT NULL,
    snap_seq       INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    cap            INTEGER,
    state_json     TEXT NOT NULL,
    turn_hash      TEXT NOT NULL DEFAULT '',
    schema_hash    TEXT NOT NULL DEFAULT '',
    cps_state_json TEXT,
    PRIMARY KEY (process, snap_seq)
);

CREATE TABLE IF NOT EXISTS wal_timers (
    process TEXT NOT NULL,
    wf_id INTEGER NOT NULL,
    tag TEXT NOT NULL,
    fire_at_ms INTEGER NOT NULL,
    seq INTEGER NOT NULL,
    PRIMARY KEY (process, wf_id, tag)
);

CREATE TABLE IF NOT EXISTS wal_meta (
    k              TEXT PRIMARY KEY,
    v              TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS wal_kv (
    store          TEXT NOT NULL,
    k              TEXT NOT NULL,
    v              TEXT NOT NULL,
    PRIMARY KEY (store, k)
);
";

impl WalStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        let err = path_err(path);
        let conn = Connection::open(path).map_err(&err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(&err)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(&err)?;
        conn.busy_timeout(Duration::from_secs(5)).map_err(&err)?;
        conn.execute_batch(SCHEMA).map_err(&err)?;
        ensure_v26_columns(&conn).map_err(&err)?;
        ensure_v29_kv_columns(&conn).map_err(&err)?;
        conn.execute_batch("BEGIN IMMEDIATE").map_err(&err)?;
        if !has_column(&conn, "wal_snapshots", "cps_state_json") {
            conn.execute_batch("ALTER TABLE wal_snapshots ADD COLUMN cps_state_json TEXT")
                .map_err(&err)?;
        }
        conn.execute_batch("COMMIT").map_err(&err)?;

        let max_wf: Option<i64> = conn
            .query_row("SELECT MAX(workflow_id) FROM wal_turns", [], |r| r.get(0))
            .map_err(&err)?;
        let stored_workflow = conn
            .query_row(
                "SELECT CAST(v AS INTEGER) FROM wal_meta WHERE k = 'last_workflow'",
                [],
                |r| r.get::<_, i64>(0),
            )
            .optional()
            .map_err(&err)?
            .unwrap_or_default();
        let next_workflow = 1 + stored_workflow.max(max_wf.unwrap_or_default()).max(0) as u64;
        let (turns, snapshots) = table_counts(&conn).map_err(&err)?;
        let next_seq = load_next_seq(&conn).map_err(&err)?;
        let last_hash = load_last_hashes(&conn).map_err(&err)?;
        let schedule_ticks = load_schedule_ticks(&conn, path)?;

        Ok(Self {
            path: path.to_path_buf(),
            kv_counters: KvCounters::load(&conn).map_err(&err)?,
            workflows: Workflows::read(&conn)?,
            counts: (turns as u64, snapshots as u64),
            conn,
            turns_since_snap: HashMap::new(),
            last_seq: HashMap::new(),
            last_snap_seq: HashMap::new(),
            last_hash,
            schedule_ticks,
            unprunable: HashSet::new(),
            next_seq,
            next_workflow,
        })
    }

    pub fn next_schedule_tick(&self, name: &str) -> u64 {
        self.schedule_ticks.get(name).copied().unwrap_or(0) + 1
    }

    pub(crate) fn stats(&self) -> WalStats {
        WalStats {
            kv_total_bytes: self.kv_total_bytes_cached(),
            wal_turns: self.counts.0,
            wal_snapshots: self.counts.1,
            wal_bytes: crate::json_scan::disk_bytes(&self.path),
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "keeps test and recovery calls concise without allocating a builder"
    )]
    pub fn record_turn(
        &mut self,
        workflow_id: u64,
        process: &str,
        kind: &str,
        cap: Option<u64>,
        envelope_json: &str,
        effect_kind: &str,
        effect_json: &str,
    ) -> Result<u64, String> {
        let turn = PendingWalTurn {
            workflow_id,
            process: process.to_string(),
            kind: kind.to_string(),
            cap,
            envelope_json: envelope_json.to_string(),
            effect_kind: effect_kind.to_string(),
            effect_json: effect_json.to_string(),
        };
        let out = self.commit_batch(&[(turn, None)])?;
        out.into_iter()
            .next()
            .map(|(seq, _)| seq)
            .ok_or_else(|| "single WAL turn batch returned no sequence".to_string())
    }

    pub fn commit_batch(
        &mut self,
        items: &[(PendingWalTurn, Option<PendingKvOp>)],
    ) -> Result<Vec<(u64, Option<PendingKvOutcome>)>, String> {
        self.commit_batch_with(items, &PlainKv)
    }

    pub fn commit_batch_with(
        &mut self,
        items: &[(PendingWalTurn, Option<PendingKvOp>)],
        codec: &impl KvCodec,
    ) -> Result<Vec<(u64, Option<PendingKvOutcome>)>, String> {
        if items.is_empty() {
            return Ok(Vec::new());
        }
        let err = |e: rusqlite::Error| format!("wal write failed: {e}");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let mut counters = self.kv_counters.batch();
        let mut staged_ticks: HashMap<String, u64> = HashMap::new();
        let mut staged_heads: HashMap<&str, String> = HashMap::new();
        let mut out = Vec::with_capacity(items.len());
        let mut seq = self.next_seq;
        let now_ms = kv_now_ms();
        counters.purge(&tx, now_ms).map_err(err)?;
        {
            let mut ins = tx
                .prepare_cached(
                    "INSERT INTO wal_turns (seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )
                .map_err(err)?;
            let mut meta = tx
                .prepare_cached("INSERT OR REPLACE INTO wal_meta (k, v) VALUES (?1, ?2)")
                .map_err(err)?;
            for (turn, kv_op) in items {
                let prev_hash = staged_heads
                    .get(turn.process.as_str())
                    .or_else(|| self.last_hash.get(&turn.process))
                    .map_or(GENESIS_HASH, String::as_str);
                let row_hash = compute_turn_hash(
                    prev_hash,
                    seq,
                    turn.workflow_id,
                    &turn.process,
                    &turn.kind,
                    turn.cap,
                    &turn.envelope_json,
                    &turn.effect_kind,
                    &turn.effect_json,
                );
                ins.execute(params![
                    seq as i64,
                    turn.workflow_id as i64,
                    turn.process,
                    turn.kind,
                    turn.cap.map(|c| c as i64),
                    turn.envelope_json,
                    turn.effect_kind,
                    turn.effect_json,
                    prev_hash,
                    row_hash
                ])
                .map_err(err)?;
                if let Some((sched_name, tick)) = parse_schedule_envelope(&turn.envelope_json) {
                    let next_max = staged_ticks
                        .get(&sched_name)
                        .copied()
                        .unwrap_or_else(|| {
                            self.schedule_ticks.get(&sched_name).copied().unwrap_or(0)
                        })
                        .max(tick);
                    meta.execute(params![
                        format!("schedule:{sched_name}"),
                        next_max.to_string()
                    ])
                    .map_err(err)?;
                    staged_ticks.insert(sched_name, next_max);
                }
                clear_kv_tail(&tx, turn.workflow_id)?;
                if matches!(turn.effect_kind.as_str(), "stop" | "ended") {
                    tx.prepare_cached("DELETE FROM wal_timers WHERE process = ?1")
                        .and_then(|mut s| s.execute([&turn.process]))
                        .map_err(err)?;
                } else if turn.envelope_json.starts_with(r#"{"from":"timer","#) {
                    tx.prepare_cached("DELETE FROM wal_timers WHERE process = ?1 AND wf_id = ?2")
                        .and_then(|mut s| s.execute(params![turn.process, turn.workflow_id as i64]))
                        .map_err(err)?;
                }
                let kv_out = kv_op
                    .as_ref()
                    .map(|op| match op {
                        PendingKvOp::Request(req) => req
                            .execute_sql(&tx, &mut counters, now_ms, codec)
                            .map(PendingKvOutcome::Answer),
                        PendingKvOp::Query(_) | PendingKvOp::Batch(_) => {
                            Err("invalid KV op in actor turn commit".into())
                        }
                    })
                    .transpose()?;
                if let Some(PendingKvOutcome::Answer(answer)) = &kv_out {
                    save_kv_tail(&tx, turn.workflow_id, seq, answer)?;
                }
                out.push((seq, kv_out));
                staged_heads.insert(&turn.process, row_hash);
                seq += 1;
            }
            for (process, head) in &staged_heads {
                meta.execute(params![format!("chain_head:{process}"), head])
                    .map_err(err)?;
            }
            meta.execute(params!["last_seq", (seq - 1).to_string()])
                .map_err(err)?;
            if let Some(workflow) = items.iter().map(|(turn, _)| turn.workflow_id).max() {
                tx.prepare_cached(
                    "INSERT INTO wal_meta (k, v) VALUES ('last_workflow', ?1)
                    ON CONFLICT(k) DO UPDATE SET v = max(CAST(v AS INTEGER), ?1)",
                )
                .and_then(|mut s| s.execute([workflow as i64]))
                .map_err(err)?;
            }
        }
        tx.commit().map_err(err)?;
        counters.commit();
        self.next_seq = seq;
        self.counts.0 += items.len() as u64;
        for (process, head) in staged_heads {
            self.last_hash.insert(process.to_string(), head);
        }
        for (name, tick) in staged_ticks {
            self.schedule_ticks.insert(name, tick);
        }
        for ((turn, _), (seq, _)) in items.iter().zip(&out) {
            self.workflows.track(
                turn.workflow_id,
                *seq,
                &turn.process,
                &turn.envelope_json,
                &turn.effect_kind,
                &turn.effect_json,
            );
            self.last_seq.insert(turn.process.clone(), *seq);
            *self
                .turns_since_snap
                .entry(turn.process.clone())
                .or_insert(0) += 1;
        }
        Ok(out)
    }

    #[cfg(test)]
    pub(crate) fn should_snapshot(&self, process: &str, snapshot_every: u64) -> bool {
        self.turns_since_snap.get(process).copied().unwrap_or(0) >= snapshot_every
    }

    fn unensured_seq(&self, process: &str) -> Option<u64> {
        let &seq = self.last_seq.get(process)?;
        let snap = self.last_snap_seq.get(process).copied().unwrap_or(0);
        (seq > snap).then_some(seq)
    }

    pub(crate) fn mark_unprunable(&mut self, process: &str) {
        self.unprunable.insert(process.to_string());
    }

    pub fn save_snapshot_with_schema(
        &mut self,
        process: &str,
        snap_seq: u64,
        kind: &str,
        cap: Option<u64>,
        state_json: &str,
        schema_hash: &str,
    ) -> Result<(), String> {
        self.save_checkpoint(
            &SnapshotRow {
                process: process.into(),
                snap_seq,
                kind: kind.into(),
                cap,
                state_json: state_json.into(),
                schema_hash: schema_hash.into(),
                turn_hash: String::new(),
                cps_state_json: None,
            },
            &[],
        )
    }

    pub(crate) fn save_checkpoint(
        &mut self,
        snapshot: &SnapshotRow,
        timers: &[(u64, String, i64)],
    ) -> Result<(), String> {
        let SnapshotRow {
            process,
            snap_seq,
            kind,
            cap,
            state_json,
            schema_hash,
            cps_state_json,
            ..
        } = snapshot;
        let snap_seq = *snap_seq;
        let cap_i64 = cap.map(|c| c as i64);
        let turn_hash: String = if snap_seq == 0 {
            GENESIS_HASH.to_string()
        } else {
            self.conn
                .query_row(
                    "SELECT row_hash FROM wal_turns WHERE process = ?1 AND seq = ?2",
                    params![process, snap_seq as i64],
                    |r| r.get::<_, String>(0),
                )
                .optional()
                .map_err(|e| format!("snapshot hash lookup failed: {e}"))?
                .filter(|h| !h.is_empty())
                .or_else(|| {
                    (self.last_seq.get(process).copied() == Some(snap_seq))
                        .then(|| self.last_hash.get(process).cloned())
                        .flatten()
                })
                .unwrap_or_default()
        };
        let err = |e: rusqlite::Error| format!("snapshot write failed: {e}");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let replacing: bool = tx
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM wal_snapshots WHERE process = ?1 AND snap_seq = ?2)",
                params![process, snap_seq as i64],
                |r| r.get(0),
            )
            .map_err(err)?;
        tx.execute(
            "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json, turn_hash, schema_hash, cps_state_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![process, snap_seq as i64, kind, cap_i64, state_json, turn_hash, schema_hash, cps_state_json],
        ).map_err(err)?;
        tx.execute("DELETE FROM wal_timers WHERE process = ?1", [process])
            .map_err(err)?;
        tx.execute(
            "DELETE FROM wal_meta WHERE k = ?1",
            [format!("cps_timer:{process}")],
        )
        .map_err(err)?;
        for (workflow, tag, at) in timers {
            self.workflows
                .save_timer(&tx, process, snap_seq, *workflow, tag)
                .map_err(err)?;
            tx.prepare_cached("INSERT INTO wal_timers (process, wf_id, tag, fire_at_ms, seq) VALUES (?1, ?2, ?3, ?4, ?5)")
                .and_then(|mut s| s.execute(params![process, *workflow as i64, tag, at, snap_seq as i64])).map_err(err)?;
        }
        tx.commit().map_err(err)?;
        for (workflow, _, at) in timers {
            self.workflows.mark_timer(*workflow, snap_seq, *at);
        }
        self.counts.1 += u64::from(!replacing);
        self.turns_since_snap.insert(process.clone(), 0);
        self.last_snap_seq.insert(process.clone(), snap_seq);
        self.unprunable.remove(process);
        Ok(())
    }

    pub fn update_migrated_snapshot(
        &mut self,
        snap: &SnapshotRow,
        new_state_json: &str,
        new_schema_hash: &str,
    ) -> Result<(), String> {
        let err = |e: rusqlite::Error| format!("snapshot migration write failed: {e}");
        let last_seq = self.next_seq.saturating_sub(1);
        let tx = self.conn.transaction().map_err(err)?;
        tx.execute(
            "UPDATE wal_snapshots SET state_json = ?1, schema_hash = ?2 WHERE process = ?3 AND snap_seq = ?4",
            params![new_state_json, new_schema_hash, &snap.process, snap.snap_seq as i64],
        )
        .map_err(err)?;
        tx.execute(
            "INSERT OR REPLACE INTO wal_meta (k, v) VALUES (?1, ?2)",
            params![
                format!("migrated:{}:{}", snap.process, snap.snap_seq),
                format!("{}->{new_schema_hash}@{last_seq}", snap.schema_hash)
            ],
        )
        .map_err(err)?;
        tx.commit().map_err(err)?;
        Ok(())
    }

    pub fn stamp_snapshot_schema(
        &mut self,
        snap: &SnapshotRow,
        schema_hash: &str,
    ) -> Result<(), String> {
        self.conn
            .execute(
                "UPDATE wal_snapshots SET schema_hash = ?1 WHERE process = ?2 AND snap_seq = ?3",
                params![schema_hash, &snap.process, snap.snap_seq as i64],
            )
            .map(|_| ())
            .map_err(|e| format!("snapshot schema write failed: {e}"))
    }

    pub fn load_recovery_plan(&mut self) -> Result<RecoveryPlan, String> {
        let mut snapshots: HashMap<String, SnapshotRow> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT s.process, s.snap_seq, s.kind, s.cap, s.state_json, s.turn_hash, s.schema_hash, s.cps_state_json
                     FROM wal_snapshots s
                     INNER JOIN (
                         SELECT process, MAX(snap_seq) AS max_seq
                         FROM wal_snapshots
                         GROUP BY process
                     ) m ON s.process = m.process AND s.snap_seq = m.max_seq",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], map_snapshot_row)
                .map_err(|e| e.to_string())?;
            for row in rows {
                let snap = row.map_err(|e| e.to_string())?;
                snapshots.insert(snap.process.clone(), snap);
            }
        }

        let all_turns = query_all_turns(&self.conn, None)?;
        let mut replay_turns = Vec::new();
        let mut counts_after_snap: HashMap<String, u64> = HashMap::new();
        let mut last_seq: HashMap<String, u64> = snapshots
            .iter()
            .map(|(k, s)| (k.clone(), s.snap_seq))
            .collect();
        let last_snap_seq: HashMap<String, u64> = last_seq.clone();

        for turn in &all_turns {
            if turn.kind == "codemode" {
                continue;
            }
            last_seq
                .entry(turn.process.clone())
                .and_modify(|cur| *cur = (*cur).max(turn.seq))
                .or_insert(turn.seq);
            let snap_seq = snapshots.get(&turn.process).map_or(0, |s| s.snap_seq);
            if turn.seq > snap_seq {
                *counts_after_snap.entry(turn.process.clone()).or_insert(0) += 1;
                replay_turns.push(turn.clone());
            }
        }
        self.turns_since_snap = counts_after_snap;
        self.last_seq = last_seq;
        self.last_snap_seq = last_snap_seq;
        let pending_workflows = self.workflows.pending().cloned().collect();

        Ok(RecoveryPlan {
            snapshots,
            replay_turns,
            pending_workflows,
        })
    }

    pub(crate) fn snapshot_progress(&self) -> impl Iterator<Item = (&str, u64, u64)> {
        self.last_seq.iter().filter_map(|(process, &seq)| {
            self.unensured_seq(process).map(|_| {
                (
                    process.as_str(),
                    seq,
                    self.turns_since_snap.get(process).copied().unwrap_or(0),
                )
            })
        })
    }

    pub fn prune_online(&mut self) -> Result<(u64, u64, u64, u64), String> {
        let path = self.path.clone();
        let err = path_err(&path);
        let min_pending_seq = self.workflows.watermarks();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(&err)?;
        let snaps = load_snapshots_by_proc(&tx, &path)?;
        let (ct, cs) = prune(&tx, &snaps, &min_pending_seq, &self.unprunable, 1).map_err(&err)?;
        tx.commit().map_err(&err)?;
        self.counts = (self.counts.0 - ct, self.counts.1 - cs);
        self.conn.busy_timeout(Duration::ZERO).map_err(&err)?;
        let result = checkpoint(&self.conn);
        self.conn
            .busy_timeout(Duration::from_secs(5))
            .map_err(&err)?;
        result.map_err(&err)?;
        Ok((ct, cs, self.counts.0, self.counts.1))
    }

    pub fn begin_offline_compaction(db_path: &Path) -> Result<WalCompactor, String> {
        if !db_path.is_file() {
            return Err(format!(
                "{}: database file does not exist",
                db_path.display()
            ));
        }
        let err = path_err(db_path);
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(&err)?;
        conn.busy_timeout(Duration::from_millis(100))
            .map_err(&err)?;
        validate_wal_schema(&conn, db_path)?;
        conn.execute_batch("BEGIN EXCLUSIVE").map_err(&err)?;
        let snaps_by_proc = load_snapshots_by_proc(&conn, db_path)?;
        let all_turns = query_all_turns(&conn, None)?;
        let workflows = Workflows::read(&conn)?;
        let pending_actors = workflows
            .pending()
            .flat_map(|wf| wf.stack.iter().map(|s| s.process.clone()))
            .collect();
        let mut turns_by_proc: HashMap<String, Vec<usize>> = HashMap::new();
        for (index, turn) in all_turns.iter().enumerate() {
            if turn.kind == "codemode" {
                continue;
            }
            turns_by_proc
                .entry(turn.process.clone())
                .or_default()
                .push(index);
        }
        Ok(WalCompactor {
            path: db_path.to_path_buf(),
            conn,
            snaps_by_proc,
            pending_actors,
            min_pending_seq: workflows.watermarks(),
            turns_by_proc,
            all_turns,
        })
    }

    pub fn kv_tail(&self, workflow: u64, seq: u64) -> Result<Option<String>, String> {
        crate::group::kv_tail(&self.conn, workflow, seq)
    }

    pub fn execute_kv_tail(
        &mut self,
        workflow: u64,
        seq: u64,
        request: &KvRequest,
        codec: &impl KvCodec,
    ) -> Result<String, String> {
        let err = |e: rusqlite::Error| format!("wal kv tail: {e}");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let mut counters = self.kv_counters.batch();
        let now_ms = kv_now_ms();
        counters.purge(&tx, now_ms).map_err(err)?;
        let answer = request.execute_sql(&tx, &mut counters, now_ms, codec)?;
        save_kv_tail(&tx, workflow, seq, &answer)?;
        tx.commit().map_err(err)?;
        counters.commit();
        Ok(answer)
    }

    pub fn kv_total_bytes_cached(&self) -> u64 {
        self.kv_counters.total_bytes
    }

    pub(crate) fn refresh_kv_counters(&mut self) -> Result<(), String> {
        let err = |e: rusqlite::Error| format!("wal kv expiry: {e}");
        let now_ms = kv_now_ms();
        let expired: bool = self
            .conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM wal_kv WHERE expires_at_ms <= ?1)",
                [now_ms],
                |row| row.get(0),
            )
            .map_err(err)?;
        if expired {
            let tx = self
                .conn
                .transaction_with_behavior(TransactionBehavior::Immediate)
                .map_err(err)?;
            let mut counters = self.kv_counters.batch();
            counters.purge(&tx, now_ms).map_err(err)?;
            tx.commit().map_err(err)?;
            counters.commit();
        }
        Ok(())
    }

    pub fn kv_get(&self, store: &str, key: &str) -> Result<Option<String>, String> {
        kv_get_in(&self.conn, store, key, kv_now_ms())
    }

    pub(crate) fn query_kv(
        &mut self,
        query: &KvRequest,
        codec: &impl KvCodec,
    ) -> Result<PendingKvOutcome, String> {
        self.refresh_kv_counters()?;
        let now_ms = kv_now_ms();
        let mut counters = self.kv_counters.batch();
        query_sql(&self.conn, &mut counters, query, now_ms, codec)
    }

    pub(crate) fn commit_codemode(
        &mut self,
        turn: &PendingWalTurn,
        mutations: &[KvRequest],
        fail_effect_json: Option<&str>,
        codec: &impl KvCodec,
    ) -> Result<(u64, bool), String> {
        let err = |e: rusqlite::Error| format!("wal codemode write failed: {e}");
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(err)?;
        let mut counters = self.kv_counters.batch();
        let now_ms = kv_now_ms();
        let mut committed = true;
        if !mutations.is_empty() {
            tx.execute_batch("SAVEPOINT cm_kv").map_err(err)?;
            counters.purge(&tx, now_ms).map_err(err)?;
            committed = apply_mutations_sql(&tx, &mut counters, mutations, now_ms, codec)?;
            if committed {
                tx.execute_batch("RELEASE SAVEPOINT cm_kv").map_err(err)?;
            } else {
                tx.execute_batch("ROLLBACK TO SAVEPOINT cm_kv; RELEASE SAVEPOINT cm_kv")
                    .map_err(err)?;
            }
        }
        let effect_json = if committed {
            turn.effect_json.as_str()
        } else {
            fail_effect_json.unwrap_or(turn.effect_json.as_str())
        };
        let seq = self.next_seq;
        let prev_hash = self
            .last_hash
            .get(&turn.process)
            .map_or(GENESIS_HASH, String::as_str);
        let row_hash = compute_turn_hash(
            prev_hash,
            seq,
            turn.workflow_id,
            &turn.process,
            &turn.kind,
            turn.cap,
            &turn.envelope_json,
            &turn.effect_kind,
            effect_json,
        );
        tx.prepare_cached(
            "INSERT INTO wal_turns (seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
        )
        .and_then(|mut s| {
            s.execute(params![
                seq as i64,
                turn.workflow_id as i64,
                turn.process,
                turn.kind,
                turn.cap.map(|c| c as i64),
                turn.envelope_json,
                turn.effect_kind,
                effect_json,
                prev_hash,
                row_hash
            ])
        })
        .map_err(err)?;
        let mut meta = tx
            .prepare_cached("INSERT OR REPLACE INTO wal_meta (k, v) VALUES (?1, ?2)")
            .map_err(err)?;
        meta.execute(params![format!("chain_head:{}", turn.process), row_hash])
            .map_err(err)?;
        meta.execute(params!["last_seq", seq.to_string()])
            .map_err(err)?;
        drop(meta);
        tx.prepare_cached(
            "INSERT INTO wal_meta (k, v) VALUES ('last_workflow', ?1)
             ON CONFLICT(k) DO UPDATE SET v = max(CAST(v AS INTEGER), ?1)",
        )
        .and_then(|mut s| s.execute([turn.workflow_id as i64]))
        .map_err(err)?;
        tx.commit().map_err(err)?;
        if committed {
            counters.commit();
        }
        self.next_seq = seq + 1;
        self.counts.0 += 1;
        self.last_hash.insert(turn.process.clone(), row_hash);
        Ok((seq, committed))
    }
}

pub struct CompactPlan<'a> {
    pub actors: BTreeSet<String>,
    pub snaps_by_proc: &'a BTreeMap<String, Vec<SnapshotRow>>,
    pub turns_by_proc: &'a HashMap<String, Vec<usize>>,
    pub all_turns: &'a [TurnRow],
    pub pending_actors: &'a HashSet<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct CompactResult {
    pub compacted_turns: u64,
    pub compacted_snapshots: u64,
    pub retained_turns: i64,
    pub retained_snapshots: i64,
}

impl CompactResult {
    pub fn to_json(self) -> String {
        format!(
            r#"{{"compactedTurns":{},"compactedSnapshots":{},"retainedTurns":{},"retainedSnapshots":{}}}"#,
            self.compacted_turns,
            self.compacted_snapshots,
            self.retained_turns,
            self.retained_snapshots
        )
    }
}

pub struct WalCompactor {
    path: PathBuf,
    conn: Connection,
    snaps_by_proc: BTreeMap<String, Vec<SnapshotRow>>,
    all_turns: Vec<TurnRow>,
    pending_actors: HashSet<String>,
    min_pending_seq: HashMap<String, u64>,
    turns_by_proc: HashMap<String, Vec<usize>>,
}

impl WalCompactor {
    pub fn plan(&self) -> CompactPlan<'_> {
        let mut actors: BTreeSet<String> = BTreeSet::new();
        actors.extend(self.snaps_by_proc.keys().cloned());
        actors.extend(self.turns_by_proc.keys().cloned());
        CompactPlan {
            actors,
            snaps_by_proc: &self.snaps_by_proc,
            turns_by_proc: &self.turns_by_proc,
            all_turns: &self.all_turns,
            pending_actors: &self.pending_actors,
        }
    }

    pub fn record_fresh_snapshot(
        &mut self,
        proc_name: &str,
        snap_seq: u64,
        kind: &str,
        cap: Option<u64>,
        state_json: &str,
        schema_hash: &str,
    ) -> Result<(), String> {
        let err = path_err(&self.path);
        let cap_i64 = cap.map(|c| c as i64);
        let has_v26 = has_column(&self.conn, "wal_snapshots", "turn_hash");
        let turn_hash = self
            .turns_by_proc
            .get(proc_name)
            .and_then(|indices| {
                indices
                    .iter()
                    .rev()
                    .map(|&idx| &self.all_turns[idx])
                    .find(|t| t.seq == snap_seq)
            })
            .map_or_else(String::new, |t| t.row_hash.clone());
        if has_v26 {
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json, turn_hash, schema_hash)
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                    params![
                        proc_name,
                        snap_seq as i64,
                        kind,
                        cap_i64,
                        state_json,
                        &turn_hash,
                        schema_hash
                    ],
                )
                .map_err(&err)?;
        } else {
            self.conn
                .execute(
                    "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json)
                     VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![proc_name, snap_seq as i64, kind, cap_i64, state_json],
                )
                .map_err(&err)?;
        }
        if has_column(&self.conn, "wal_snapshots", "cps_state_json") {
            self.conn
                .execute(
                    "DELETE FROM wal_meta WHERE k = ?1",
                    [format!("cps_timer:{proc_name}")],
                )
                .map_err(&err)?;
            self.conn
                .execute("DELETE FROM wal_timers WHERE process = ?1", [proc_name])
                .map_err(&err)?;
        }
        self.snaps_by_proc
            .entry(proc_name.to_string())
            .or_default()
            .push(SnapshotRow {
                process: proc_name.to_string(),
                snap_seq,
                kind: kind.to_string(),
                cap,
                state_json: state_json.to_string(),
                turn_hash,
                schema_hash: schema_hash.to_string(),
                cps_state_json: None,
            });
        Ok(())
    }

    pub fn finish(
        self,
        unprunable_actors: &HashSet<String>,
        keep_snapshots: usize,
    ) -> Result<CompactResult, String> {
        let err = path_err(&self.path);
        let (compacted_turns, compacted_snapshots) = prune(
            &self.conn,
            &self.snaps_by_proc,
            &self.min_pending_seq,
            unprunable_actors,
            keep_snapshots,
        )
        .map_err(&err)?;

        let (retained_turns, retained_snapshots) = table_counts(&self.conn).map_err(&err)?;
        self.conn.execute_batch("COMMIT").map_err(&err)?;
        checkpoint(&self.conn).map_err(&err)?;
        self.conn.execute_batch("VACUUM").map_err(&err)?;
        Ok(CompactResult {
            compacted_turns,
            compacted_snapshots,
            retained_turns,
            retained_snapshots,
        })
    }
}

pub(crate) fn path_err(path: &Path) -> impl Fn(rusqlite::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

pub(crate) fn map_snapshot_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRow> {
    Ok(SnapshotRow {
        process: r.get(0)?,
        snap_seq: r.get::<_, i64>(1)? as u64,
        kind: r.get(2)?,
        cap: r.get::<_, Option<i64>>(3)?.map(|c| c as u64),
        state_json: r.get(4)?,
        turn_hash: r.get(5).unwrap_or_default(),
        schema_hash: r.get(6).unwrap_or_default(),
        cps_state_json: r.get(7).unwrap_or_default(),
    })
}

pub(crate) fn map_turn_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TurnRow> {
    Ok(TurnRow {
        seq: r.get::<_, i64>(0)? as u64,
        workflow_id: r.get::<_, i64>(1)? as u64,
        process: r.get(2)?,
        kind: r.get(3)?,
        cap: r.get::<_, Option<i64>>(4)?.map(|c| c as u64),
        envelope_json: r.get(5)?,
        effect_kind: r.get(6)?,
        effect_json: r.get(7)?,
        prev_hash: r.get(8).unwrap_or_default(),
        row_hash: r.get(9).unwrap_or_default(),
    })
}

pub(crate) fn load_snapshots_by_proc(
    conn: &Connection,
    path: &Path,
) -> Result<BTreeMap<String, Vec<SnapshotRow>>, String> {
    let err = path_err(path);
    let mut snaps_by_proc: BTreeMap<String, Vec<SnapshotRow>> = BTreeMap::new();
    let sql = if has_column(conn, "wal_snapshots", "cps_state_json") {
        "SELECT process, snap_seq, kind, cap, state_json, turn_hash, schema_hash, cps_state_json
        FROM wal_snapshots ORDER BY process, snap_seq"
    } else if has_column(conn, "wal_snapshots", "turn_hash") {
        "SELECT process, snap_seq, kind, cap, state_json, turn_hash, schema_hash
         FROM wal_snapshots
         ORDER BY process ASC, snap_seq ASC"
    } else {
        "SELECT process, snap_seq, kind, cap, state_json
         FROM wal_snapshots
         ORDER BY process ASC, snap_seq ASC"
    };
    let mut stmt = conn.prepare(sql).map_err(&err)?;
    for row in stmt.query_map([], map_snapshot_row).map_err(&err)? {
        let s = row.map_err(&err)?;
        snaps_by_proc.entry(s.process.clone()).or_default().push(s);
    }
    Ok(snaps_by_proc)
}

fn prune(
    conn: &Connection,
    snapshots: &BTreeMap<String, Vec<SnapshotRow>>,
    min_pending_seq: &HashMap<String, u64>,
    unprunable: &HashSet<String>,
    keep: usize,
) -> rusqlite::Result<(u64, u64)> {
    let has_meta = has_column(conn, "wal_meta", "k");
    let mut turns = 0;
    let mut snaps = 0;
    for (process, rows) in snapshots {
        if unprunable.contains(process) {
            continue;
        }
        let watermark = rows.iter().rev().find(|r| {
            min_pending_seq
                .get(process)
                .is_none_or(|&min| r.snap_seq < min)
        });
        if let Some(row) = watermark {
            let deleted = conn
                .prepare_cached("DELETE FROM wal_turns WHERE process = ?1 AND seq <= ?2")?
                .execute(params![process, row.snap_seq as i64])?;
            if deleted > 0 {
                write_compaction_anchor(conn, process, row.snap_seq, &row.turn_hash)?;
                turns += deleted as u64;
            }
        }
        if rows.len() > keep {
            let cutoff = rows[rows.len() - keep].snap_seq;
            let anchor = if has_meta {
                conn.prepare_cached("SELECT CAST(substr(v, 1, instr(v, ':') - 1) AS INTEGER) FROM wal_meta WHERE k = ?1")?
                    .query_row([format!("chain_anchor:{process}")], |r| r.get::<_, i64>(0))
                    .optional()?.unwrap_or(-1)
            } else {
                -1
            };
            snaps += conn
                .prepare_cached(
                    "DELETE FROM wal_snapshots WHERE process = ?1 AND snap_seq < ?2
                 AND snap_seq != ?3 AND snap_seq != ?4",
                )?
                .execute(params![
                    process,
                    cutoff as i64,
                    watermark.map_or(-1, |w| w.snap_seq as i64),
                    anchor
                ])? as u64;
        }
    }
    Ok((turns, snaps))
}

fn checkpoint(conn: &Connection) -> rusqlite::Result<()> {
    let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
    if busy != 0 {
        conn.query_row("PRAGMA wal_checkpoint(RESTART)", [], |_| Ok(()))?;
    }
    Ok(())
}

pub(crate) fn table_counts(conn: &Connection) -> rusqlite::Result<(i64, i64)> {
    let turns: i64 = conn.query_row("SELECT COUNT(*) FROM wal_turns", [], |r| r.get(0))?;
    let snaps: i64 = conn.query_row("SELECT COUNT(*) FROM wal_snapshots", [], |r| r.get(0))?;
    Ok((turns, snaps))
}

fn load_schedule_ticks(conn: &Connection, path: &Path) -> Result<HashMap<String, u64>, String> {
    let err = path_err(path);
    let mut ticks: HashMap<String, u64> = HashMap::new();
    let mut bump = |name: String, tick: u64| {
        ticks
            .entry(name)
            .and_modify(|cur| *cur = (*cur).max(tick))
            .or_insert(tick);
    };
    let mut st = conn
        .prepare("SELECT k, v FROM wal_meta WHERE k LIKE 'schedule:%'")
        .map_err(&err)?;
    for row in st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(&err)?
    {
        let (k, v) = row.map_err(&err)?;
        if let (Some(name), Ok(t)) = (k.strip_prefix("schedule:"), v.parse::<u64>())
            && t >= 1
        {
            bump(name.to_string(), t);
        }
    }
    let sql =
        "SELECT envelope_json FROM wal_turns WHERE envelope_json LIKE '{\"from\":\"schedule\",%'";
    let mut st = conn.prepare(sql).map_err(&err)?;
    for row in st.query_map([], |r| r.get::<_, String>(0)).map_err(&err)? {
        if let Some((name, t)) = parse_schedule_envelope(&row.map_err(&err)?) {
            bump(name, t);
        }
    }
    Ok(ticks)
}

pub(crate) fn query_all_turns(
    conn: &Connection,
    max_seq: Option<u64>,
) -> Result<Vec<TurnRow>, String> {
    let limit = max_seq.unwrap_or(i64::MAX as u64) as i64;
    let sql = if has_column(conn, "wal_turns", "row_hash") {
        "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash FROM wal_turns WHERE seq <= ?1 ORDER BY seq ASC"
    } else {
        "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json FROM wal_turns WHERE seq <= ?1 ORDER BY seq ASC"
    };
    let mut stmt = conn.prepare(sql).map_err(|e| e.to_string())?;
    stmt.query_map(params![limit], map_turn_row)
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())
}

pub(crate) fn validate_wal_tables(conn: &Connection, path: &Path) -> Result<(), String> {
    let err = path_err(path);
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('wal_turns', 'wal_snapshots')",
            [],
            |r| r.get(0),
        )
        .map_err(&err)?;
    if count != 2 {
        return Err(format!("{}: not a tts-box WAL database", path.display()));
    }
    Ok(())
}

pub(crate) fn validate_wal_schema(conn: &Connection, path: &Path) -> Result<(), String> {
    validate_wal_tables(conn, path)?;
    let err = path_err(path);
    let check: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(&err)?;
    if check != "ok" {
        return Err(format!(
            "{}: corrupt WAL database ({check})",
            path.display()
        ));
    }
    Ok(())
}
