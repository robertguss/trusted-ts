//! Read-write SQLite WAL store, crash-recovery planner, and offline/online compaction (`contract/boxes.md` §6.9, §8.2–§8.3).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use crate::chain::{
    GENESIS_HASH, compute_turn_hash, ensure_v26_columns, has_column, load_last_hashes,
    load_next_seq, write_compaction_anchor,
};
use crate::group::{
    KvCodec, KvRequest, PendingKvOp, PendingKvOutcome, PendingWalTurn, PlainKv, clear_kv_tail,
    ensure_v29_kv_columns, kv_delete_in, kv_get_in, kv_list_in, kv_now_ms, kv_purge, kv_put_in,
    save_kv_tail,
};
use crate::json_scan::{disk_bytes, extract_tag_raw, parse_schedule_envelope};

/// Persisted snapshot record for an actor in `wal_snapshots`.
#[derive(Clone, Debug)]
pub struct SnapshotRow {
    pub process: String,
    pub snap_seq: u64,
    pub kind: String,
    pub cap: Option<u64>,
    pub state_json: String,
    pub turn_hash: String,
    pub schema_hash: String,
}

/// Persisted turn record in `wal_turns`.
#[derive(Clone, Debug)]
pub struct TurnRow {
    pub seq: u64,
    pub workflow_id: u64,
    pub process: String,
    pub kind: String,
    pub cap: Option<u64>,
    pub envelope_json: String,
    pub effect_kind: String,
    pub effect_json: String,
    pub prev_hash: String,
    pub row_hash: String,
}

/// In-flight effect frame inside an incomplete durable workflow.
#[derive(Clone, Debug)]
pub struct OpenStep {
    pub seq: u64,
    pub process: String,
    pub effect_kind: String,
    pub effect_json: String,
    pub peer_tag_in_parent: Option<String>,
}

/// Incomplete workflow discovered during WAL crash recovery.
#[derive(Clone, Debug)]
pub struct PendingWorkflow {
    pub workflow_id: u64,
    pub schedule: Option<(String, u64)>,
    pub stack: Vec<OpenStep>,
}

impl PendingWorkflow {
    /// Derives all workflows that still hold an open non-terminal step.
    pub fn collect(all_turns: &[TurnRow]) -> Vec<Self> {
        let mut by_workflow: BTreeMap<u64, Vec<&TurnRow>> = BTreeMap::new();
        for turn in all_turns {
            by_workflow.entry(turn.workflow_id).or_default().push(turn);
        }
        let mut pending_workflows = Vec::new();
        for (workflow_id, turns) in by_workflow {
            let schedule = turns
                .first()
                .and_then(|t| parse_schedule_envelope(&t.envelope_json));
            let mut stack: Vec<OpenStep> = Vec::new();
            for turn in turns {
                match turn.effect_kind.as_str() {
                    "abort" if stack.last().is_some_and(|top| top.process == turn.process) => {
                        if let Some(child) = stack.pop()
                            && let Some(tag) = child.peer_tag_in_parent
                            && let Some(parent) = stack.last_mut()
                        {
                            parent.effect_kind = "peer_abort".into();
                            parent.effect_json =
                                format!(r#"{{"tag":{tag},"error":{}}}"#, turn.effect_json);
                        }
                    }
                    "reply" | "stop" | "ended" => {
                        if stack.last().is_some_and(|top| top.process == turn.process) {
                            stack.pop();
                        }
                    }
                    "ask" | "http" | "timer" | "peer" | "kv" | "crypto" => {
                        if let Some(top) = stack.last_mut().filter(|t| t.process == turn.process) {
                            top.seq = turn.seq;
                            top.effect_kind = turn.effect_kind.clone();
                            top.effect_json = turn.effect_json.clone();
                        } else {
                            let peer_tag_in_parent = stack.last().and_then(|parent| {
                                (parent.effect_kind == "peer")
                                    .then(|| extract_tag_raw(&parent.effect_json))
                                    .flatten()
                            });
                            stack.push(OpenStep {
                                seq: turn.seq,
                                process: turn.process.clone(),
                                effect_kind: turn.effect_kind.clone(),
                                effect_json: turn.effect_json.clone(),
                                peer_tag_in_parent,
                            });
                        }
                    }
                    _ => {}
                }
            }
            if !stack.is_empty() {
                pending_workflows.push(Self {
                    workflow_id,
                    schedule,
                    stack,
                });
            }
        }
        pending_workflows
    }
}

/// Snapshot and post-snapshot turn replay plan for startup recovery.
pub struct RecoveryPlan {
    pub snapshots: HashMap<String, SnapshotRow>,
    pub replay_turns: Vec<TurnRow>,
    pub pending_workflows: Vec<PendingWorkflow>,
}

/// Latest snapshot plus subsequent committed turns for a single process.
pub type ProcessPlan = (Option<SnapshotRow>, Vec<TurnRow>);

/// Read-write SQLite WAL store used by `tts-box` host, serve, and mcp modes.
pub struct WalStore {
    path: PathBuf,
    conn: Connection,
    turns_since_snap: HashMap<String, u64>,
    last_seq: HashMap<String, u64>,
    last_snap_seq: HashMap<String, u64>,
    last_hash: HashMap<String, String>,
    schedule_ticks: HashMap<String, u64>,
    unprunable: HashSet<String>,
    next_seq: u64,
    next_workflow: u64,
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
CREATE INDEX IF NOT EXISTS idx_wal_turns_actor_seq ON wal_turns(process, seq);
CREATE INDEX IF NOT EXISTS idx_wal_turns_wf_seq ON wal_turns(workflow_id, seq);

CREATE TABLE IF NOT EXISTS wal_snapshots (
    process        TEXT NOT NULL,
    snap_seq       INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    cap            INTEGER,
    state_json     TEXT NOT NULL,
    turn_hash      TEXT NOT NULL DEFAULT '',
    schema_hash    TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (process, snap_seq)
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
    /// Opens or initializes `<path>` in SQLite WAL mode with `synchronous = FULL`.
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

        let max_wf: Option<i64> = conn
            .query_row("SELECT MAX(workflow_id) FROM wal_turns", [], |r| r.get(0))
            .map_err(&err)?;
        let next_workflow = max_wf.map_or(1, |m| (m.max(0) as u64) + 1);
        let next_seq = load_next_seq(&conn).map_err(&err)?;
        let last_hash = load_last_hashes(&conn).map_err(&err)?;
        let schedule_ticks = load_schedule_ticks(&conn, path)?;

        Ok(Self {
            path: path.to_path_buf(),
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

    /// Returns the next monotonic tick number (`>= 1`) for schedule `name`.
    pub fn next_schedule_tick(&self, name: &str) -> u64 {
        self.schedule_ticks.get(name).copied().unwrap_or(0) + 1
    }

    /// Allocates a fresh durable workflow identifier.
    pub fn alloc_workflow(&mut self) -> u64 {
        let id = self.next_workflow;
        self.next_workflow += 1;
        id
    }

    /// Total on-disk byte size of the main DB file plus `-wal` and `-shm` sidecars.
    pub fn disk_bytes(&self) -> u64 {
        disk_bytes(&self.path)
    }

    /// Returns total committed `(turns, snapshots)` currently stored.
    pub fn counts(&self) -> (u64, u64) {
        let (turns, snapshots) = table_counts(&self.conn).unwrap_or((0, 0));
        (turns.max(0) as u64, snapshots.max(0) as u64)
    }

    /// Persists a single turn synchronously in SQLite WAL.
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

    /// Commits a batch of turns and optional KV mutations inside one SQLite transaction.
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
        let tx = self.conn.transaction().map_err(err)?;
        let mut staged_ticks: HashMap<String, u64> = HashMap::new();
        let mut staged_heads: HashMap<&str, String> = HashMap::new();
        let mut out = Vec::with_capacity(items.len());
        let mut seq = self.next_seq;
        let now_ms = kv_now_ms();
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
                let kv_out = kv_op
                    .as_ref()
                    .map(|op| op.apply_in_tx(&tx, now_ms, codec))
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
        }
        tx.commit().map_err(err)?;
        self.next_seq = seq;
        for (process, head) in staged_heads {
            self.last_hash.insert(process.to_string(), head);
        }
        for (name, tick) in staged_ticks {
            self.schedule_ticks.insert(name, tick);
        }
        for ((turn, _), (seq, _)) in items.iter().zip(&out) {
            self.last_seq.insert(turn.process.clone(), *seq);
            *self
                .turns_since_snap
                .entry(turn.process.clone())
                .or_insert(0) += 1;
        }
        Ok(out)
    }

    /// Returns true once `process` has committed at least `snapshot_every` turns since its last snapshot.
    pub fn should_snapshot(&self, process: &str, snapshot_every: u64) -> bool {
        self.turns_since_snap.get(process).copied().unwrap_or(0) >= snapshot_every
    }

    /// Returns the newest turn sequence on `process` if it postdates the newest saved snapshot.
    pub fn unensured_seq(&self, process: &str) -> Option<u64> {
        let &seq = self.last_seq.get(process)?;
        let snap = self.last_snap_seq.get(process).copied().unwrap_or(0);
        (seq > snap).then_some(seq)
    }

    /// Marks `process` as holding non-JSON-serializable state so compaction retains its full turn log.
    pub fn mark_unprunable(&mut self, process: &str) {
        self.unprunable.insert(process.to_string());
    }

    /// Writes or replaces a durable actor snapshot anchored to `snap_seq` and `schema_hash`.
    pub fn save_snapshot_with_schema(
        &mut self,
        process: &str,
        snap_seq: u64,
        kind: &str,
        cap: Option<u64>,
        state_json: &str,
        schema_hash: &str,
    ) -> Result<(), String> {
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
        self.conn
            .execute(
                "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json, turn_hash, schema_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    process,
                    snap_seq as i64,
                    kind,
                    cap_i64,
                    state_json,
                    &turn_hash,
                    schema_hash
                ],
            )
            .map_err(|e| format!("snapshot write failed: {e}"))?;
        self.turns_since_snap.insert(process.to_string(), 0);
        self.last_snap_seq.insert(process.to_string(), snap_seq);
        self.unprunable.remove(process);
        Ok(())
    }

    /// Atomically updates a migrated snapshot and records `wal_meta['migrated:<proc>:<seq>']`.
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

    /// Stamps `schema_hash` onto a legacy unhashed snapshot after exact restoration succeeds.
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

    /// Loads latest snapshots, post-snapshot replay turns, and incomplete workflows for startup recovery.
    pub fn load_recovery_plan(&mut self) -> Result<RecoveryPlan, String> {
        let mut snapshots: HashMap<String, SnapshotRow> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT s.process, s.snap_seq, s.kind, s.cap, s.state_json, s.turn_hash, s.schema_hash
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
        let pending_workflows = PendingWorkflow::collect(&all_turns);

        Ok(RecoveryPlan {
            snapshots,
            replay_turns,
            pending_workflows,
        })
    }

    /// Returns true if `process` can accept a quiescent pre-compaction snapshot.
    pub fn needs_quiesce_snapshot(&self, process: &str, threshold: u64) -> bool {
        !self.unprunable.contains(process)
            && self.turns_since_snap.get(process).copied().unwrap_or(0) >= threshold
    }

    /// Prunes superseded turns and older snapshots online while keeping open workflow tails intact.
    pub fn prune_online(&mut self) -> Result<(u64, u64, u64, u64), String> {
        let path = self.path.clone();
        let err = path_err(&path);
        let (compacted_turns, compacted_snapshots, retained_turns, retained_snapshots) = {
            let tx = self.conn.transaction().map_err(&err)?;
            let snaps_by_proc = load_snapshots_by_proc(&tx, &path)?;
            let meta = query_turn_meta(&tx)?;
            let pending_wf_ids = pending_workflow_ids_from_meta(&meta);
            let mut min_pending_seq: HashMap<String, u64> = HashMap::new();
            let mut turns_by_proc: BTreeMap<String, Vec<(u64, u64)>> = BTreeMap::new();
            for (seq, wf_id, proc_name, _) in &meta {
                if pending_wf_ids.contains(wf_id) {
                    min_pending_seq
                        .entry(proc_name.clone())
                        .and_modify(|cur| *cur = (*cur).min(*seq))
                        .or_insert(*seq);
                }
                turns_by_proc
                    .entry(proc_name.clone())
                    .or_default()
                    .push((*seq, *wf_id));
            }

            let mut compacted_snapshots: u64 = 0;
            let mut compacted_turns: u64 = 0;
            for (proc_name, snaps) in &snaps_by_proc {
                if self.unprunable.contains(proc_name) || snaps.is_empty() {
                    continue;
                }
                let watermark = snapshot_watermark(snaps, min_pending_seq.get(proc_name).copied());
                if snaps.len() > 1 {
                    for s in &snaps[..snaps.len() - 1] {
                        if Some(s.snap_seq) == watermark {
                            continue;
                        }
                        let deleted = tx
                            .execute(
                                "DELETE FROM wal_snapshots WHERE process = ?1 AND snap_seq = ?2",
                                params![proc_name, s.snap_seq as i64],
                            )
                            .map_err(&err)?;
                        compacted_snapshots += deleted as u64;
                    }
                }
                if let Some(watermark_seq) = watermark
                    && let Some(proc_turns) = turns_by_proc.get(proc_name)
                {
                    let mut del = tx
                        .prepare("DELETE FROM wal_turns WHERE seq = ?1")
                        .map_err(&err)?;
                    let mut pruned_any = false;
                    for &(seq, wf_id) in proc_turns {
                        if seq <= watermark_seq && !pending_wf_ids.contains(&wf_id) {
                            let n = del.execute(params![seq as i64]).map_err(&err)? as u64;
                            compacted_turns += n;
                            pruned_any |= n > 0;
                        }
                    }
                    if pruned_any
                        && let Some(wm_snap) = snaps.iter().find(|s| s.snap_seq == watermark_seq)
                    {
                        write_compaction_anchor(&tx, proc_name, watermark_seq, &wm_snap.turn_hash)
                            .map_err(&err)?;
                    }
                }
            }

            let (retained_turns, retained_snapshots) = table_counts(&tx).map_err(&err)?;
            tx.commit().map_err(&err)?;
            (
                compacted_turns,
                compacted_snapshots,
                retained_turns.max(0) as u64,
                retained_snapshots.max(0) as u64,
            )
        };
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(&err)?;
        Ok((
            compacted_turns,
            compacted_snapshots,
            retained_turns,
            retained_snapshots,
        ))
    }

    /// Opens an offline exclusive compaction session against `db_path`.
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
        let idx = index_pending_turns(&all_turns);
        Ok(WalCompactor {
            path: db_path.to_path_buf(),
            conn,
            snaps_by_proc,
            pending_wf_ids: idx.pending_wf_ids,
            pending_actors: idx.pending_actors,
            min_pending_seq: idx.min_pending_seq,
            turns_by_proc: idx.turns_by_proc,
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
        crate::group::execute_kv_tail(&mut self.conn, workflow, seq, request, codec)
    }

    /// Returns total UTF-8 key+value bytes across all KV stores persisted in `wal_kv`.
    pub fn kv_total_bytes(&self) -> Result<u64, String> {
        kv_purge(&self.conn, kv_now_ms())?;
        let bytes: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(CAST(k AS BLOB)) + COALESCE(value_bytes, LENGTH(CAST(v AS BLOB)))), 0) FROM wal_kv",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("wal kv bytes query failed: {e}"))?;
        Ok(bytes.max(0) as u64)
    }

    /// Reads one persisted KV value directly (outside a turn commit).
    pub fn kv_get(&self, store: &str, key: &str) -> Result<Option<String>, String> {
        kv_purge(&self.conn, kv_now_ms())?;
        kv_get_in(&self.conn, store, key)
    }

    /// Persists one KV mutation directly (outside a turn commit).
    pub fn kv_put(
        &mut self,
        store: &str,
        key: &str,
        value: &str,
        max_keys: u64,
        max_total_bytes: u64,
    ) -> Result<Result<(bool, u64, u64), &'static str>, String> {
        let err = |e: rusqlite::Error| format!("wal kv put failed: {e}");
        let tx = self.conn.transaction().map_err(err)?;
        kv_purge(&tx, kv_now_ms())?;
        let out = kv_put_in(&tx, store, key, value, max_keys, max_total_bytes)?;
        tx.commit().map_err(err)?;
        Ok(out)
    }

    /// Deletes one persisted KV entry directly (outside a turn commit).
    pub fn kv_delete(&mut self, store: &str, key: &str) -> Result<Option<u64>, String> {
        let err = |e: rusqlite::Error| format!("wal kv delete failed: {e}");
        let tx = self.conn.transaction().map_err(err)?;
        kv_purge(&tx, kv_now_ms())?;
        let out = kv_delete_in(&tx, store, key)?;
        tx.commit().map_err(err)?;
        Ok(out)
    }

    /// Lists KV keys matching `prefix` in UTF-8 lexicographic order.
    pub fn kv_list(&self, store: &str, prefix: &str, limit: usize) -> Result<Vec<String>, String> {
        kv_purge(&self.conn, kv_now_ms())?;
        kv_list_in(&self.conn, store, prefix, limit)
    }
}

/// Extracted plan inputs exposed to offline compaction callers before committing truncation.
pub struct CompactPlan<'a> {
    pub actors: BTreeSet<String>,
    pub snaps_by_proc: &'a BTreeMap<String, Vec<SnapshotRow>>,
    pub turns_by_proc: &'a HashMap<String, Vec<usize>>,
    pub all_turns: &'a [TurnRow],
    pub pending_actors: &'a HashSet<String>,
}

/// Summary counters produced by offline `tts-box wal compact`.
#[derive(Clone, Copy, Debug)]
pub struct CompactResult {
    pub compacted_turns: u64,
    pub compacted_snapshots: u64,
    pub retained_turns: i64,
    pub retained_snapshots: i64,
}

impl CompactResult {
    /// Formats the canonical JSON output line of `contract/boxes.md` §8.2.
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

/// Exclusive write-transaction session driving `tts-box wal compact`.
pub struct WalCompactor {
    path: PathBuf,
    conn: Connection,
    snaps_by_proc: BTreeMap<String, Vec<SnapshotRow>>,
    all_turns: Vec<TurnRow>,
    pending_wf_ids: HashSet<u64>,
    pending_actors: HashSet<String>,
    min_pending_seq: HashMap<String, u64>,
    turns_by_proc: HashMap<String, Vec<usize>>,
}

impl WalCompactor {
    /// Returns immutable views over snapshots, turns, and pending workflow actors.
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

    /// Inserts a fresh idle snapshot produced by deterministic replay during offline compaction.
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
            });
        Ok(())
    }

    /// Prunes superseded snapshots and turns outside open workflows, commits, checkpoints, and vacuums.
    pub fn finish(
        mut self,
        unprunable_actors: &HashSet<String>,
        keep_snapshots: usize,
    ) -> Result<CompactResult, String> {
        let err = path_err(&self.path);
        let mut compacted_snapshots: u64 = 0;
        for (proc_name, snaps) in &mut self.snaps_by_proc {
            if unprunable_actors.contains(proc_name) || snaps.len() <= keep_snapshots {
                continue;
            }
            let cutoff_seq = snaps[snaps.len() - keep_snapshots].snap_seq;
            let watermark = snapshot_watermark(snaps, self.min_pending_seq.get(proc_name).copied());
            let deleted = self
                .conn
                .execute(
                    "DELETE FROM wal_snapshots WHERE process = ?1 AND snap_seq < ?2 AND snap_seq != ?3",
                    params![
                        proc_name,
                        cutoff_seq as i64,
                        watermark.map_or(-1, |seq| seq as i64)
                    ],
                )
                .map_err(&err)?;
            snaps.retain(|s| s.snap_seq >= cutoff_seq || Some(s.snap_seq) == watermark);
            compacted_snapshots += deleted as u64;
        }

        let mut compacted_turns: u64 = 0;
        for (proc_name, snaps) in &self.snaps_by_proc {
            if unprunable_actors.contains(proc_name) || snaps.is_empty() {
                continue;
            }
            let Some(watermark_seq) =
                snapshot_watermark(snaps, self.min_pending_seq.get(proc_name).copied())
            else {
                continue;
            };
            if let Some(indices) = self.turns_by_proc.get(proc_name) {
                let mut pruned = 0u64;
                for &idx in indices {
                    let t = &self.all_turns[idx];
                    if t.seq <= watermark_seq && !self.pending_wf_ids.contains(&t.workflow_id) {
                        let deleted = self
                            .conn
                            .execute(
                                "DELETE FROM wal_turns WHERE seq = ?1",
                                params![t.seq as i64],
                            )
                            .map_err(&err)?;
                        pruned += deleted as u64;
                    }
                }
                compacted_turns += pruned;
                if pruned > 0
                    && let Some(wm_snap) = snaps.iter().find(|s| s.snap_seq == watermark_seq)
                {
                    write_compaction_anchor(
                        &self.conn,
                        proc_name,
                        watermark_seq,
                        &wm_snap.turn_hash,
                    )
                    .map_err(&err)?;
                }
            }
        }

        let (retained_turns, retained_snapshots) = table_counts(&self.conn).map_err(&err)?;
        self.conn.execute_batch("COMMIT").map_err(&err)?;
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM;")
            .map_err(&err)?;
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
    let sql = if has_column(conn, "wal_snapshots", "turn_hash") {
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

struct PendingTurnIndex {
    pending_wf_ids: HashSet<u64>,
    pending_actors: HashSet<String>,
    min_pending_seq: HashMap<String, u64>,
    turns_by_proc: HashMap<String, Vec<usize>>,
}

fn index_pending_turns(all_turns: &[TurnRow]) -> PendingTurnIndex {
    let pending_wfs = PendingWorkflow::collect(all_turns);
    let pending_wf_ids: HashSet<u64> = pending_wfs.iter().map(|w| w.workflow_id).collect();
    let pending_actors: HashSet<String> = pending_wfs
        .iter()
        .flat_map(|w| w.stack.iter().map(|s| s.process.clone()))
        .collect();
    let mut min_pending_seq: HashMap<String, u64> = HashMap::new();
    let mut turns_by_proc: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, t) in all_turns.iter().enumerate() {
        if pending_wf_ids.contains(&t.workflow_id) {
            min_pending_seq
                .entry(t.process.clone())
                .and_modify(|cur| *cur = (*cur).min(t.seq))
                .or_insert(t.seq);
        }
        turns_by_proc
            .entry(t.process.clone())
            .or_default()
            .push(idx);
    }
    PendingTurnIndex {
        pending_wf_ids,
        pending_actors,
        min_pending_seq,
        turns_by_proc,
    }
}

fn snapshot_watermark(snaps: &[SnapshotRow], min_pending_seq: Option<u64>) -> Option<u64> {
    match min_pending_seq {
        Some(min_wf) => snaps
            .iter()
            .rev()
            .find(|s| s.snap_seq < min_wf)
            .map(|s| s.snap_seq),
        None => snaps.last().map(|s| s.snap_seq),
    }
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

pub(crate) type TurnMeta = (u64, u64, String, String);

pub(crate) fn query_turn_meta(conn: &Connection) -> Result<Vec<TurnMeta>, String> {
    let mut stmt = conn
        .prepare("SELECT seq, workflow_id, process, effect_kind FROM wal_turns ORDER BY seq ASC")
        .map_err(|e| e.to_string())?;
    stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)? as u64,
            r.get::<_, i64>(1)? as u64,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
        ))
    })
    .map_err(|e| e.to_string())?
    .collect::<Result<Vec<_>, _>>()
    .map_err(|e| e.to_string())
}

pub(crate) fn pending_workflow_ids_from_meta(rows: &[TurnMeta]) -> HashSet<u64> {
    let mut stacks: HashMap<u64, Vec<&str>> = HashMap::new();
    for (_, wf_id, proc_name, eff) in rows {
        let stack = stacks.entry(*wf_id).or_default();
        match eff.as_str() {
            "reply" | "stop" | "ended" | "abort" if stack.last() == Some(&proc_name.as_str()) => {
                stack.pop();
            }
            "ask" | "http" | "timer" | "peer" | "kv" | "crypto"
                if stack.last() != Some(&proc_name.as_str()) =>
            {
                stack.push(proc_name.as_str());
            }
            _ => {}
        }
    }
    stacks
        .into_iter()
        .filter_map(|(wf_id, stack)| (!stack.is_empty()).then_some(wf_id))
        .collect()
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
