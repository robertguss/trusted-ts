//! SQLite WAL persistence and crash-recovery planner (`contract/boxes.md` §6.9, §8).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

mod chain;
mod group;

pub(crate) use chain::{
    SnapHashView, TurnHashView, has_column, verify_hash_chains, write_compaction_anchor,
};

use super::json::quoted;
use super::sandbox::path::{beside, settled};
use chain::{GENESIS_HASH, compute_turn_hash, ensure_v26_columns, load_last_hashes, load_next_seq};

pub(crate) use group::{PendingKvOp, PendingKvOutcome, PendingWalTurn, prefix_upper_bound};
use group::{kv_delete_in, kv_get_in, kv_list_in, kv_op_in, kv_put_in};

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

#[derive(Clone, Debug)]
pub struct OpenStep {
    pub process: String,
    pub effect_kind: String,
    pub effect_json: String,
    pub peer_tag_in_parent: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PendingWorkflow {
    pub workflow_id: u64,
    pub schedule: Option<(String, u64)>,
    pub stack: Vec<OpenStep>,
}

pub struct RecoveryPlan {
    pub snapshots: HashMap<String, SnapshotRow>,
    pub replay_turns: Vec<TurnRow>,
    pub pending_workflows: Vec<PendingWorkflow>,
}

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

fn map_snapshot_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<SnapshotRow> {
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

fn map_turn_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<TurnRow> {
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

pub(crate) fn path_err(path: &Path) -> impl Fn(rusqlite::Error) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

pub(crate) fn wal_disk_bytes(path: &Path) -> u64 {
    ["", "-wal", "-shm"]
        .into_iter()
        .map(|s| {
            let p = if s.is_empty() {
                path.to_path_buf()
            } else {
                beside(path, s)
            };
            fs::metadata(p).map_or(0, |m| m.len())
        })
        .sum()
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

pub(crate) struct PendingTurnIndex<'a> {
    pub(crate) pending_wf_ids: HashSet<u64>,
    pub(crate) pending_actors: HashSet<String>,
    pub(crate) min_pending_seq: HashMap<String, u64>,
    pub(crate) turns_by_proc: BTreeMap<String, Vec<&'a TurnRow>>,
}

pub(crate) fn index_pending_turns(all_turns: &[TurnRow]) -> PendingTurnIndex<'_> {
    let pending_wfs = compute_pending_workflows(all_turns);
    let pending_wf_ids: HashSet<u64> = pending_wfs.iter().map(|w| w.workflow_id).collect();
    let pending_actors: HashSet<String> = pending_wfs
        .iter()
        .flat_map(|w| w.stack.iter().map(|s| s.process.clone()))
        .collect();
    let mut min_pending_seq: HashMap<String, u64> = HashMap::new();
    let mut turns_by_proc: BTreeMap<String, Vec<&TurnRow>> = BTreeMap::new();
    for t in all_turns {
        if pending_wf_ids.contains(&t.workflow_id) {
            min_pending_seq
                .entry(t.process.clone())
                .and_modify(|cur| *cur = (*cur).min(t.seq))
                .or_insert(t.seq);
        }
        turns_by_proc.entry(t.process.clone()).or_default().push(t);
    }
    PendingTurnIndex {
        pending_wf_ids,
        pending_actors,
        min_pending_seq,
        turns_by_proc,
    }
}

pub(crate) fn snapshot_watermark(
    snaps: &[SnapshotRow],
    min_pending_seq: Option<u64>,
) -> Option<u64> {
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

pub(crate) fn prune_turns_under_watermark(
    conn: &Connection,
    path: &Path,
    proc_turns: &[&TurnRow],
    watermark_seq: u64,
    pending_wf_ids: &HashSet<u64>,
) -> Result<u64, String> {
    let err = path_err(path);
    let mut compacted = 0u64;
    for t in proc_turns {
        if t.seq <= watermark_seq && !pending_wf_ids.contains(&t.workflow_id) {
            let deleted = conn
                .execute(
                    "DELETE FROM wal_turns WHERE seq = ?1",
                    params![t.seq as i64],
                )
                .map_err(&err)?;
            compacted += deleted as u64;
        }
    }
    Ok(compacted)
}

fn parse_schedule_envelope(envelope_json: &str) -> Option<(String, u64)> {
    if !envelope_json.starts_with(r#"{"from":"schedule","#) {
        return None;
    }
    let parsed = super::json::Json::parse(envelope_json, super::json::DEPTH)?;
    if parsed.get("from").and_then(super::json::Json::text) != Some("schedule") {
        return None;
    }
    let name = parsed.get("name")?.text()?.to_string();
    let tick = parsed.get("tick")?.whole().filter(|&t| t >= 1)?;
    Some((name, tick))
}

fn load_schedule_ticks(conn: &Connection, path: &Path) -> Result<HashMap<String, u64>, String> {
    let err = |e: rusqlite::Error| format!("{}: {e}", path.display());
    let mut ticks: HashMap<String, u64> = HashMap::new();
    let mut bump = |name: String, tick: u64| {
        ticks
            .entry(name)
            .and_modify(|cur| *cur = (*cur).max(tick))
            .or_insert(tick);
    };
    let mut st = conn
        .prepare("SELECT k, v FROM wal_meta WHERE k LIKE 'schedule:%'")
        .map_err(err)?;
    for row in st
        .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        .map_err(err)?
    {
        let (k, v) = row.map_err(err)?;
        if let (Some(name), Ok(t)) = (k.strip_prefix("schedule:"), v.parse::<u64>())
            && t >= 1
        {
            bump(name.to_string(), t);
        }
    }
    let sql =
        "SELECT envelope_json FROM wal_turns WHERE envelope_json LIKE '{\"from\":\"schedule\",%'";
    let mut st = conn.prepare(sql).map_err(err)?;
    for row in st.query_map([], |r| r.get::<_, String>(0)).map_err(err)? {
        if let Some((name, t)) = parse_schedule_envelope(&row.map_err(err)?) {
            bump(name, t);
        }
    }
    Ok(ticks)
}

impl WalStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        let err = path_err(path);
        let conn = Connection::open(path).map_err(&err)?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(&err)?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(&err)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(&err)?;
        conn.execute_batch(SCHEMA).map_err(&err)?;
        ensure_v26_columns(&conn).map_err(&err)?;

        let max_wf: Option<i64> = conn
            .query_row("SELECT MAX(workflow_id) FROM wal_turns", [], |r| r.get(0))
            .map_err(&err)?;
        let next_workflow = max_wf.map_or(1, |m| (m.max(0) as u64) + 1);
        let next_seq = load_next_seq(&conn).map_err(&err)?;
        let last_hash = load_last_hashes(&conn).map_err(&err)?;
        let schedule_ticks = load_schedule_ticks(&conn, path)?;

        Ok(WalStore {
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

    pub(crate) fn next_schedule_tick(&self, name: &str) -> u64 {
        self.schedule_ticks.get(name).copied().unwrap_or(0) + 1
    }

    pub fn alloc_workflow(&mut self) -> u64 {
        let id = self.next_workflow;
        self.next_workflow += 1;
        id
    }

    pub(crate) fn disk_bytes(&self) -> u64 {
        wal_disk_bytes(&self.path)
    }

    pub(crate) fn counts(&self) -> (u64, u64) {
        let (turns, snapshots) = table_counts(&self.conn).unwrap_or((0, 0));
        (turns.max(0) as u64, snapshots.max(0) as u64)
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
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
        let mut out = self.commit_batch(&[(turn, None)])?;
        Ok(out.pop().expect("single committed turn").0)
    }

    pub(crate) fn commit_batch(
        &mut self,
        items: &[(PendingWalTurn, Option<PendingKvOp>)],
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
        {
            let mut ins = tx.prepare_cached(
                "INSERT INTO wal_turns (seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
            ).map_err(err)?;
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
                let kv_out = kv_op.as_ref().map(|op| kv_op_in(&tx, op)).transpose()?;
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

    pub fn should_snapshot(&self, process: &str, snapshot_every: u64) -> bool {
        self.turns_since_snap.get(process).copied().unwrap_or(0) >= snapshot_every
    }

    pub(crate) fn unensured_seq(&self, process: &str) -> Option<u64> {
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
        let pending_workflows = compute_pending_workflows(&all_turns);

        Ok(RecoveryPlan {
            snapshots,
            replay_turns,
            pending_workflows,
        })
    }

    pub(crate) fn needs_quiesce_snapshot(&self, process: &str, threshold: u64) -> bool {
        !self.unprunable.contains(process)
            && self.turns_since_snap.get(process).copied().unwrap_or(0) >= threshold
    }

    pub(crate) fn prune_online(&mut self) -> Result<(u64, u64, u64, u64), String> {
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

    pub(crate) fn kv_total_bytes(&self) -> Result<u64, String> {
        let bytes: i64 = self
            .conn
            .query_row(
                "SELECT COALESCE(SUM(LENGTH(CAST(k AS BLOB)) + LENGTH(CAST(v AS BLOB))), 0) FROM wal_kv",
                [],
                |r| r.get(0),
            )
            .map_err(|e| format!("wal kv bytes query failed: {e}"))?;
        Ok(bytes.max(0) as u64)
    }

    pub(crate) fn kv_get(&self, store: &str, key: &str) -> Result<Option<String>, String> {
        kv_get_in(&self.conn, store, key)
    }

    pub(crate) fn kv_put(
        &mut self,
        store: &str,
        key: &str,
        value: &str,
        max_keys: u64,
        max_total_bytes: u64,
    ) -> Result<Result<(bool, u64, u64), &'static str>, String> {
        let err = |e: rusqlite::Error| format!("wal kv put failed: {e}");
        let tx = self.conn.transaction().map_err(err)?;
        let out = kv_put_in(&tx, store, key, value, max_keys, max_total_bytes)?;
        if out.is_ok() {
            tx.commit().map_err(err)?;
        }
        Ok(out)
    }

    pub(crate) fn kv_delete(&mut self, store: &str, key: &str) -> Result<Option<u64>, String> {
        let err = |e: rusqlite::Error| format!("wal kv delete failed: {e}");
        let tx = self.conn.transaction().map_err(err)?;
        let out = kv_delete_in(&tx, store, key)?;
        if out.is_some() {
            tx.commit().map_err(err)?;
        }
        Ok(out)
    }

    pub(crate) fn kv_list(
        &self,
        store: &str,
        prefix: &str,
        limit: usize,
    ) -> Result<Vec<String>, String> {
        kv_list_in(&self.conn, store, prefix, limit)
    }
}

pub(crate) fn compute_pending_workflows(all_turns: &[TurnRow]) -> Vec<PendingWorkflow> {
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
                "reply" | "stop" | "ended" => {
                    if stack.last().is_some_and(|top| top.process == turn.process) {
                        stack.pop();
                    }
                }
                "ask" | "http" | "timer" | "peer" | "kv" | "crypto" => {
                    if let Some(top) = stack.last_mut().filter(|t| t.process == turn.process) {
                        top.effect_kind = turn.effect_kind.clone();
                        top.effect_json = turn.effect_json.clone();
                    } else {
                        let peer_tag_in_parent = stack.last().and_then(|parent| {
                            (parent.effect_kind == "peer")
                                .then(|| extract_tag_raw(&parent.effect_json))
                                .flatten()
                        });
                        stack.push(OpenStep {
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
            pending_workflows.push(PendingWorkflow {
                workflow_id,
                schedule,
                stack,
            });
        }
    }
    pending_workflows
}

fn extract_tag_raw(effect_json: &str) -> Option<String> {
    let parsed = super::json::Json::parse(effect_json, super::json::DEPTH)?;
    Some(parsed.get("tag")?.raw.to_string())
}

type TurnMeta = (u64, u64, String, String);

fn query_turn_meta(conn: &Connection) -> Result<Vec<TurnMeta>, String> {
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

fn pending_workflow_ids_from_meta(rows: &[TurnMeta]) -> HashSet<u64> {
    let mut stacks: HashMap<u64, Vec<&str>> = HashMap::new();
    for (_, wf_id, proc_name, eff) in rows {
        let stack = stacks.entry(*wf_id).or_default();
        match eff.as_str() {
            "reply" | "stop" | "ended" if stack.last() == Some(&proc_name.as_str()) => {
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

pub type ProcessPlan = (Option<SnapshotRow>, Vec<TurnRow>);

pub(crate) fn validate_wal_schema(conn: &Connection, path: &Path) -> Result<(), String> {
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

pub struct ReadOnlyWal {
    conn: Connection,
}

impl ReadOnlyWal {
    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Err(format!("{}: database file does not exist", path.display()));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).map_err(path_err(path))?;
        validate_wal_schema(&conn, path)?;
        Ok(ReadOnlyWal { conn })
    }

    pub fn max_seq(&self) -> Result<u64, String> {
        let sql = "SELECT MAX(s) FROM (SELECT COALESCE(MAX(seq), 0) AS s FROM wal_turns UNION ALL SELECT COALESCE(MAX(snap_seq), 0) AS s FROM wal_snapshots)";
        let max_s: i64 = self
            .conn
            .query_row(sql, [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(max_s.max(0) as u64)
    }

    pub fn processes_up_to(&self, target_seq: u64) -> Result<Vec<String>, String> {
        let sql = "SELECT process FROM wal_turns WHERE seq <= ?1 UNION SELECT process FROM wal_snapshots WHERE snap_seq <= ?1 ORDER BY process ASC";
        let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
        stmt.query_map(params![target_seq as i64], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    pub fn process_plan(
        &self,
        process: &str,
        target_seq: u64,
    ) -> Result<Option<ProcessPlan>, String> {
        let snap_sql = if has_column(&self.conn, "wal_snapshots", "turn_hash") {
            "SELECT process, snap_seq, kind, cap, state_json, turn_hash, schema_hash FROM wal_snapshots WHERE process = ?1 AND snap_seq <= ?2 ORDER BY snap_seq DESC LIMIT 1"
        } else {
            "SELECT process, snap_seq, kind, cap, state_json FROM wal_snapshots WHERE process = ?1 AND snap_seq <= ?2 ORDER BY snap_seq DESC LIMIT 1"
        };
        let snap = self
            .conn
            .query_row(
                snap_sql,
                params![process, target_seq as i64],
                map_snapshot_row,
            )
            .optional()
            .map_err(|e| e.to_string())?;
        let after_seq = snap.as_ref().map_or(0, |s| s.snap_seq);
        let turns_sql = if has_column(&self.conn, "wal_turns", "row_hash") {
            "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash FROM wal_turns WHERE process = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq ASC"
        } else {
            "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json FROM wal_turns WHERE process = ?1 AND seq > ?2 AND seq <= ?3 ORDER BY seq ASC"
        };
        let mut stmt = self.conn.prepare(turns_sql).map_err(|e| e.to_string())?;
        let turns = stmt
            .query_map(
                params![process, after_seq as i64, target_seq as i64],
                map_turn_row,
            )
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())?;
        Ok((snap.is_some() || !turns.is_empty()).then_some((snap, turns)))
    }
}

pub(crate) fn wal_status(path: &Path) -> Result<String, String> {
    let ro = ReadOnlyWal::open(path)?;
    let (turns, latest_seq, snapshots): (i64, i64, i64) = ro
        .conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(seq), 0), (SELECT COUNT(*) FROM wal_snapshots) FROM wal_turns",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .map_err(path_err(path))?;
    let pending = pending_workflow_ids_from_meta(&query_turn_meta(&ro.conn)?).len();
    let _ = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let bytes = wal_disk_bytes(path);
    Ok(format!(
        r#"{{"turns":{turns},"snapshots":{snapshots},"pendingWorkflows":{pending},"latestSeq":{latest_seq},"bytes":{bytes}}}"#
    ))
}

pub(crate) fn wal_backup(db_raw: &str, dest_raw: &str) -> Result<String, String> {
    let (db_path, dest_path) = (Path::new(db_raw), Path::new(dest_raw));
    let dest_err = |msg: &str| format!("{}: {msg}", dest_path.display());
    if !db_path.is_file() {
        return Err(format!(
            "{}: database file does not exist",
            db_path.display()
        ));
    }
    if fs::symlink_metadata(dest_path).is_ok() {
        return Err(dest_err("destination already exists"));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let (abs_db, abs_dest) = (cwd.join(db_path), cwd.join(dest_path));
    if settled(&abs_db) == settled(&abs_dest) {
        return Err(dest_err("destination resolves to source database"));
    }
    let parent = abs_dest
        .parent()
        .ok_or_else(|| dest_err("destination has no parent folder"))?;
    if !parent.is_dir() {
        return Err(dest_err("parent folder does not exist"));
    }
    let dest_sql = abs_dest
        .to_str()
        .ok_or_else(|| dest_err("destination path is not valid UTF-8"))?;
    let db_err = path_err(db_path);
    let rw = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let ro = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let src_conn = Connection::open_with_flags(db_path, rw)
        .or_else(|_| Connection::open_with_flags(db_path, ro))
        .map_err(&db_err)?;
    src_conn
        .busy_timeout(std::time::Duration::from_secs(5))
        .map_err(&db_err)?;
    validate_wal_schema(&src_conn, db_path)?;
    if let Err(e) = src_conn.execute("VACUUM INTO ?1", params![dest_sql]) {
        let _ = fs::remove_file(dest_path);
        return Err(format!("{}: {e}", dest_path.display()));
    }
    drop(src_conn);
    let verify = ReadOnlyWal::open(dest_path)?;
    let (turns, snapshots) = table_counts(&verify.conn).map_err(path_err(dest_path))?;
    let bytes = fs::metadata(dest_path)
        .map_err(|e| format!("{}: {e}", dest_path.display()))?
        .len();
    Ok(format!(
        r#"{{"source":{},"dest":{},"bytes":{bytes},"turns":{turns},"snapshots":{snapshots}}}"#,
        quoted(db_raw),
        quoted(dest_raw),
    ))
}

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    use super::{
        GENESIS_HASH, PendingKvOp, PendingKvOutcome, PendingWalTurn, WalStore, query_all_turns,
        wal_backup,
    };

    fn batch_turn(workflow_id: u64, envelope_json: &str) -> PendingWalTurn {
        PendingWalTurn {
            workflow_id,
            process: "worker".to_string(),
            kind: "worker".to_string(),
            cap: None,
            envelope_json: envelope_json.to_string(),
            effect_kind: "kv".to_string(),
            effect_json: r#"{"op":"get","key":"a","tag":"t"}"#.to_string(),
        }
    }

    #[test]
    fn commit_batch_commits_turns_kv_and_schedule_ticks_atomically() {
        let dir = std::env::temp_dir().join(format!("tts-wal-batch-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("batch.db");
        let mut store = WalStore::open(&db).unwrap();
        let put = |key: &str, value: &str| {
            Some(PendingKvOp::Put {
                store: "main".to_string(),
                key: key.to_string(),
                value: value.to_string(),
                max_keys: 1,
                max_total_bytes: 1024,
            })
        };
        let items = vec![
            (
                batch_turn(1, r#"{"from":"schedule","name":"hb","tick":2}"#),
                put("a", "one"),
            ),
            (
                batch_turn(2, r#"{"from":"schedule","name":"hb","tick":1}"#),
                Some(PendingKvOp::Get {
                    store: "main".to_string(),
                    key: "a".to_string(),
                }),
            ),
            (
                batch_turn(3, r#"{"from":"caller","msg":{}}"#),
                put("b", "two"),
            ),
            (
                batch_turn(4, r#"{"from":"caller","msg":{}}"#),
                Some(PendingKvOp::Delete {
                    store: "main".to_string(),
                    key: "a".to_string(),
                }),
            ),
            (
                batch_turn(5, r#"{"from":"caller","msg":{}}"#),
                Some(PendingKvOp::List {
                    store: "main".to_string(),
                    prefix: String::new(),
                    limit: 10,
                }),
            ),
        ];
        let out = store.commit_batch(&items).unwrap();
        assert_eq!(out.len(), 5);
        assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(matches!(
            out[0].1,
            Some(PendingKvOutcome::Put(Ok((false, _, _))))
        ));
        assert!(matches!(
            out[1].1,
            Some(PendingKvOutcome::Get(Some(ref v))) if v == "one"
        ));
        assert!(matches!(
            out[2].1,
            Some(PendingKvOutcome::Put(Err("quota_exceeded")))
        ));
        assert!(matches!(out[3].1, Some(PendingKvOutcome::Delete(Some(_)))));
        assert!(matches!(
            out[4].1,
            Some(PendingKvOutcome::List(ref keys)) if keys.is_empty()
        ));
        assert_eq!(store.next_schedule_tick("hb"), 3);
        assert_eq!(store.kv_get("main", "a").unwrap(), None);
        assert!(store.should_snapshot("worker", 5));
        let plan = store.load_recovery_plan().unwrap();
        assert_eq!(plan.replay_turns.len(), 5);
        assert_eq!(plan.pending_workflows.len(), 5);
        assert_eq!(plan.replay_turns[0].prev_hash, GENESIS_HASH);
        assert!(
            plan.replay_turns
                .windows(2)
                .all(|w| w[1].prev_hash == w[0].row_hash && !w[1].row_hash.is_empty())
        );
        drop(store);
        let mut reopened = WalStore::open(&db).unwrap();
        let next = reopened
            .commit_batch(&[(batch_turn(6, r#"{"from":"caller","msg":{}}"#), None)])
            .unwrap();
        assert_eq!(next[0].0, out[4].0 + 1);
        let tail = query_all_turns(&reopened.conn, None).unwrap();
        assert_eq!(tail[5].prev_hash, tail[4].row_hash);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persists_schedule_high_water_ticks_across_pruning_backup_and_legacy_turns() {
        let dir = std::env::temp_dir().join(format!("tts-wal-sched-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = dir.join("sched.db");
        let bak = dir.join("backup.db");

        {
            let mut store = WalStore::open(&db).unwrap();
            assert_eq!(store.next_schedule_tick("hb"), 1);
            let s1 = store
                .record_turn(
                    1,
                    "worker",
                    "worker",
                    None,
                    r#"{"from":"schedule","name":"hb","tick":1}"#,
                    "reply",
                    "1",
                )
                .unwrap();
            let s2 = store
                .record_turn(
                    2,
                    "worker",
                    "worker",
                    None,
                    r#"{"from":"schedule","name":"hb","tick":4}"#,
                    "reply",
                    "4",
                )
                .unwrap();
            assert_eq!((s1, s2), (1, 2));
            assert_eq!(store.next_schedule_tick("hb"), 5);
            store
                .save_snapshot_with_schema(
                    "worker",
                    s2,
                    "worker",
                    None,
                    r#"{"count":2,"lastTick":4}"#,
                    "",
                )
                .unwrap();
            let (c_turns, _, r_turns, _) = store.prune_online().unwrap();
            assert_eq!((c_turns, r_turns), (2, 0));
        }

        // Even with 0 rows left in `wal_turns`, reopening reads `wal_meta` -> next_tick == 5!
        {
            let store = WalStore::open(&db).unwrap();
            assert_eq!(store.next_schedule_tick("hb"), 5);
            assert_eq!(store.next_schedule_tick("other"), 1);
        }

        // `wal_backup` (`VACUUM INTO`) preserves `wal_meta` too!
        let _ = wal_backup(db.to_str().unwrap(), bak.to_str().unwrap()).unwrap();
        {
            let bak_store = WalStore::open(&bak).unwrap();
            assert_eq!(bak_store.next_schedule_tick("hb"), 5);
        }

        // Legacy fallback: if `wal_meta` entry is absent, `WalStore::open` derives max tick from `wal_turns`.
        {
            let conn = Connection::open(&db).unwrap();
            conn.execute("DELETE FROM wal_meta", []).unwrap();
            conn.execute(
                "INSERT INTO wal_turns (workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json)
                 VALUES (9, 'worker', 'worker', NULL, ?1, 'timer', '{\"afterMs\":50,\"tag\":\"t\"}')",
                params![r#"{"from":"schedule","name":"legacy","tick":9}"#],
            )
            .unwrap();
        }
        {
            let mut store = WalStore::open(&db).unwrap();
            assert_eq!(store.next_schedule_tick("legacy"), 10);
            let plan = store.load_recovery_plan().unwrap();
            assert_eq!(plan.pending_workflows.len(), 1);
            assert_eq!(
                plan.pending_workflows[0].schedule,
                Some(("legacy".to_string(), 9))
            );
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prefix_upper_bound_handles_ascii_surrogate_gap_and_max_scalar() {
        assert_eq!(super::prefix_upper_bound("u:").as_deref(), Some("u;"));
        assert_eq!(
            super::prefix_upper_bound("a\u{D7FF}").as_deref(),
            Some("a\u{E000}")
        );
        assert_eq!(
            super::prefix_upper_bound("a\u{10FFFF}").as_deref(),
            Some("b")
        );
        assert_eq!(super::prefix_upper_bound("\u{10FFFF}"), None);
    }
}
