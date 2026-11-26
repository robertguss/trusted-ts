//! SQLite WAL persistence and crash-recovery planner (`contract/boxes.md` §6.9, §8).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

use super::json::quoted;
use super::path::{beside, settled};

#[derive(Clone, Debug)]
pub struct SnapshotRow {
    pub process: String,
    pub snap_seq: u64,
    pub kind: String,
    pub cap: Option<u64>,
    pub state_json: String,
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
    unprunable: HashSet<String>,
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
    effect_json    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_wal_turns_proc_seq ON wal_turns(process, seq);
CREATE INDEX IF NOT EXISTS idx_wal_turns_wf_seq ON wal_turns(workflow_id, seq);

CREATE TABLE IF NOT EXISTS wal_snapshots (
    process        TEXT NOT NULL,
    snap_seq       INTEGER NOT NULL,
    kind           TEXT NOT NULL,
    cap            INTEGER,
    state_json     TEXT NOT NULL,
    PRIMARY KEY (process, snap_seq)
);
";

impl WalStore {
    pub fn open(path: &Path) -> Result<Self, String> {
        let conn = Connection::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| format!("{}: {e}", path.display()))?;
        conn.pragma_update(None, "synchronous", "FULL")
            .map_err(|e| format!("{}: {e}", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        conn.execute_batch(SCHEMA)
            .map_err(|e| format!("{}: {e}", path.display()))?;

        let max_wf: Option<i64> = conn
            .query_row("SELECT MAX(workflow_id) FROM wal_turns", [], |r| r.get(0))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        let next_workflow = max_wf.map_or(1, |m| (m.max(0) as u64) + 1);

        Ok(WalStore {
            path: path.to_path_buf(),
            conn,
            turns_since_snap: HashMap::new(),
            last_seq: HashMap::new(),
            last_snap_seq: HashMap::new(),
            unprunable: HashSet::new(),
            next_workflow,
        })
    }

    pub fn alloc_workflow(&mut self) -> u64 {
        let id = self.next_workflow;
        self.next_workflow += 1;
        id
    }

    pub(crate) fn disk_bytes(&self) -> u64 {
        let main_bytes = fs::metadata(&self.path).map_or(0, |m| m.len());
        let wal_bytes = fs::metadata(beside(&self.path, "-wal")).map_or(0, |m| m.len());
        let shm_bytes = fs::metadata(beside(&self.path, "-shm")).map_or(0, |m| m.len());
        main_bytes + wal_bytes + shm_bytes
    }

    pub(crate) fn counts(&self) -> (u64, u64) {
        let turns: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM wal_turns", [], |r| r.get(0))
            .unwrap_or(0);
        let snapshots: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM wal_snapshots", [], |r| r.get(0))
            .unwrap_or(0);
        (turns.max(0) as u64, snapshots.max(0) as u64)
    }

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
        let cap_i64 = cap.map(|c| c as i64);
        self.conn
            .execute(
                "INSERT INTO wal_turns (workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    workflow_id as i64,
                    process,
                    kind,
                    cap_i64,
                    envelope_json,
                    effect_kind,
                    effect_json
                ],
            )
            .map_err(|e| format!("wal write failed: {e}"))?;
        let seq = self.conn.last_insert_rowid() as u64;
        self.last_seq.insert(process.to_string(), seq);
        *self
            .turns_since_snap
            .entry(process.to_string())
            .or_insert(0) += 1;
        Ok(seq)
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

    pub fn save_snapshot(
        &mut self,
        process: &str,
        snap_seq: u64,
        kind: &str,
        cap: Option<u64>,
        state_json: &str,
    ) -> Result<(), String> {
        let cap_i64 = cap.map(|c| c as i64);
        self.conn
            .execute(
                "INSERT OR REPLACE INTO wal_snapshots (process, snap_seq, kind, cap, state_json)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![process, snap_seq as i64, kind, cap_i64, state_json],
            )
            .map_err(|e| format!("snapshot write failed: {e}"))?;
        self.turns_since_snap.insert(process.to_string(), 0);
        self.last_snap_seq.insert(process.to_string(), snap_seq);
        self.unprunable.remove(process);
        Ok(())
    }

    pub fn load_recovery_plan(&mut self) -> Result<RecoveryPlan, String> {
        let mut snapshots: HashMap<String, SnapshotRow> = HashMap::new();
        {
            let mut stmt = self
                .conn
                .prepare(
                    "SELECT s.process, s.snap_seq, s.kind, s.cap, s.state_json
                     FROM wal_snapshots s
                     INNER JOIN (
                         SELECT process, MAX(snap_seq) AS max_seq
                         FROM wal_snapshots
                         GROUP BY process
                     ) m ON s.process = m.process AND s.snap_seq = m.max_seq",
                )
                .map_err(|e| e.to_string())?;
            let rows = stmt
                .query_map([], |r| {
                    Ok(SnapshotRow {
                        process: r.get(0)?,
                        snap_seq: r.get::<_, i64>(1)? as u64,
                        kind: r.get(2)?,
                        cap: r.get::<_, Option<i64>>(3)?.map(|c| c as u64),
                        state_json: r.get(4)?,
                    })
                })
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

    pub(crate) fn prune_online(&mut self) -> Result<(u64, u64, u64, u64), String> {
        let (compacted_turns, compacted_snapshots, retained_turns, retained_snapshots) = {
            let tx = self
                .conn
                .transaction()
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            let mut snaps_by_proc: BTreeMap<String, Vec<SnapshotRow>> = BTreeMap::new();
            {
                let mut stmt = tx
                    .prepare(
                        "SELECT process, snap_seq, kind, cap, state_json
                         FROM wal_snapshots
                         ORDER BY process ASC, snap_seq ASC",
                    )
                    .map_err(|e| format!("{}: {e}", self.path.display()))?;
                let rows = stmt
                    .query_map([], |r| {
                        Ok(SnapshotRow {
                            process: r.get(0)?,
                            snap_seq: r.get::<_, i64>(1)? as u64,
                            kind: r.get(2)?,
                            cap: r.get::<_, Option<i64>>(3)?.map(|c| c as u64),
                            state_json: r.get(4)?,
                        })
                    })
                    .map_err(|e| format!("{}: {e}", self.path.display()))?;
                for row in rows {
                    let s = row.map_err(|e| format!("{}: {e}", self.path.display()))?;
                    snaps_by_proc.entry(s.process.clone()).or_default().push(s);
                }
            }

            let all_turns = query_all_turns(&tx, None)?;
            let pending_wfs = compute_pending_workflows(&all_turns);
            let pending_wf_ids: HashSet<u64> = pending_wfs.iter().map(|w| w.workflow_id).collect();
            let mut min_pending_seq: HashMap<String, u64> = HashMap::new();
            let mut turns_by_proc: BTreeMap<String, Vec<&TurnRow>> = BTreeMap::new();
            for t in &all_turns {
                if pending_wf_ids.contains(&t.workflow_id) {
                    min_pending_seq
                        .entry(t.process.clone())
                        .and_modify(|cur| *cur = (*cur).min(t.seq))
                        .or_insert(t.seq);
                }
                turns_by_proc.entry(t.process.clone()).or_default().push(t);
            }

            let mut compacted_snapshots: u64 = 0;
            let mut compacted_turns: u64 = 0;
            for (proc_name, snaps) in &snaps_by_proc {
                if self.unprunable.contains(proc_name) || snaps.is_empty() {
                    continue;
                }
                let watermark = match min_pending_seq.get(proc_name) {
                    Some(&min_wf) => snaps
                        .iter()
                        .rev()
                        .find(|s| s.snap_seq < min_wf)
                        .map(|s| s.snap_seq),
                    None => snaps.last().map(|s| s.snap_seq),
                };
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
                            .map_err(|e| format!("{}: {e}", self.path.display()))?;
                        compacted_snapshots += deleted as u64;
                    }
                }
                if let Some(watermark_seq) = watermark
                    && let Some(proc_turns) = turns_by_proc.get(proc_name)
                {
                    for t in proc_turns {
                        if t.seq <= watermark_seq && !pending_wf_ids.contains(&t.workflow_id) {
                            let deleted = tx
                                .execute(
                                    "DELETE FROM wal_turns WHERE seq = ?1",
                                    params![t.seq as i64],
                                )
                                .map_err(|e| format!("{}: {e}", self.path.display()))?;
                            compacted_turns += deleted as u64;
                        }
                    }
                }
            }

            let retained_turns: i64 = tx
                .query_row("SELECT COUNT(*) FROM wal_turns", [], |r| r.get(0))
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            let retained_snapshots: i64 = tx
                .query_row("SELECT COUNT(*) FROM wal_snapshots", [], |r| r.get(0))
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            tx.commit()
                .map_err(|e| format!("{}: {e}", self.path.display()))?;
            (
                compacted_turns,
                compacted_snapshots,
                retained_turns.max(0) as u64,
                retained_snapshots.max(0) as u64,
            )
        };
        self.conn
            .execute_batch("PRAGMA wal_checkpoint(PASSIVE);")
            .map_err(|e| format!("{}: {e}", self.path.display()))?;
        Ok((
            compacted_turns,
            compacted_snapshots,
            retained_turns,
            retained_snapshots,
        ))
    }
}

pub(crate) fn compute_pending_workflows(all_turns: &[TurnRow]) -> Vec<PendingWorkflow> {
    let mut by_workflow: BTreeMap<u64, Vec<&TurnRow>> = BTreeMap::new();
    for turn in all_turns {
        by_workflow.entry(turn.workflow_id).or_default().push(turn);
    }
    let mut pending_workflows = Vec::new();
    for (workflow_id, turns) in by_workflow {
        let mut stack: Vec<OpenStep> = Vec::new();
        for turn in turns {
            match turn.effect_kind.as_str() {
                "reply" | "stop" | "ended" => {
                    if stack.last().is_some_and(|top| top.process == turn.process) {
                        stack.pop();
                    }
                }
                "ask" | "http" | "timer" | "peer" => {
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
            pending_workflows.push(PendingWorkflow { workflow_id, stack });
        }
    }
    pending_workflows
}

fn extract_tag_raw(effect_json: &str) -> Option<String> {
    let parsed = super::json::Json::parse(effect_json, super::json::DEPTH)?;
    Some(parsed.get("tag")?.raw.to_string())
}

pub(crate) fn query_all_turns(
    conn: &Connection,
    max_seq: Option<u64>,
) -> Result<Vec<TurnRow>, String> {
    let limit = max_seq.unwrap_or(i64::MAX as u64) as i64;
    let mut stmt = conn
        .prepare(
            "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json
             FROM wal_turns
             WHERE seq <= ?1
             ORDER BY seq ASC",
        )
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map(params![limit], |r| {
            Ok(TurnRow {
                seq: r.get::<_, i64>(0)? as u64,
                workflow_id: r.get::<_, i64>(1)? as u64,
                process: r.get(2)?,
                kind: r.get(3)?,
                cap: r.get::<_, Option<i64>>(4)?.map(|c| c as u64),
                envelope_json: r.get(5)?,
                effect_kind: r.get(6)?,
                effect_json: r.get(7)?,
            })
        })
        .map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(|e| e.to_string())?);
    }
    Ok(out)
}

pub type ProcessPlan = (Option<SnapshotRow>, Vec<TurnRow>);

pub(crate) fn validate_wal_schema(conn: &Connection, path: &Path) -> Result<(), String> {
    let count: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('wal_turns', 'wal_snapshots')",
            [],
            |r| r.get(0),
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
    if count != 2 {
        return Err(format!("{}: not a tts-box WAL database", path.display()));
    }
    let check: String = conn
        .query_row("PRAGMA quick_check(1)", [], |r| r.get(0))
        .map_err(|e| format!("{}: {e}", path.display()))?;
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
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        validate_wal_schema(&conn, path)?;
        Ok(ReadOnlyWal { conn })
    }

    pub fn max_seq(&self) -> Result<u64, String> {
        let max_s: i64 = self
            .conn
            .query_row(
                "SELECT MAX(s) FROM (
                    SELECT COALESCE(MAX(seq), 0) AS s FROM wal_turns
                    UNION ALL
                    SELECT COALESCE(MAX(snap_seq), 0) AS s FROM wal_snapshots
                )",
                [],
                |r| r.get(0),
            )
            .map_err(|e| e.to_string())?;
        Ok(max_s.max(0) as u64)
    }

    pub fn processes_up_to(&self, target_seq: u64) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare(
                "SELECT process FROM wal_turns WHERE seq <= ?1
                 UNION
                 SELECT process FROM wal_snapshots WHERE snap_seq <= ?1
                 ORDER BY process ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![target_seq as i64], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?;
        let mut names = Vec::new();
        for r in rows {
            names.push(r.map_err(|e| e.to_string())?);
        }
        Ok(names)
    }

    pub fn process_plan(
        &self,
        process: &str,
        target_seq: u64,
    ) -> Result<Option<ProcessPlan>, String> {
        let snap: Option<SnapshotRow> = self
            .conn
            .query_row(
                "SELECT process, snap_seq, kind, cap, state_json
                 FROM wal_snapshots
                 WHERE process = ?1 AND snap_seq <= ?2
                 ORDER BY snap_seq DESC
                 LIMIT 1",
                params![process, target_seq as i64],
                |r| {
                    Ok(SnapshotRow {
                        process: r.get(0)?,
                        snap_seq: r.get::<_, i64>(1)? as u64,
                        kind: r.get(2)?,
                        cap: r.get::<_, Option<i64>>(3)?.map(|c| c as u64),
                        state_json: r.get(4)?,
                    })
                },
            )
            .optional()
            .map_err(|e| e.to_string())?;

        let after_seq = snap.as_ref().map_or(0, |s| s.snap_seq);
        let mut stmt = self
            .conn
            .prepare(
                "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json
                 FROM wal_turns
                 WHERE process = ?1 AND seq > ?2 AND seq <= ?3
                 ORDER BY seq ASC",
            )
            .map_err(|e| e.to_string())?;
        let rows = stmt
            .query_map(params![process, after_seq as i64, target_seq as i64], |r| {
                Ok(TurnRow {
                    seq: r.get::<_, i64>(0)? as u64,
                    workflow_id: r.get::<_, i64>(1)? as u64,
                    process: r.get(2)?,
                    kind: r.get(3)?,
                    cap: r.get::<_, Option<i64>>(4)?.map(|c| c as u64),
                    envelope_json: r.get(5)?,
                    effect_kind: r.get(6)?,
                    effect_json: r.get(7)?,
                })
            })
            .map_err(|e| e.to_string())?;
        let mut turns = Vec::new();
        for r in rows {
            turns.push(r.map_err(|e| e.to_string())?);
        }
        if snap.is_none() && turns.is_empty() {
            return Ok(None);
        }
        Ok(Some((snap, turns)))
    }
}

pub(crate) fn wal_status(path: &Path) -> Result<String, String> {
    let ro = ReadOnlyWal::open(path)?;
    let (turns, latest_seq): (i64, i64) = ro
        .conn
        .query_row(
            "SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM wal_turns",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let snapshots: i64 = ro
        .conn
        .query_row("SELECT COUNT(*) FROM wal_snapshots", [], |r| r.get(0))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let all_turns = query_all_turns(&ro.conn, None)?;
    let pending = compute_pending_workflows(&all_turns).len();
    let main_bytes = fs::metadata(path)
        .map_err(|e| format!("{}: {e}", path.display()))?
        .len();
    let wal_bytes = fs::metadata(beside(path, "-wal")).map_or(0, |m| m.len());
    let shm_bytes = fs::metadata(beside(path, "-shm")).map_or(0, |m| m.len());
    let bytes = main_bytes + wal_bytes + shm_bytes;
    Ok(format!(
        r#"{{"turns":{turns},"snapshots":{snapshots},"pendingWorkflows":{pending},"latestSeq":{latest_seq},"bytes":{bytes}}}"#
    ))
}

pub(crate) fn wal_backup(db_raw: &str, dest_raw: &str) -> Result<String, String> {
    let db_path = Path::new(db_raw);
    let dest_path = Path::new(dest_raw);
    if !db_path.is_file() {
        return Err(format!(
            "{}: database file does not exist",
            db_path.display()
        ));
    }
    if fs::symlink_metadata(dest_path).is_ok() {
        return Err(format!(
            "{}: destination already exists",
            dest_path.display()
        ));
    }
    let cwd = std::env::current_dir().map_err(|e| e.to_string())?;
    let abs_db = cwd.join(db_path);
    let abs_dest = cwd.join(dest_path);
    if settled(&abs_db) == settled(&abs_dest) {
        return Err(format!(
            "{}: destination resolves to source database",
            dest_path.display()
        ));
    }
    let Some(parent) = abs_dest.parent() else {
        return Err(format!(
            "{}: destination has no parent folder",
            dest_path.display()
        ));
    };
    if !parent.is_dir() {
        return Err(format!(
            "{}: parent folder does not exist",
            dest_path.display()
        ));
    }
    let dest_sql = abs_dest.to_str().ok_or_else(|| {
        format!(
            "{}: destination path is not valid UTF-8",
            dest_path.display()
        )
    })?;

    let src_conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .or_else(|_| {
        Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
    })
    .map_err(|e| format!("{}: {e}", db_path.display()))?;
    src_conn
        .busy_timeout(std::time::Duration::from_secs(5))
        .map_err(|e| format!("{}: {e}", db_path.display()))?;
    validate_wal_schema(&src_conn, db_path)?;

    if let Err(e) = src_conn.execute("VACUUM INTO ?1", params![dest_sql]) {
        let _ = fs::remove_file(dest_path);
        return Err(format!("{}: {e}", dest_path.display()));
    }
    drop(src_conn);

    let verify = ReadOnlyWal::open(dest_path)?;
    let turns: i64 = verify
        .conn
        .query_row("SELECT COUNT(*) FROM wal_turns", [], |r| r.get(0))
        .map_err(|e| format!("{}: {e}", dest_path.display()))?;
    let snapshots: i64 = verify
        .conn
        .query_row("SELECT COUNT(*) FROM wal_snapshots", [], |r| r.get(0))
        .map_err(|e| format!("{}: {e}", dest_path.display()))?;
    let bytes = fs::metadata(dest_path)
        .map_err(|e| format!("{}: {e}", dest_path.display()))?
        .len();
    Ok(format!(
        r#"{{"source":{},"dest":{},"bytes":{bytes},"turns":{turns},"snapshots":{snapshots}}}"#,
        quoted(db_raw),
        quoted(dest_raw),
    ))
}
