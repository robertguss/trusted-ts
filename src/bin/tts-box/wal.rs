//! SQLite WAL persistence and crash-recovery planner (`contract/boxes.md` §6.9, §8).

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use rusqlite::{Connection, OpenFlags, OptionalExtension, params};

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
    conn: Connection,
    turns_since_snap: HashMap<String, u64>,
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
            conn,
            turns_since_snap: HashMap::new(),
            next_workflow,
        })
    }

    pub fn alloc_workflow(&mut self) -> u64 {
        let id = self.next_workflow;
        self.next_workflow += 1;
        id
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
        *self
            .turns_since_snap
            .entry(process.to_string())
            .or_insert(0) += 1;
        Ok(seq)
    }

    pub fn should_snapshot(&self, process: &str, snapshot_every: u64) -> bool {
        self.turns_since_snap.get(process).copied().unwrap_or(0) >= snapshot_every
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
        let mut by_workflow: BTreeMap<u64, Vec<TurnRow>> = BTreeMap::new();
        let mut counts_after_snap: HashMap<String, u64> = HashMap::new();

        for turn in all_turns {
            let snap_seq = snapshots.get(&turn.process).map_or(0, |s| s.snap_seq);
            if turn.seq > snap_seq {
                *counts_after_snap.entry(turn.process.clone()).or_insert(0) += 1;
                replay_turns.push(turn.clone());
            }
            by_workflow.entry(turn.workflow_id).or_default().push(turn);
        }
        self.turns_since_snap = counts_after_snap;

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
                    "ask" | "http" | "timer" => {
                        if let Some(top) = stack.last_mut().filter(|t| t.process == turn.process) {
                            top.effect_kind = turn.effect_kind;
                            top.effect_json = turn.effect_json;
                        } else {
                            let peer_tag_in_parent = stack.last().and_then(|parent| {
                                (parent.effect_kind == "peer")
                                    .then(|| extract_tag_raw(&parent.effect_json))
                                    .flatten()
                            });
                            stack.push(OpenStep {
                                process: turn.process,
                                effect_kind: turn.effect_kind,
                                effect_json: turn.effect_json,
                                peer_tag_in_parent,
                            });
                        }
                    }
                    "peer" => {
                        if let Some(top) = stack.last_mut().filter(|t| t.process == turn.process) {
                            top.effect_kind = turn.effect_kind;
                            top.effect_json = turn.effect_json;
                        } else {
                            let peer_tag_in_parent = stack.last().and_then(|parent| {
                                (parent.effect_kind == "peer")
                                    .then(|| extract_tag_raw(&parent.effect_json))
                                    .flatten()
                            });
                            stack.push(OpenStep {
                                process: turn.process,
                                effect_kind: turn.effect_kind,
                                effect_json: turn.effect_json,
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

        Ok(RecoveryPlan {
            snapshots,
            replay_turns,
            pending_workflows,
        })
    }
}

fn extract_tag_raw(effect_json: &str) -> Option<String> {
    let parsed = super::json::Json::parse(effect_json, super::json::DEPTH)?;
    Some(parsed.get("tag")?.raw.to_string())
}

fn query_all_turns(conn: &Connection, max_seq: Option<u64>) -> Result<Vec<TurnRow>, String> {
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

pub struct ReadOnlyWal {
    conn: Connection,
}

impl ReadOnlyWal {
    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.exists() {
            return Err(format!("{}: database file does not exist", path.display()));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("{}: {e}", path.display()))?;
        let has_table: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='wal_turns'",
                [],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if has_table.is_none() {
            return Err(format!("{}: not a tts-box WAL database", path.display()));
        }
        Ok(ReadOnlyWal { conn })
    }

    pub fn max_seq(&self) -> Result<u64, String> {
        let max_s: Option<i64> = self
            .conn
            .query_row("SELECT MAX(seq) FROM wal_turns", [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(max_s.map_or(0, |m| m.max(0) as u64))
    }

    pub fn processes_up_to(&self, target_seq: u64) -> Result<Vec<String>, String> {
        let mut stmt = self
            .conn
            .prepare("SELECT DISTINCT process FROM wal_turns WHERE seq <= ?1 ORDER BY process ASC")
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
