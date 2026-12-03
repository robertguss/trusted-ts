//! Read-only SQLite WAL reader, status/backup helpers, and strict tamper-detecting verifier (`contract/boxes.md` §8).

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, params};

use crate::chain::{ChainVerdict, SnapHashView, TurnHashView, has_column};
use crate::json_scan::{disk_bytes, quoted, settled};
use crate::store::{
    ProcessPlan, SnapshotRow, TurnRow, map_snapshot_row, map_turn_row, path_err,
    pending_workflow_ids_from_meta, query_turn_meta, table_counts, validate_wal_schema,
};

/// Unified read-only SQLite WAL reader used by `replay`, `wal status`, `wal backup`, `tts-dx`, and `tts-studio`.
pub struct WalReader {
    path: PathBuf,
    conn: Connection,
}

impl WalReader {
    /// Opens `<path>` read-only and verifies `wal_turns`/`wal_snapshots` schema plus `PRAGMA quick_check(1)`.
    pub fn open(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Err(format!("{}: database file does not exist", path.display()));
        }
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags).map_err(path_err(path))?;
        validate_wal_schema(&conn, path)?;
        Ok(Self {
            path: path.to_path_buf(),
            conn,
        })
    }

    /// Returns the highest sequence number across `wal_turns` and `wal_snapshots`.
    pub fn max_seq(&self) -> Result<u64, String> {
        let sql = "SELECT MAX(s) FROM (SELECT COALESCE(MAX(seq), 0) AS s FROM wal_turns UNION ALL SELECT COALESCE(MAX(snap_seq), 0) AS s FROM wal_snapshots)";
        let max_s: i64 = self
            .conn
            .query_row(sql, [], |r| r.get(0))
            .map_err(|e| e.to_string())?;
        Ok(max_s.max(0) as u64)
    }

    /// Returns distinct sorted process names recorded at or before `target_seq`.
    pub fn processes_up_to(&self, target_seq: u64) -> Result<Vec<String>, String> {
        let sql = "SELECT process FROM wal_turns WHERE seq <= ?1 UNION SELECT process FROM wal_snapshots WHERE snap_seq <= ?1 ORDER BY process ASC";
        let mut stmt = self.conn.prepare(sql).map_err(|e| e.to_string())?;
        stmt.query_map(params![target_seq as i64], |r| r.get::<_, String>(0))
            .map_err(|e| e.to_string())?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| e.to_string())
    }

    /// Loads the latest snapshot at or before `target_seq` and all turns after it through `target_seq`.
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

    /// Loads recorded WAL turns filtered optionally by process and maximum sequence.
    pub fn load_turns(
        &self,
        process: Option<&str>,
        max_seq: Option<u64>,
    ) -> Result<Vec<TurnRow>, String> {
        let limit = max_seq.unwrap_or(i64::MAX as u64) as i64;
        let has_hash = has_column(&self.conn, "wal_turns", "row_hash");
        let cols = if has_hash {
            "seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash"
        } else {
            "seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json"
        };
        if let Some(p) = process {
            let sql = format!(
                "SELECT {cols} FROM wal_turns WHERE process = ?1 AND seq <= ?2 ORDER BY seq ASC"
            );
            let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = st
                .query_map(params![p, limit], map_turn_row)
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())
        } else {
            let sql = format!("SELECT {cols} FROM wal_turns WHERE seq <= ?1 ORDER BY seq ASC");
            let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
            let rows = st
                .query_map(params![limit], map_turn_row)
                .map_err(|e| e.to_string())?;
            rows.collect::<Result<Vec<_>, _>>()
                .map_err(|e| e.to_string())
        }
    }

    /// Loads snapshots grouped by process in ascending `snap_seq` order.
    pub fn load_snapshots(
        &self,
        process: Option<&str>,
    ) -> Result<BTreeMap<String, Vec<SnapshotRow>>, String> {
        let has_hash = has_column(&self.conn, "wal_snapshots", "turn_hash");
        let cols = if has_hash {
            "process, snap_seq, kind, cap, state_json, turn_hash, schema_hash"
        } else {
            "process, snap_seq, kind, cap, state_json"
        };
        let mut by_proc: BTreeMap<String, Vec<SnapshotRow>> = BTreeMap::new();
        if let Some(p) = process {
            let sql = format!(
                "SELECT {cols} FROM wal_snapshots WHERE process = ?1 ORDER BY snap_seq ASC"
            );
            let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
            for row in st
                .query_map(params![p], map_snapshot_row)
                .map_err(|e| e.to_string())?
            {
                let s = row.map_err(|e| e.to_string())?;
                by_proc.entry(s.process.clone()).or_default().push(s);
            }
        } else {
            let sql =
                format!("SELECT {cols} FROM wal_snapshots ORDER BY process ASC, snap_seq ASC");
            let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
            for row in st
                .query_map([], map_snapshot_row)
                .map_err(|e| e.to_string())?
            {
                let s = row.map_err(|e| e.to_string())?;
                by_proc.entry(s.process.clone()).or_default().push(s);
            }
        }
        Ok(by_proc)
    }

    /// Loads the single turn matching `seq`, if present.
    pub fn turn_by_seq(&self, seq: u64) -> Result<Option<TurnRow>, String> {
        let has_hash = has_column(&self.conn, "wal_turns", "row_hash");
        let cols = if has_hash {
            "seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash"
        } else {
            "seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json"
        };
        let sql = format!("SELECT {cols} FROM wal_turns WHERE seq = ?1");
        let mut st = self.conn.prepare(&sql).map_err(|e| e.to_string())?;
        st.query_row(params![seq as i64], map_turn_row)
            .optional()
            .map_err(|e| e.to_string())
    }

    /// Computes the canonical `tts-box wal status` JSON line without mutating `<db>`.
    pub fn status_json(&self) -> Result<String, String> {
        let err = path_err(&self.path);
        let (turns, latest_seq, snapshots): (i64, i64, i64) = self
            .conn
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(seq), 0), (SELECT COUNT(*) FROM wal_snapshots) FROM wal_turns",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .map_err(err)?;
        let pending = pending_workflow_ids_from_meta(&query_turn_meta(&self.conn)?).len();
        let _ = fs::metadata(&self.path).map_err(|e| format!("{}: {e}", self.path.display()))?;
        let bytes = disk_bytes(&self.path);
        Ok(format!(
            r#"{{"turns":{turns},"snapshots":{snapshots},"pendingWorkflows":{pending},"latestSeq":{latest_seq},"bytes":{bytes}}}"#
        ))
    }

    /// Performs an online atomic SQLite `VACUUM INTO` backup of `db_raw` to `dest_raw`.
    pub fn backup(db_raw: &str, dest_raw: &str) -> Result<String, String> {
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
            .busy_timeout(Duration::from_secs(5))
            .map_err(&db_err)?;
        validate_wal_schema(&src_conn, db_path)?;
        if let Err(e) = src_conn.execute("VACUUM INTO ?1", params![dest_sql]) {
            let _ = fs::remove_file(dest_path);
            return Err(format!("{}: {e}", dest_path.display()));
        }
        drop(src_conn);
        let verify = Self::open(dest_path)?;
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
}

/// Result of opening a WAL database for strict `tts-box wal verify` inspection.
pub enum StrictIntegrity {
    /// Both required tables exist (`PRAGMA integrity_check` verdict in `integrity`).
    Ready {
        reader: StrictVerifyReader,
        integrity: String,
    },
    /// Database opened, but integrity check errored or required WAL tables are missing (exit `1`).
    Broken { integrity: String },
}

/// Strictly un-smoothed WAL verifier honoring `ORDER BY rowid ASC` and signed column checks.
pub struct StrictVerifyReader {
    conn: Connection,
}

impl StrictVerifyReader {
    /// Opens `<db_path>` read-only, runs full `PRAGMA integrity_check`, and checks WAL tables.
    ///
    /// Returns `Err` (caller exits `2`) only on missing/unreadable files or `NotADatabase`/`CannotOpen`.
    pub fn open(db_path: &Path, errors: &mut Vec<String>) -> Result<StrictIntegrity, String> {
        if !db_path.is_file() {
            return Err(format!(
                "{}: database file does not exist",
                db_path.display()
            ));
        }
        File::open(db_path).map_err(|e| format!("{}: {e}", db_path.display()))?;
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("{}: {e}", db_path.display()))?;
        let check_res: Result<Vec<String>, _> = conn
            .prepare("PRAGMA integrity_check")
            .and_then(|mut s| s.query_map([], |r| r.get(0))?.collect());
        let integrity = match check_res {
            Ok(rows) if rows.len() == 1 && rows[0] == "ok" => "ok".to_string(),
            Ok(rows) => {
                let msg = if rows.is_empty() {
                    "empty integrity_check result".into()
                } else {
                    rows.join("; ")
                };
                errors.push(format!("SQLite integrity_check failed: {msg}"));
                msg
            }
            Err(e) => {
                if matches!(
                    e.sqlite_error_code(),
                    Some(ErrorCode::NotADatabase | ErrorCode::CannotOpen)
                ) {
                    return Err(format!("{}: {e}", db_path.display()));
                }
                let msg = e.to_string();
                errors.push(format!("SQLite integrity_check error: {msg}"));
                return Ok(StrictIntegrity::Broken { integrity: msg });
            }
        };
        let tables: i64 = match conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type='table' AND name IN ('wal_turns', 'wal_snapshots')",
            [],
            |r| r.get(0),
        ) {
            Ok(n) => n,
            Err(e) => {
                errors.push(format!("failed reading sqlite_master: {e}"));
                return Ok(StrictIntegrity::Broken { integrity });
            }
        };
        if tables != 2 {
            errors.push(format!(
                "{}: missing wal_turns or wal_snapshots table",
                db_path.display()
            ));
            return Ok(StrictIntegrity::Broken { integrity });
        }
        Ok(StrictIntegrity::Ready {
            reader: Self { conn },
            integrity,
        })
    }

    /// Reads raw rows via `ORDER BY rowid ASC` so non-monotonic or negative tampered values surface.
    pub fn read_turns_and_snapshots(
        &self,
        errors: &mut Vec<String>,
    ) -> (Vec<TurnRow>, Vec<SnapshotRow>) {
        let (mut turns, mut prev_seq, mut snaps) = (Vec::new(), 0u64, Vec::new());
        let has_turn_hash = has_column(&self.conn, "wal_turns", "row_hash");
        let turns_sql = if has_turn_hash {
            "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json, prev_hash, row_hash FROM wal_turns ORDER BY rowid ASC"
        } else {
            "SELECT seq, workflow_id, process, kind, cap, envelope_json, effect_kind, effect_json FROM wal_turns ORDER BY rowid ASC"
        };
        read_table(&self.conn, "wal_turns", turns_sql, errors, |r, errs| {
            let (raw_seq, raw_wf): (i64, i64) = (r.get(0)?, r.get(1)?);
            let (process, kind, raw_cap): (String, String, Option<i64>) =
                (r.get(2)?, r.get(3)?, r.get(4)?);
            let (envelope_json, effect_kind, effect_json) = (r.get(5)?, r.get(6)?, r.get(7)?);
            let (prev_hash, row_hash) = if has_turn_hash {
                (r.get(8).unwrap_or_default(), r.get(9).unwrap_or_default())
            } else {
                (String::new(), String::new())
            };
            if raw_seq < 1 {
                errs.push(format!("invalid non-positive wal_turns.seq {raw_seq}"));
                return Ok(());
            }
            let seq = raw_seq as u64;
            if seq <= prev_seq {
                errs.push(format!(
                    "non-monotonic wal_turns.seq {seq} after {prev_seq}"
                ));
            } else {
                prev_seq = seq;
            }
            if raw_wf < 1 {
                errs.push(format!("turn seq {seq}: invalid workflow_id {raw_wf}"));
            }
            let cap = check_opt_cap(raw_cap, &format!("turn seq {seq}"), errs);
            turns.push(TurnRow {
                seq,
                workflow_id: raw_wf.max(0) as u64,
                process,
                kind,
                cap,
                envelope_json,
                effect_kind,
                effect_json,
                prev_hash,
                row_hash,
            });
            Ok(())
        });
        let has_snap_hash = has_column(&self.conn, "wal_snapshots", "turn_hash");
        let snaps_sql = if has_snap_hash {
            "SELECT process, snap_seq, kind, cap, state_json, turn_hash, schema_hash FROM wal_snapshots ORDER BY process ASC, snap_seq ASC"
        } else {
            "SELECT process, snap_seq, kind, cap, state_json FROM wal_snapshots ORDER BY process ASC, snap_seq ASC"
        };
        read_table(&self.conn, "wal_snapshots", snaps_sql, errors, |r, errs| {
            let (process, raw_seq, kind, raw_cap, state_json): (
                String,
                i64,
                String,
                Option<i64>,
                String,
            ) = (r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?);
            let (turn_hash, schema_hash) = if has_snap_hash {
                (r.get(5).unwrap_or_default(), r.get(6).unwrap_or_default())
            } else {
                (String::new(), String::new())
            };
            if raw_seq < 0 {
                errs.push(format!(
                    "snapshot for {process:?} has negative snap_seq {raw_seq}"
                ));
                return Ok(());
            }
            let cap = check_opt_cap(
                raw_cap,
                &format!("snapshot for {process:?} at seq {raw_seq}"),
                errs,
            );
            snaps.push(SnapshotRow {
                process,
                snap_seq: raw_seq as u64,
                kind,
                cap,
                state_json,
                turn_hash,
                schema_hash,
            });
            Ok(())
        });
        (turns, snaps)
    }

    /// Reads recorded migration markers from `wal_meta`.
    pub fn read_migrations(&self, snaps: &[SnapshotRow]) -> HashMap<String, (u64, u64)> {
        let mut migrations: HashMap<String, (u64, u64)> = HashMap::new();
        let Ok(mut stmt) = self
            .conn
            .prepare("SELECT k, v FROM wal_meta WHERE k LIKE 'migrated:%'")
        else {
            return migrations;
        };
        let Ok(rows) = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))
        else {
            return migrations;
        };
        for (key, value) in rows.flatten() {
            let Some((process, snap_seq)) = key["migrated:".len()..]
                .rsplit_once(':')
                .and_then(|(process, seq)| Some((process, seq.parse::<u64>().ok()?)))
            else {
                continue;
            };
            let last_seq = value
                .rsplit_once('@')
                .and_then(|(_, seq)| seq.parse().ok())
                .unwrap_or(snap_seq);
            let stored = snaps
                .iter()
                .any(|s| s.process == process && s.snap_seq == snap_seq);
            let newest = migrations
                .get(process)
                .is_none_or(|(known, _)| snap_seq > *known);
            if stored && newest {
                migrations.insert(process.to_string(), (snap_seq, last_seq));
            }
        }
        migrations
    }

    /// Validates per-process SHA-256 hash chains across `turns` and `snaps`.
    pub fn verify_hash_chains(
        &self,
        turns: &[TurnRow],
        snaps: &[SnapshotRow],
        errors: &mut Vec<String>,
    ) -> ChainVerdict {
        let turn_views: Vec<TurnHashView<'_>> = turns
            .iter()
            .map(|t| TurnHashView {
                seq: t.seq,
                workflow_id: t.workflow_id,
                process: &t.process,
                kind: &t.kind,
                cap: t.cap,
                envelope_json: &t.envelope_json,
                effect_kind: &t.effect_kind,
                effect_json: &t.effect_json,
                prev_hash: &t.prev_hash,
                row_hash: &t.row_hash,
            })
            .collect();
        let snap_views: Vec<SnapHashView<'_>> = snaps
            .iter()
            .map(|s| SnapHashView {
                process: &s.process,
                snap_seq: s.snap_seq,
                turn_hash: &s.turn_hash,
            })
            .collect();
        ChainVerdict::verify(&self.conn, &turn_views, &snap_views, errors)
    }
}

fn check_opt_cap(raw: Option<i64>, ctx: &str, errors: &mut Vec<String>) -> Option<u64> {
    match raw {
        None => None,
        Some(c) if c >= 1 => Some(c as u64),
        Some(c) => {
            errors.push(format!("{ctx}: invalid cap {c}"));
            None
        }
    }
}

fn read_table(
    conn: &Connection,
    table: &str,
    sql: &str,
    errors: &mut Vec<String>,
    mut on_row: impl FnMut(&rusqlite::Row<'_>, &mut Vec<String>) -> rusqlite::Result<()>,
) {
    let mut stmt = match conn.prepare(sql) {
        Ok(s) => s,
        Err(e) => return errors.push(format!("failed preparing {table} query: {e}")),
    };
    let mut rows = match stmt.query([]) {
        Ok(r) => r,
        Err(e) => return errors.push(format!("failed querying {table}: {e}")),
    };
    loop {
        match rows.next() {
            Ok(Some(r)) => {
                if let Err(e) = on_row(r, errors) {
                    errors.push(format!("failed reading {table} row: {e}"));
                }
            }
            Ok(None) => break,
            Err(e) => {
                errors.push(format!("failed reading {table} row: {e}"));
                break;
            }
        }
    }
}
