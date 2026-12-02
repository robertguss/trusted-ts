//! Per-process SHA-256 WAL hash chaining, compaction anchors, and tamper verification (`contract/boxes.md` §8.2–§8.3).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;

use rusqlite::{Connection, OptionalExtension, params};

/// Genesis `prev_hash` for the first WAL turn recorded on each process.
pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Outcome of validating per-process SHA-256 WAL hash chains.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChainVerdict {
    /// Every turn hash, `prev_hash` link, compaction anchor, and `chain_head` matches.
    Verified,
    /// Pre-v26 WAL database containing unhashed rows and no hash metadata.
    Legacy,
    /// Hash tampering, break, anchor mismatch, or tail truncation detected.
    Broken,
}

impl ChainVerdict {
    /// Returns the wire string label for `tts-box wal verify --json`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Verified => "verified",
            Self::Legacy => "legacy",
            Self::Broken => "broken",
        }
    }

    /// Validates per-process SHA-256 hash chains and anchors in `conn`.
    pub fn verify(
        conn: &Connection,
        turns: &[TurnHashView<'_>],
        snaps: &[SnapHashView<'_>],
        errors: &mut Vec<String>,
    ) -> Self {
        if !has_column(conn, "wal_turns", "row_hash") {
            return Self::Legacy;
        }
        let heads = load_meta_prefix(conn, "chain_head:");
        let anchors = load_meta_prefix(conn, "chain_anchor:");
        let any_hashed_turn = turns.iter().any(|t| !t.row_hash.is_empty());
        let any_hashed_snap = snaps.iter().any(|s| !s.turn_hash.is_empty());
        if !any_hashed_turn && !any_hashed_snap && heads.is_empty() && anchors.is_empty() {
            return if turns.is_empty() && snaps.is_empty() {
                Self::Verified
            } else {
                Self::Legacy
            };
        }

        let before = errors.len();
        let mut procs: BTreeSet<&str> = BTreeSet::new();
        let mut turns_by_proc: BTreeMap<&str, Vec<&TurnHashView<'_>>> = BTreeMap::new();
        let mut snaps_by_proc: BTreeMap<&str, HashMap<u64, &str>> = BTreeMap::new();
        for t in turns {
            procs.insert(t.process);
            turns_by_proc.entry(t.process).or_default().push(t);
        }
        for s in snaps {
            procs.insert(s.process);
            snaps_by_proc
                .entry(s.process)
                .or_default()
                .insert(s.snap_seq, s.turn_hash);
        }
        for k in heads.keys().chain(anchors.keys()) {
            procs.insert(k.as_str());
        }

        for p in procs {
            let p_snaps = snaps_by_proc.get(p);
            let (anchor_seq, mut expected_prev) = match anchors.get(p) {
                Some(raw) => match raw.split_once(':') {
                    Some((seq_s, hash)) if !hash.is_empty() => match seq_s.parse::<u64>() {
                        Ok(aseq) => {
                            if let Some(s_hash) = p_snaps.and_then(|m| m.get(&aseq)) {
                                if *s_hash != hash {
                                    errors.push(format!(
                                        "hash chain anchor mismatch for {p:?} at seq {aseq}"
                                    ));
                                }
                            } else if aseq > 0 {
                                errors.push(format!(
                                    "missing anchor snapshot for {p:?} at seq {aseq}"
                                ));
                            }
                            (aseq, hash.to_string())
                        }
                        Err(_) => {
                            errors.push(format!("malformed chain_anchor for {p:?}"));
                            (0, GENESIS_HASH.to_string())
                        }
                    },
                    _ => {
                        errors.push(format!("malformed chain_anchor for {p:?}"));
                        (0, GENESIS_HASH.to_string())
                    }
                },
                None => (0, GENESIS_HASH.to_string()),
            };

            let mut seen_turn_hashes: HashMap<u64, &str> = HashMap::new();
            for t in turns_by_proc.get(p).into_iter().flatten() {
                let calc = t.compute_row_hash();
                if t.row_hash != calc {
                    errors.push(format!(
                        "hash chain tamper on {p:?} at seq {}: row_hash mismatch",
                        t.seq
                    ));
                }
                if t.seq > anchor_seq {
                    if t.prev_hash != expected_prev {
                        errors.push(format!(
                            "hash chain break on {p:?} at seq {}: prev_hash mismatch",
                            t.seq
                        ));
                    }
                    expected_prev = t.row_hash.to_string();
                }
                seen_turn_hashes.insert(t.seq, t.row_hash);
            }

            if let Some(sm) = p_snaps {
                for (&sseq, &shash) in sm {
                    if let Some(&thash) = seen_turn_hashes.get(&sseq)
                        && shash != thash
                    {
                        errors.push(format!(
                            "snapshot turn_hash mismatch for {p:?} at seq {sseq}"
                        ));
                    }
                }
            }

            match heads.get(p) {
                Some(head) => {
                    if expected_prev != *head {
                        errors.push(format!(
                            "hash chain tail truncation on {p:?}: tip does not match chain_head"
                        ));
                    }
                }
                None if turns_by_proc.contains_key(p) => {
                    errors.push(format!("missing chain_head metadata for {p:?}"));
                }
                None => {}
            }
        }

        if errors.len() == before {
            Self::Verified
        } else {
            Self::Broken
        }
    }
}

/// Borrowed turn record view used when checking per-process WAL hash chains.
pub struct TurnHashView<'a> {
    pub seq: u64,
    pub workflow_id: u64,
    pub process: &'a str,
    pub kind: &'a str,
    pub cap: Option<u64>,
    pub envelope_json: &'a str,
    pub effect_kind: &'a str,
    pub effect_json: &'a str,
    pub prev_hash: &'a str,
    pub row_hash: &'a str,
}

impl TurnHashView<'_> {
    /// Computes the canonical `tts-wal-turn-v1` SHA-256 hex digest of this turn.
    pub fn compute_row_hash(&self) -> String {
        compute_turn_hash(
            self.prev_hash,
            self.seq,
            self.workflow_id,
            self.process,
            self.kind,
            self.cap,
            self.envelope_json,
            self.effect_kind,
            self.effect_json,
        )
    }
}

/// Borrowed snapshot record view used when checking compaction anchors and snapshot hashes.
pub struct SnapHashView<'a> {
    pub process: &'a str,
    pub snap_seq: u64,
    pub turn_hash: &'a str,
}

#[expect(
    clippy::too_many_arguments,
    reason = "explicit canonical turn fields keep the hashed preimage layout auditable"
)]
pub(crate) fn compute_turn_hash(
    prev_hash: &str,
    seq: u64,
    workflow_id: u64,
    process: &str,
    kind: &str,
    cap: Option<u64>,
    envelope_json: &str,
    effect_kind: &str,
    effect_json: &str,
) -> String {
    let mut buf = String::with_capacity(
        128 + process.len()
            + kind.len()
            + envelope_json.len()
            + effect_kind.len()
            + effect_json.len(),
    );
    let _ = writeln!(buf, "tts-wal-turn-v1");
    let _ = writeln!(buf, "{prev_hash}");
    let _ = writeln!(buf, "{seq}");
    let _ = writeln!(buf, "{workflow_id}");
    let _ = writeln!(buf, "{}:{process}", process.len());
    let _ = writeln!(buf, "{}:{kind}", kind.len());
    match cap {
        Some(c) => {
            let _ = writeln!(buf, "S:{c}");
        }
        None => {
            let _ = writeln!(buf, "N");
        }
    }
    let _ = writeln!(buf, "{}:{envelope_json}", envelope_json.len());
    let _ = writeln!(buf, "{}:{effect_kind}", effect_kind.len());
    let _ = write!(buf, "{}:{effect_json}", effect_json.len());
    tts_kernel::crypto::sha256_hex(buf.as_bytes())
}

pub(crate) fn has_column(conn: &Connection, table: &str, col: &str) -> bool {
    let sql = format!("PRAGMA table_info({table})");
    conn.prepare(&sql)
        .and_then(|mut s| {
            let mut rows = s.query([])?;
            while let Some(r) = rows.next()? {
                if r.get::<_, String>(1)? == col {
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .unwrap_or(false)
}

pub(crate) fn ensure_v26_columns(conn: &Connection) -> Result<(), rusqlite::Error> {
    for (table, col) in [
        ("wal_turns", "prev_hash"),
        ("wal_turns", "row_hash"),
        ("wal_snapshots", "turn_hash"),
        ("wal_snapshots", "schema_hash"),
    ] {
        if !has_column(conn, table, col) {
            conn.execute(
                &format!("ALTER TABLE {table} ADD COLUMN {col} TEXT NOT NULL DEFAULT ''"),
                [],
            )?;
        }
    }
    Ok(())
}

pub(crate) fn load_last_hashes(
    conn: &Connection,
) -> Result<HashMap<String, String>, rusqlite::Error> {
    let mut out = HashMap::new();
    let mut st = conn.prepare("SELECT k, v FROM wal_meta WHERE k LIKE 'chain_head:%'")?;
    for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
        let (k, v) = row?;
        if let Some(proc_name) = k.strip_prefix("chain_head:")
            && !v.is_empty()
        {
            out.insert(proc_name.to_string(), v);
        }
    }
    if has_column(conn, "wal_turns", "row_hash") {
        let mut st = conn.prepare(
            "SELECT t.process, t.row_hash FROM wal_turns t
             INNER JOIN (SELECT process, MAX(seq) AS max_seq FROM wal_turns GROUP BY process) m
             ON t.process = m.process AND t.seq = m.max_seq",
        )?;
        for row in st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))? {
            let (p, h) = row?;
            if !h.is_empty() {
                out.entry(p).or_insert(h);
            }
        }
    }
    Ok(out)
}

pub(crate) fn load_next_seq(conn: &Connection) -> Result<u64, rusqlite::Error> {
    let mut max_s: u64 = conn
        .query_row(
            "SELECT MAX(s) FROM (
                SELECT COALESCE(MAX(seq), 0) AS s FROM wal_turns
                UNION ALL
                SELECT COALESCE(MAX(snap_seq), 0) AS s FROM wal_snapshots
            )",
            [],
            |r| r.get::<_, i64>(0),
        )?
        .max(0) as u64;
    if let Some(meta_seq) = conn
        .query_row("SELECT v FROM wal_meta WHERE k = 'last_seq'", [], |r| {
            r.get::<_, String>(0)
        })
        .optional()?
        && let Ok(n) = meta_seq.parse::<u64>()
    {
        max_s = max_s.max(n);
    }
    Ok(max_s + 1)
}

pub(crate) fn write_compaction_anchor(
    conn: &Connection,
    proc_name: &str,
    watermark_seq: u64,
    turn_hash: &str,
) -> Result<(), rusqlite::Error> {
    if turn_hash.is_empty() {
        return Ok(());
    }
    conn.execute(
        "INSERT OR REPLACE INTO wal_meta (k, v) VALUES (?1, ?2)",
        params![
            format!("chain_anchor:{proc_name}"),
            format!("{watermark_seq}:{turn_hash}")
        ],
    )?;
    Ok(())
}

fn load_meta_prefix(conn: &Connection, prefix: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let Ok(mut st) = conn.prepare("SELECT k, v FROM wal_meta WHERE k LIKE ?1") else {
        return out;
    };
    let like = format!("{prefix}%");
    if let Ok(rows) = st.query_map(params![like], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    }) {
        for (k, v) in rows.flatten() {
            if let Some(name) = k.strip_prefix(prefix) {
                out.insert(name.to_string(), v);
            }
        }
    }
    out
}
