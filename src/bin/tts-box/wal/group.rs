use rusqlite::{Connection, OptionalExtension, params};

#[derive(Clone, Debug)]
pub(crate) struct PendingWalTurn {
    pub(crate) workflow_id: u64,
    pub(crate) process: String,
    pub(crate) kind: String,
    pub(crate) cap: Option<u64>,
    pub(crate) envelope_json: String,
    pub(crate) effect_kind: String,
    pub(crate) effect_json: String,
}

#[derive(Clone, Debug)]
pub(crate) enum PendingKvOp {
    Get {
        store: String,
        key: String,
    },
    Put {
        store: String,
        key: String,
        value: String,
        max_keys: u64,
        max_total_bytes: u64,
    },
    Delete {
        store: String,
        key: String,
    },
    List {
        store: String,
        prefix: String,
        limit: usize,
    },
}

#[derive(Clone, Debug)]
pub(crate) enum PendingKvOutcome {
    Get(Option<String>),
    Put(Result<(bool, u64, u64), &'static str>),
    Delete(Option<u64>),
    List(Vec<String>),
}

pub(super) fn kv_get_in(
    conn: &Connection,
    store: &str,
    key: &str,
) -> Result<Option<String>, String> {
    conn.prepare_cached("SELECT v FROM wal_kv WHERE store = ?1 AND k = ?2")
        .and_then(|mut st| st.query_row(params![store, key], |r| r.get(0)))
        .optional()
        .map_err(|e| format!("wal kv get failed: {e}"))
}

pub(super) fn kv_put_in(
    conn: &Connection,
    store: &str,
    key: &str,
    value: &str,
    max_keys: u64,
    max_total_bytes: u64,
) -> Result<Result<(bool, u64, u64), &'static str>, String> {
    let err = |e: rusqlite::Error| format!("wal kv put failed: {e}");
    let old_v_len: Option<i64> = conn
        .prepare_cached("SELECT LENGTH(CAST(v AS BLOB)) FROM wal_kv WHERE store = ?1 AND k = ?2")
        .and_then(|mut st| st.query_row(params![store, key], |r| r.get(0)))
        .optional()
        .map_err(err)?;
    let (store_count, store_bytes): (i64, i64) = conn
        .prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(k AS BLOB)) + LENGTH(CAST(v AS BLOB))), 0)
             FROM wal_kv WHERE store = ?1",
        )
        .and_then(|mut st| st.query_row(params![store], |r| Ok((r.get(0)?, r.get(1)?))))
        .map_err(err)?;
    let existed = old_v_len.is_some();
    if !existed && (store_count.max(0) as u64) >= max_keys {
        return Ok(Err("quota_exceeded"));
    }
    let key_bytes = key.len() as u64;
    let old_entry = old_v_len.map_or(0, |v| key_bytes + v.max(0) as u64);
    let new_entry = key_bytes + value.len() as u64;
    let new_store_bytes = (store_bytes.max(0) as u64)
        .saturating_sub(old_entry)
        .saturating_add(new_entry);
    if new_store_bytes > max_total_bytes {
        return Ok(Err("quota_exceeded"));
    }
    conn.prepare_cached("INSERT OR REPLACE INTO wal_kv (store, k, v) VALUES (?1, ?2, ?3)")
        .and_then(|mut st| st.execute(params![store, key, value]))
        .map_err(err)?;
    Ok(Ok((existed, old_entry, new_entry)))
}

pub(super) fn kv_delete_in(
    conn: &Connection,
    store: &str,
    key: &str,
) -> Result<Option<u64>, String> {
    let err = |e: rusqlite::Error| format!("wal kv delete failed: {e}");
    let old_v_len: Option<i64> = conn
        .prepare_cached("SELECT LENGTH(CAST(v AS BLOB)) FROM wal_kv WHERE store = ?1 AND k = ?2")
        .and_then(|mut st| st.query_row(params![store, key], |r| r.get(0)))
        .optional()
        .map_err(err)?;
    let Some(old_v) = old_v_len else {
        return Ok(None);
    };
    conn.prepare_cached("DELETE FROM wal_kv WHERE store = ?1 AND k = ?2")
        .and_then(|mut st| st.execute(params![store, key]))
        .map_err(err)?;
    Ok(Some(key.len() as u64 + old_v.max(0) as u64))
}

pub(super) fn kv_list_in(
    conn: &Connection,
    store: &str,
    prefix: &str,
    limit: usize,
) -> Result<Vec<String>, String> {
    let err = |e: rusqlite::Error| format!("wal kv list failed: {e}");
    let lim = limit as i64;
    if prefix.is_empty() {
        let mut st = conn
            .prepare_cached("SELECT k FROM wal_kv WHERE store = ?1 ORDER BY k ASC LIMIT ?2")
            .map_err(err)?;
        st.query_map(params![store, lim], |r| r.get::<_, String>(0))
            .map_err(err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(err)
    } else if let Some(upper) = prefix_upper_bound(prefix) {
        let mut st = conn
            .prepare_cached(
                "SELECT k FROM wal_kv WHERE store = ?1 AND k >= ?2 AND k < ?3 ORDER BY k ASC LIMIT ?4",
            )
            .map_err(err)?;
        st.query_map(params![store, prefix, upper, lim], |r| {
            r.get::<_, String>(0)
        })
        .map_err(err)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(err)
    } else {
        let mut st = conn
            .prepare_cached(
                "SELECT k FROM wal_kv WHERE store = ?1 AND k >= ?2 ORDER BY k ASC LIMIT ?3",
            )
            .map_err(err)?;
        st.query_map(params![store, prefix, lim], |r| r.get::<_, String>(0))
            .map_err(err)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(err)
    }
}

pub(super) fn kv_op_in(conn: &Connection, op: &PendingKvOp) -> Result<PendingKvOutcome, String> {
    match op {
        PendingKvOp::Get { store, key } => kv_get_in(conn, store, key).map(PendingKvOutcome::Get),
        PendingKvOp::Put {
            store,
            key,
            value,
            max_keys,
            max_total_bytes,
        } => kv_put_in(conn, store, key, value, *max_keys, *max_total_bytes)
            .map(PendingKvOutcome::Put),
        PendingKvOp::Delete { store, key } => {
            kv_delete_in(conn, store, key).map(PendingKvOutcome::Delete)
        }
        PendingKvOp::List {
            store,
            prefix,
            limit,
        } => kv_list_in(conn, store, prefix, *limit).map(PendingKvOutcome::List),
    }
}

pub(crate) fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(c) = chars.pop() {
        let code = u32::from(c);
        let next = if code == 0xD7FF { 0xE000 } else { code + 1 };
        if let Some(ch) = char::from_u32(next) {
            chars.push(ch);
            return Some(chars.into_iter().collect());
        }
    }
    None
}
