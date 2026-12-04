//! Atomic write-before-effect WAL turn and KV batch records (`contract/boxes.md` §6.8–§6.9).

use rusqlite::{Connection, OptionalExtension, params};

/// Staged WAL turn waiting to commit inside an atomic batch.
#[derive(Clone, Debug)]
pub struct PendingWalTurn {
    pub workflow_id: u64,
    pub process: String,
    pub kind: String,
    pub cap: Option<u64>,
    pub envelope_json: String,
    pub effect_kind: String,
    pub effect_json: String,
}

/// Host-mediated KV operation staged alongside a WAL turn commit.
#[derive(Clone, Debug)]
pub enum PendingKvOp {
    Request(KvRequest),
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

/// Outcome of an atomic WAL-committed KV operation.
#[derive(Clone, Debug)]
pub enum PendingKvOutcome {
    Answer(String),
    Get(Option<String>),
    Put(Result<(bool, u64, u64), &'static str>),
    Delete(Option<u64>),
    List(Vec<String>),
}

impl PendingKvOp {
    /// Returns the exclusive lexicographic upper bound for prefix range queries.
    pub fn prefix_upper_bound(prefix: &str) -> Option<String> {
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

    pub(crate) fn apply_in_tx(
        &self,
        conn: &Connection,
        now_ms: i64,
        codec: &impl KvCodec,
    ) -> Result<PendingKvOutcome, String> {
        kv_purge(conn, now_ms)?;
        match self {
            Self::Request(req) => req
                .execute_sql(conn, now_ms, codec)
                .map(PendingKvOutcome::Answer),
            Self::Get { store, key } => kv_get_in(conn, store, key).map(PendingKvOutcome::Get),
            Self::Put {
                store,
                key,
                value,
                max_keys,
                max_total_bytes,
            } => kv_put_in(conn, store, key, value, *max_keys, *max_total_bytes)
                .map(PendingKvOutcome::Put),
            Self::Delete { store, key } => {
                kv_delete_in(conn, store, key).map(PendingKvOutcome::Delete)
            }
            Self::List {
                store,
                prefix,
                limit,
            } => kv_list_in(conn, store, prefix, *limit).map(PendingKvOutcome::List),
        }
    }
}

pub(crate) fn kv_get_in(
    conn: &Connection,
    store: &str,
    key: &str,
) -> Result<Option<String>, String> {
    conn.prepare_cached("SELECT v FROM wal_kv WHERE store = ?1 AND k = ?2")
        .and_then(|mut st| st.query_row(params![store, key], |r| r.get(0)))
        .optional()
        .map_err(|e| format!("wal kv get failed: {e}"))
}

pub(crate) fn kv_put_in(
    conn: &Connection,
    store: &str,
    key: &str,
    value: &str,
    max_keys: u64,
    max_total_bytes: u64,
) -> Result<Result<(bool, u64, u64), &'static str>, String> {
    let err = |e: rusqlite::Error| format!("wal kv put failed: {e}");
    let old_v_len: Option<i64> = conn
        .prepare_cached("SELECT COALESCE(value_bytes, LENGTH(CAST(v AS BLOB))) FROM wal_kv WHERE store = ?1 AND k = ?2")
        .and_then(|mut st| st.query_row(params![store, key], |r| r.get(0)))
        .optional()
        .map_err(err)?;
    let (store_count, store_bytes): (i64, i64) = conn
        .prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(k AS BLOB)) + COALESCE(value_bytes, LENGTH(CAST(v AS BLOB)))), 0)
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

pub(crate) fn kv_delete_in(
    conn: &Connection,
    store: &str,
    key: &str,
) -> Result<Option<u64>, String> {
    let err = |e: rusqlite::Error| format!("wal kv delete failed: {e}");
    let old_v_len: Option<i64> = conn
        .prepare_cached("SELECT COALESCE(value_bytes, LENGTH(CAST(v AS BLOB))) FROM wal_kv WHERE store = ?1 AND k = ?2")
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

pub(crate) fn kv_list_in(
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
    } else if let Some(upper) = PendingKvOp::prefix_upper_bound(prefix) {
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

#[derive(Clone, Debug)]
pub struct KvRequest {
    pub store: String,
    pub tag: String,
    pub op: KvOperation,
}

#[derive(Clone, Debug)]
pub enum KvOperation {
    Get(String),
    Write(KvWrite),
    Delete(String),
    List {
        prefix: String,
        limit: usize,
        value_budget: Option<u64>,
    },
}

#[derive(Clone, Debug)]
pub struct KvWrite {
    pub key: String,
    pub value: String,
    pub condition: KvCondition,
    pub ttl_ms: Option<i64>,
    pub max_keys: u64,
    pub max_total_bytes: u64,
}

#[derive(Clone, Debug)]
pub enum KvCondition {
    Always,
    Absent,
    Matches(Option<String>),
}

pub trait KvCodec {
    fn encode(&self, store: &str, value: &str) -> Result<String, String>;
    fn decode(&self, store: &str, value: &str) -> Result<String, String>;
}

pub struct PlainKv;

impl KvCodec for PlainKv {
    fn encode(&self, _: &str, value: &str) -> Result<String, String> {
        Ok(value.into())
    }

    fn decode(&self, _: &str, value: &str) -> Result<String, String> {
        Ok(value.into())
    }
}

pub(crate) fn ensure_v29_kv_columns(conn: &Connection) -> rusqlite::Result<()> {
    let tx = rusqlite::Transaction::new_unchecked(conn, rusqlite::TransactionBehavior::Immediate)?;
    for (name, ddl) in [
        (
            "expires_at_ms",
            "ALTER TABLE wal_kv ADD COLUMN expires_at_ms INTEGER",
        ),
        (
            "value_bytes",
            "ALTER TABLE wal_kv ADD COLUMN value_bytes INTEGER",
        ),
    ] {
        let exists: bool = tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info('wal_kv') WHERE name = ?1)",
            [name],
            |r| r.get(0),
        )?;
        if !exists {
            tx.execute_batch(ddl)?;
        }
    }
    tx.execute_batch("CREATE INDEX IF NOT EXISTS idx_wal_kv_expiry ON wal_kv(expires_at_ms) WHERE expires_at_ms IS NOT NULL")?;
    tx.commit()
}

pub fn kv_now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis().min(i64::MAX as u128) as i64)
}

pub(crate) fn kv_purge(conn: &Connection, now_ms: i64) -> Result<(), String> {
    conn.prepare_cached("DELETE FROM wal_kv WHERE expires_at_ms <= ?1")
        .and_then(|mut s| s.execute([now_ms]))
        .map(|_| ())
        .map_err(kv_err)
}

fn kv_err(err: rusqlite::Error) -> String {
    format!("wal kv: {err}")
}

fn kv_budget(count: u64, bytes: u64, old_value_len: Option<u64>, write: &KvWrite) -> bool {
    let key_len = write.key.len() as u64;
    let old_len = old_value_len.map_or(0, |value_len| key_len + value_len);
    let new_len = key_len + write.value.len() as u64;
    (old_value_len.is_some() || count < write.max_keys)
        && bytes.saturating_sub(old_len).saturating_add(new_len) <= write.max_total_bytes
}

trait KvRows {
    fn get(&self, key: &str) -> Result<Option<String>, String>;
    fn put(&mut self, write: &KvWrite, value: String, expires: Option<i64>)
    -> Result<bool, String>;
    fn delete(&mut self, key: &str) -> Result<bool, String>;
    fn list(
        &self,
        prefix: &str,
        limit: usize,
        with_values: bool,
        visit: impl FnMut(&str, &str) -> Result<bool, String>,
    ) -> Result<bool, String>;
}

struct SqlKv<'a> {
    conn: &'a Connection,
    store: &'a str,
}

impl KvRows for SqlKv<'_> {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        kv_get_in(self.conn, self.store, key)
    }

    fn put(
        &mut self,
        write: &KvWrite,
        value: String,
        expires: Option<i64>,
    ) -> Result<bool, String> {
        let (count, bytes): (i64, i64) = self.conn.prepare_cached(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(k AS BLOB)) + COALESCE(value_bytes, LENGTH(CAST(v AS BLOB)))), 0)
             FROM wal_kv WHERE store = ?1",
        ).and_then(|mut s| s.query_row([self.store], |r| Ok((r.get(0)?, r.get(1)?)))).map_err(kv_err)?;
        let old_len: Option<i64> = self.conn.prepare_cached(
            "SELECT COALESCE(value_bytes, LENGTH(CAST(v AS BLOB))) FROM wal_kv WHERE store = ?1 AND k = ?2",
        ).and_then(|mut s| s.query_row(params![self.store, write.key], |r| r.get(0))).optional().map_err(kv_err)?;
        if !kv_budget(
            count as u64,
            bytes as u64,
            old_len.map(|len| len as u64),
            write,
        ) {
            return Ok(false);
        }
        self.conn.prepare_cached(
            "INSERT OR REPLACE INTO wal_kv (store, k, v, expires_at_ms, value_bytes) VALUES (?1, ?2, ?3, ?4, ?5)",
        ).and_then(|mut s| s.execute(params![self.store, write.key, value, expires, write.value.len() as i64])).map_err(kv_err)?;
        Ok(true)
    }

    fn delete(&mut self, key: &str) -> Result<bool, String> {
        kv_delete_in(self.conn, self.store, key).map(|old| old.is_some())
    }

    fn list(
        &self,
        prefix: &str,
        limit: usize,
        with_values: bool,
        mut visit: impl FnMut(&str, &str) -> Result<bool, String>,
    ) -> Result<bool, String> {
        let upper = PendingKvOp::prefix_upper_bound(prefix);
        let sql = if upper.is_some() {
            "SELECT k, CASE WHEN ?5 THEN v ELSE '' END FROM wal_kv WHERE store = ?1 AND k >= ?2 AND k < ?3 ORDER BY k LIMIT ?4"
        } else {
            "SELECT k, CASE WHEN ?5 THEN v ELSE '' END FROM wal_kv WHERE store = ?1 AND k >= ?2 ORDER BY k LIMIT ?4"
        };
        let mut stmt = self.conn.prepare_cached(sql).map_err(kv_err)?;
        let mut rows = stmt
            .query(params![
                self.store,
                prefix,
                upper,
                limit as i64,
                with_values
            ])
            .map_err(kv_err)?;
        while let Some(row) = rows.next().map_err(kv_err)? {
            let key = row
                .get_ref(0)
                .map_err(kv_err)?
                .as_str()
                .map_err(|e| e.to_string())?;
            let value = row
                .get_ref(1)
                .map_err(kv_err)?
                .as_str()
                .map_err(|e| e.to_string())?;
            if !visit(key, value)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

#[derive(Default)]
pub struct MemKv(std::collections::HashMap<String, std::collections::BTreeMap<String, MemEntry>>);

struct MemEntry {
    value: String,
    value_bytes: usize,
    expires: Option<i64>,
}

struct MemRows<'a>(&'a mut std::collections::BTreeMap<String, MemEntry>);

impl KvRows for MemRows<'_> {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.0.get(key).map(|entry| entry.value.clone()))
    }

    fn put(
        &mut self,
        write: &KvWrite,
        value: String,
        expires: Option<i64>,
    ) -> Result<bool, String> {
        let bytes = self
            .0
            .iter()
            .map(|(key, entry)| (key.len() + entry.value_bytes) as u64)
            .sum();
        let old_len = self.0.get(&write.key).map(|entry| entry.value_bytes as u64);
        if !kv_budget(self.0.len() as u64, bytes, old_len, write) {
            return Ok(false);
        }
        self.0.insert(
            write.key.clone(),
            MemEntry {
                value,
                expires,
                value_bytes: write.value.len(),
            },
        );
        Ok(true)
    }

    fn delete(&mut self, key: &str) -> Result<bool, String> {
        Ok(self.0.remove(key).is_some())
    }

    fn list(
        &self,
        prefix: &str,
        limit: usize,
        with_values: bool,
        mut visit: impl FnMut(&str, &str) -> Result<bool, String>,
    ) -> Result<bool, String> {
        use std::ops::Bound::{Included, Unbounded};
        for (key, entry) in self
            .0
            .range::<str, _>((Included(prefix), Unbounded))
            .take_while(|(k, _)| k.starts_with(prefix))
            .take(limit)
        {
            if !visit(key, if with_values { &entry.value } else { "" })? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl MemKv {
    pub fn execute(
        &mut self,
        req: &KvRequest,
        now_ms: i64,
        codec: &impl KvCodec,
    ) -> Result<String, String> {
        self.purge(now_ms);
        req.execute(
            &mut MemRows(self.0.entry(req.store.clone()).or_default()),
            now_ms,
            codec,
        )
    }

    fn purge(&mut self, now_ms: i64) {
        for entries in self.0.values_mut() {
            entries.retain(|_, entry| entry.expires.is_none_or(|expires| expires > now_ms));
        }
    }

    pub fn live_bytes(&mut self, now_ms: i64) -> u64 {
        self.purge(now_ms);
        self.0
            .values()
            .flat_map(|entries| entries.iter())
            .map(|(key, entry)| (key.len() + entry.value_bytes) as u64)
            .sum()
    }
}

impl KvRequest {
    pub(crate) fn execute_sql(
        &self,
        conn: &Connection,
        now_ms: i64,
        codec: &impl KvCodec,
    ) -> Result<String, String> {
        self.execute(
            &mut SqlKv {
                conn,
                store: &self.store,
            },
            now_ms,
            codec,
        )
    }

    fn execute(
        &self,
        rows: &mut impl KvRows,
        now_ms: i64,
        codec: &impl KvCodec,
    ) -> Result<String, String> {
        use crate::json_scan::quoted;
        let decode = |value: &str| codec.decode(&self.store, value);
        let json_value = |value: Option<&str>| value.map_or_else(|| "null".into(), quoted);
        let result = match &self.op {
            KvOperation::Get(key) => {
                let value = rows.get(key)?.as_deref().map(decode).transpose()?;
                format!(r#""ok":{{"value":{}}}"#, json_value(value.as_deref()))
            }
            KvOperation::Delete(key) => format!(r#""ok":{{"existed":{}}}"#, rows.delete(key)?),
            KvOperation::List {
                prefix,
                limit,
                value_budget,
            } => {
                let mut keys = Vec::new();
                let mut entries = Vec::new();
                let mut total = 0u64;
                let complete =
                    rows.list(prefix, *limit, value_budget.is_some(), |key, value| {
                        let key = quoted(key);
                        if let Some(budget) = value_budget {
                            let value = decode(value)?;
                            total = total.saturating_add(value.len() as u64);
                            if total > *budget {
                                return Ok(false);
                            }
                            entries.push(format!("[{key},{}]", quoted(&value)));
                        }
                        keys.push(key);
                        Ok(true)
                    })?;
                if !complete {
                    return Ok(self.error("quota_exceeded"));
                }
                let entries = value_budget.map_or_else(String::new, |_| {
                    format!(r#","entries":[{}]"#, entries.join(","))
                });
                format!(r#""ok":{{"keys":[{}]{entries}}}"#, keys.join(","))
            }
            KvOperation::Write(write) => {
                let old = rows.get(&write.key)?;
                let current = if matches!(write.condition, KvCondition::Always) {
                    None
                } else {
                    old.as_deref().map(decode).transpose()?
                };
                let swapped = match &write.condition {
                    KvCondition::Always => true,
                    KvCondition::Absent => current.is_none(),
                    KvCondition::Matches(expected) => current == *expected,
                };
                if swapped {
                    let value = codec.encode(&self.store, &write.value)?;
                    let expires = write.ttl_ms.map(|ttl| now_ms.saturating_add(ttl));
                    if !rows.put(write, value, expires)? {
                        return Ok(self.error("quota_exceeded"));
                    }
                }
                let value = if swapped {
                    Some(write.value.as_str())
                } else {
                    current.as_deref()
                };
                match &write.condition {
                    KvCondition::Always => format!(r#""ok":{{"existed":{}}}"#, old.is_some()),
                    KvCondition::Absent => format!(
                        r#""ok":{{"inserted":{swapped},"current":{}}}"#,
                        json_value(value)
                    ),
                    KvCondition::Matches(_) => format!(
                        r#""ok":{{"swapped":{swapped},"current":{}}}"#,
                        json_value(value)
                    ),
                }
            }
        };
        Ok(self.envelope(&result))
    }

    fn error(&self, code: &str) -> String {
        self.envelope(&format!(r#""error":"{code}""#))
    }

    fn envelope(&self, fields: &str) -> String {
        format!(r#"{{"from":"kv","tag":{},{fields}}}"#, self.tag)
    }
}

pub(crate) fn save_kv_tail(
    conn: &Connection,
    workflow: u64,
    seq: u64,
    answer: &str,
) -> Result<(), String> {
    conn.prepare_cached("INSERT OR REPLACE INTO wal_meta (k, v) VALUES (?1, ?2)")
        .and_then(|mut s| {
            s.execute(params![
                format!("kv_tail:{workflow}"),
                format!("{seq}:{answer}")
            ])
        })
        .map(|_| ())
        .map_err(kv_err)
}

pub(crate) fn clear_kv_tail(conn: &Connection, workflow: u64) -> Result<(), String> {
    conn.prepare_cached("DELETE FROM wal_meta WHERE k = ?1")
        .and_then(|mut s| s.execute([format!("kv_tail:{workflow}")]))
        .map(|_| ())
        .map_err(kv_err)
}

impl crate::store::WalStore {
    pub fn kv_tail(&self, workflow: u64, seq: u64) -> Result<Option<String>, String> {
        let saved: Option<String> = self
            .conn
            .query_row(
                "SELECT v FROM wal_meta WHERE k = ?1",
                [format!("kv_tail:{workflow}")],
                |r| r.get(0),
            )
            .optional()
            .map_err(|e| format!("wal kv tail: {e}"))?;
        Ok(saved.and_then(|entry| {
            let (saved_seq, answer) = entry.split_once(':')?;
            (saved_seq.parse() == Ok(seq)).then(|| answer.to_string())
        }))
    }

    pub fn execute_kv_tail(
        &mut self,
        workflow: u64,
        seq: u64,
        request: &KvRequest,
        codec: &impl KvCodec,
    ) -> Result<String, String> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
            .map_err(|e| format!("wal kv transaction: {e}"))?;
        let now_ms = kv_now_ms();
        kv_purge(&tx, now_ms)?;
        let answer = request.execute_sql(&tx, now_ms, codec)?;
        save_kv_tail(&tx, workflow, seq, &answer)?;
        tx.commit().map_err(|e| format!("wal kv commit: {e}"))?;
        Ok(answer)
    }
}
