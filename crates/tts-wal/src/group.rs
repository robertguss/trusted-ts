//! Atomic write-before-effect WAL turn and KV batch records (`contract/boxes.md` §6.8–§6.9).

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::counters::{CounterBatch, KvCounters};

use rusqlite::{Connection, OptionalExtension, params};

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

#[derive(Clone, Debug)]
pub enum PendingKvOp {
    Request(KvRequest),
}

#[derive(Clone, Debug)]
pub enum PendingKvOutcome {
    Answer(String),
}

impl PendingKvOp {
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
}

pub(crate) fn kv_get_in(
    conn: &Connection,
    store: &str,
    key: &str,
    now_ms: i64,
) -> Result<Option<String>, String> {
    conn.prepare_cached(
        "SELECT v FROM wal_kv WHERE store = ?1 AND k = ?2
         AND (expires_at_ms IS NULL OR expires_at_ms > ?3)",
    )
    .and_then(|mut st| st.query_row(params![store, key, now_ms], |r| r.get(0)))
    .optional()
    .map_err(kv_err)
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

struct SqlKv<'a, 'b> {
    conn: &'a Connection,
    store: &'a str,
    now_ms: i64,
    counters: &'a mut CounterBatch<'b>,
}

impl KvRows for SqlKv<'_, '_> {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        kv_get_in(self.conn, self.store, key, self.now_ms)
    }

    fn put(
        &mut self,
        write: &KvWrite,
        value: String,
        expires: Option<i64>,
    ) -> Result<bool, String> {
        let (count, bytes) = self.counters.get(self.store);
        let old_len: Option<i64> = self.conn.prepare_cached(
            "SELECT COALESCE(value_bytes, LENGTH(CAST(v AS BLOB))) FROM wal_kv WHERE store = ?1 AND k = ?2",
        ).and_then(|mut s| s.query_row(params![self.store, write.key], |r| r.get(0))).optional().map_err(kv_err)?;
        let old_len = old_len.map(|len| len as u64);
        if !kv_budget(count, bytes, old_len, write) {
            return Ok(false);
        }
        self.conn.prepare_cached(
            "INSERT OR REPLACE INTO wal_kv (store, k, v, expires_at_ms, value_bytes) VALUES (?1, ?2, ?3, ?4, ?5)",
        ).and_then(|mut s| s.execute(params![self.store, write.key, value, expires, write.value.len() as i64])).map_err(kv_err)?;
        let key_bytes = write.key.len() as u64;
        self.counters.update(
            self.store,
            old_len.map(|len| key_bytes + len),
            Some(key_bytes + write.value.len() as u64),
        );
        Ok(true)
    }

    fn delete(&mut self, key: &str) -> Result<bool, String> {
        let deleted: Option<i64> = self
            .conn
            .prepare_cached(
                "DELETE FROM wal_kv WHERE store = ?1 AND k = ?2
             RETURNING LENGTH(CAST(k AS BLOB)) + COALESCE(value_bytes, LENGTH(CAST(v AS BLOB)))",
            )
            .and_then(|mut s| s.query_row(params![self.store, key], |r| r.get(0)))
            .optional()
            .map_err(kv_err)?;
        if let Some(bytes) = deleted {
            self.counters.update(self.store, Some(bytes as u64), None);
        }
        Ok(deleted.is_some())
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
pub struct MemKv {
    rows: HashMap<String, BTreeMap<String, MemEntry>>,
    expiry: BTreeSet<(i64, String, String)>,
    counters: KvCounters,
}

struct MemEntry {
    value: String,
    value_bytes: u64,
    expires: Option<i64>,
}

struct MemRows<'a> {
    store: &'a str,
    entries: &'a mut BTreeMap<String, MemEntry>,
    expiry: &'a mut BTreeSet<(i64, String, String)>,
    counters: &'a mut KvCounters,
}

impl KvRows for MemRows<'_> {
    fn get(&self, key: &str) -> Result<Option<String>, String> {
        Ok(self.entries.get(key).map(|entry| entry.value.clone()))
    }

    fn put(
        &mut self,
        write: &KvWrite,
        value: String,
        expires: Option<i64>,
    ) -> Result<bool, String> {
        let (count, bytes) = self.counters.get(self.store);
        let old_len = self.entries.get(&write.key).map(|entry| entry.value_bytes);
        if !kv_budget(count, bytes, old_len, write) {
            return Ok(false);
        }
        let value_bytes = write.value.len() as u64;
        let old = self.entries.insert(
            write.key.clone(),
            MemEntry {
                value,
                expires,
                value_bytes,
            },
        );
        if let Some(at) = old.and_then(|entry| entry.expires) {
            self.expiry
                .remove(&(at, self.store.into(), write.key.clone()));
        }
        if let Some(at) = expires {
            self.expiry
                .insert((at, self.store.into(), write.key.clone()));
        }
        let key_bytes = write.key.len() as u64;
        self.counters.update(
            self.store,
            old_len.map(|len| key_bytes + len),
            Some(key_bytes + value_bytes),
        );
        Ok(true)
    }

    fn delete(&mut self, key: &str) -> Result<bool, String> {
        let Some(entry) = self.entries.remove(key) else {
            return Ok(false);
        };
        if let Some(at) = entry.expires {
            self.expiry.remove(&(at, self.store.into(), key.into()));
        }
        self.counters
            .update(self.store, Some(key.len() as u64 + entry.value_bytes), None);
        Ok(true)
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
            .entries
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
            &mut MemRows {
                store: &req.store,
                entries: self.rows.entry(req.store.clone()).or_default(),
                expiry: &mut self.expiry,
                counters: &mut self.counters,
            },
            now_ms,
            codec,
        )
    }

    fn purge(&mut self, now_ms: i64) {
        while self.expiry.first().is_some_and(|(at, _, _)| *at <= now_ms) {
            let Some((_, store, key)) = self.expiry.pop_first() else {
                break;
            };
            if let Some(entry) = self.rows.get_mut(&store).and_then(|rows| rows.remove(&key)) {
                self.counters
                    .update(&store, Some(key.len() as u64 + entry.value_bytes), None);
            }
        }
    }

    pub fn live_bytes(&mut self, now_ms: i64) -> u64 {
        self.purge(now_ms);
        self.counters.total_bytes
    }
}

impl KvRequest {
    pub(crate) fn execute_sql(
        &self,
        conn: &Connection,
        counters: &mut CounterBatch<'_>,
        now_ms: i64,
        codec: &impl KvCodec,
    ) -> Result<String, String> {
        self.execute(
            &mut SqlKv {
                conn,
                store: &self.store,
                now_ms,
                counters,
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

pub(crate) fn kv_tail(
    conn: &Connection,
    workflow: u64,
    seq: u64,
) -> Result<Option<String>, String> {
    let saved: Option<String> = conn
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
