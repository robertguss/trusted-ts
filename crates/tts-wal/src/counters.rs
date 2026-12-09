//! Incremental KV quota and byte accounting (`contract/boxes.md` §6.8, §6.9).

use std::collections::HashMap;

use rusqlite::Connection;

#[derive(Default)]
pub(crate) struct KvCounters {
    per_store: HashMap<String, (u64, u64)>,
    pub(crate) total_bytes: u64,
}

pub(crate) struct CounterBatch<'a> {
    base: &'a mut KvCounters,
    changes: HashMap<String, (u64, u64)>,
}

impl KvCounters {
    pub(crate) fn load(conn: &Connection) -> rusqlite::Result<Self> {
        let mut stmt = conn.prepare(
            "SELECT store, COUNT(*), COALESCE(SUM(LENGTH(CAST(k AS BLOB)) + COALESCE(value_bytes, LENGTH(CAST(v AS BLOB)))), 0)
             FROM wal_kv GROUP BY store",
        )?;
        let per_store: HashMap<_, (u64, u64)> = stmt
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    (row.get::<_, i64>(1)? as u64, row.get::<_, i64>(2)? as u64),
                ))
            })?
            .collect::<Result<_, _>>()?;
        Ok(Self {
            total_bytes: per_store.values().map(|(_, bytes)| bytes).sum(),
            per_store,
        })
    }

    pub(crate) fn get(&self, store: &str) -> (u64, u64) {
        self.per_store.get(store).copied().unwrap_or_default()
    }

    pub(crate) fn update(&mut self, store: &str, old: Option<u64>, new: Option<u64>) {
        self.set(store.to_owned(), replace(self.get(store), old, new));
    }

    fn set(&mut self, store: String, totals: (u64, u64)) {
        let (_, previous_bytes) = self.get(&store);
        self.total_bytes = self.total_bytes - previous_bytes + totals.1;
        if totals.0 == 0 {
            self.per_store.remove(&store);
        } else {
            self.per_store.insert(store, totals);
        }
    }

    pub(crate) fn batch(&mut self) -> CounterBatch<'_> {
        CounterBatch {
            base: self,
            changes: HashMap::new(),
        }
    }
}

impl CounterBatch<'_> {
    pub(crate) fn get(&self, store: &str) -> (u64, u64) {
        self.changes
            .get(store)
            .copied()
            .unwrap_or_else(|| self.base.get(store))
    }

    pub(crate) fn update(&mut self, store: &str, old: Option<u64>, new: Option<u64>) {
        let totals = replace(self.get(store), old, new);
        self.changes.insert(store.to_owned(), totals);
    }

    pub(crate) fn purge(&mut self, conn: &Connection, now_ms: i64) -> rusqlite::Result<()> {
        let mut stmt = conn.prepare_cached(
            "DELETE FROM wal_kv WHERE expires_at_ms <= ?1
             RETURNING store, LENGTH(CAST(k AS BLOB)) + COALESCE(value_bytes, LENGTH(CAST(v AS BLOB)))",
        )?;
        let mut rows = stmt.query([now_ms])?;
        while let Some(row) = rows.next()? {
            let store: String = row.get(0)?;
            self.update(&store, Some(row.get::<_, i64>(1)? as u64), None);
        }
        Ok(())
    }

    pub(crate) fn commit(self) {
        for (store, totals) in self.changes {
            self.base.set(store, totals);
        }
    }
}

fn replace((count, bytes): (u64, u64), old: Option<u64>, new: Option<u64>) -> (u64, u64) {
    (
        count - u64::from(old.is_some()) + u64::from(new.is_some()),
        bytes - old.unwrap_or_default() + new.unwrap_or_default(),
    )
}
