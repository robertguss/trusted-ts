//! Per-execution transactional `Caps.kv` read-your-own-writes overlay (`contract/boxes.md` §7.4).

use std::collections::{BTreeMap, HashMap};

use tts_vm::json_quote;
use tts_wal::{KvCondition, KvOperation, KvRequest, KvWrite, PendingKvOutcome};

struct CommittedEntry {
    value: String,
    value_bytes: u64,
}

enum StagedEntry {
    Put {
        value: String,
        expires_at_ms: Option<i64>,
    },
    Delete,
}

struct StoreOverlay {
    base_count: u64,
    base_bytes: u64,
    delta_count: i64,
    delta_bytes: i64,
    committed: HashMap<String, Option<CommittedEntry>>,
    staged: BTreeMap<String, StagedEntry>,
}

fn json_opt_str(value: Option<&str>) -> String {
    value.map_or_else(|| "null".to_string(), json_quote)
}

impl StoreOverlay {
    fn new(base_count: u64, base_bytes: u64) -> Self {
        Self {
            base_count,
            base_bytes,
            delta_count: 0,
            delta_bytes: 0,
            committed: HashMap::new(),
            staged: BTreeMap::new(),
        }
    }

    fn has_get(&self, key: &str) -> bool {
        self.staged.contains_key(key) || self.committed.contains_key(key)
    }

    fn has_committed(&self, key: &str) -> bool {
        self.committed.contains_key(key)
    }

    fn hidden_prefix_count(&self, prefix: &str, now_ms: i64) -> usize {
        self.staged
            .iter()
            .filter(|(k, entry)| {
                k.starts_with(prefix)
                    && match entry {
                        StagedEntry::Delete => true,
                        StagedEntry::Put {
                            expires_at_ms: Some(at),
                            ..
                        } => *at <= now_ms,
                        StagedEntry::Put { .. } => false,
                    }
            })
            .count()
    }

    fn seed_committed(&mut self, key: String, value: Option<(String, u64)>) {
        self.committed.entry(key).or_insert_with(|| {
            value.map(|(v, b)| CommittedEntry {
                value: v,
                value_bytes: b,
            })
        });
    }

    fn purge_expired(&mut self, now_ms: i64) {
        let expired: Vec<(String, usize)> = self
            .staged
            .iter()
            .filter_map(|(k, entry)| match entry {
                StagedEntry::Put {
                    value,
                    expires_at_ms: Some(at),
                } if *at <= now_ms => Some((k.clone(), value.len())),
                _ => None,
            })
            .collect();
        for (key, val_len) in expired {
            self.delta_count -= 1;
            self.delta_bytes -= (key.len() + val_len) as i64;
            if self.committed.get(&key).is_some_and(Option::is_some) {
                self.staged.insert(key, StagedEntry::Delete);
            } else {
                self.staged.remove(&key);
            }
        }
    }

    fn merge_list(
        &mut self,
        merged: &mut BTreeMap<String, Option<String>>,
        prefix: &str,
        with_values: bool,
        now_ms: i64,
    ) {
        self.purge_expired(now_ms);
        for (k, entry) in &self.staged {
            if !k.starts_with(prefix) {
                continue;
            }
            match entry {
                StagedEntry::Put { value, .. } => {
                    merged.insert(k.clone(), with_values.then(|| value.clone()));
                }
                StagedEntry::Delete => {
                    merged.remove(k);
                }
            }
        }
    }

    fn effective_value(&self, key: &str) -> Option<&str> {
        match self.staged.get(key) {
            Some(StagedEntry::Put { value, .. }) => Some(value.as_str()),
            Some(StagedEntry::Delete) => None,
            None => self
                .committed
                .get(key)
                .and_then(|c| c.as_ref().map(|e| e.value.as_str())),
        }
    }

    fn effective_len(&self, key: &str) -> Option<u64> {
        match self.staged.get(key) {
            Some(StagedEntry::Put { value, .. }) => Some(value.len() as u64),
            Some(StagedEntry::Delete) => None,
            None => self
                .committed
                .get(key)
                .and_then(|c| c.as_ref().map(|e| e.value_bytes)),
        }
    }

    fn effective_totals(&self) -> (u64, u64) {
        let count = (self.base_count as i128 + self.delta_count as i128).max(0) as u64;
        let bytes = (self.base_bytes as i128 + self.delta_bytes as i128).max(0) as u64;
        (count, bytes)
    }

    fn apply_op(&mut self, op: &KvOperation, now_ms: i64) -> String {
        self.purge_expired(now_ms);
        match op {
            KvOperation::Get(key) => {
                let val = self.effective_value(key);
                format!(r#"{{"ok":{{"value":{}}}}}"#, json_opt_str(val))
            }
            KvOperation::Delete(key) => {
                if let Some(old_len) = self.effective_len(key) {
                    self.delta_count -= 1;
                    self.delta_bytes -= (key.len() as u64 + old_len) as i64;
                    self.staged.insert(key.clone(), StagedEntry::Delete);
                    r#"{"ok":{"existed":true}}"#.to_string()
                } else {
                    r#"{"ok":{"existed":false}}"#.to_string()
                }
            }
            KvOperation::Write(write) => {
                let current = self.effective_value(&write.key).map(str::to_string);
                let old_existed = current.is_some();
                let swapped = match &write.condition {
                    KvCondition::Always => true,
                    KvCondition::Absent => current.is_none(),
                    KvCondition::Matches(expected) => current == *expected,
                };
                if swapped {
                    let (eff_count, eff_bytes) = self.effective_totals();
                    let old_len = self.effective_len(&write.key);
                    let key_len = write.key.len() as u64;
                    let old_total = old_len.map_or(0, |ol| key_len + ol);
                    let new_total = key_len + write.value.len() as u64;
                    let fits = (old_len.is_some() || eff_count < write.max_keys)
                        && eff_bytes
                            .saturating_sub(old_total)
                            .saturating_add(new_total)
                            <= write.max_total_bytes;
                    if !fits {
                        return r#"{"error":"quota_exceeded"}"#.to_string();
                    }
                    if let Some(ol) = old_len {
                        self.delta_bytes -= (key_len + ol) as i64;
                    } else {
                        self.delta_count += 1;
                    }
                    self.delta_bytes += new_total as i64;
                    let expires_at_ms = write.ttl_ms.map(|ttl| now_ms.saturating_add(ttl));
                    self.staged.insert(
                        write.key.clone(),
                        StagedEntry::Put {
                            value: write.value.clone(),
                            expires_at_ms,
                        },
                    );
                }
                let val_out = if swapped {
                    Some(write.value.as_str())
                } else {
                    current.as_deref()
                };
                match &write.condition {
                    KvCondition::Always => format!(r#"{{"ok":{{"existed":{old_existed}}}}}"#),
                    KvCondition::Absent => format!(
                        r#"{{"ok":{{"inserted":{swapped},"current":{}}}}}"#,
                        json_opt_str(val_out)
                    ),
                    KvCondition::Matches(_) => format!(
                        r#"{{"ok":{{"swapped":{swapped},"current":{}}}}}"#,
                        json_opt_str(val_out)
                    ),
                }
            }
            KvOperation::List { .. } => unreachable!(),
        }
    }

    fn into_mutations(
        mut self,
        store: &str,
        max_keys: u64,
        max_total_bytes: u64,
        now_ms: i64,
        out: &mut Vec<KvRequest>,
    ) {
        self.purge_expired(now_ms);
        for (key, entry) in self.staged {
            let op = match entry {
                StagedEntry::Put {
                    value,
                    expires_at_ms,
                } => KvOperation::Write(KvWrite {
                    key,
                    value,
                    condition: KvCondition::Always,
                    ttl_ms: expires_at_ms.map(|at| at.saturating_sub(now_ms).max(1)),
                    max_keys,
                    max_total_bytes,
                }),
                StagedEntry::Delete => KvOperation::Delete(key),
            };
            out.push(KvRequest {
                store: store.to_string(),
                tag: String::new(),
                op,
            });
        }
    }
}

#[derive(Default)]
pub struct KvOverlay {
    stores: BTreeMap<String, StoreOverlay>,
}

impl KvOverlay {
    pub fn needs_query(&self, req: &KvRequest, now_ms: i64) -> Option<KvRequest> {
        let op = match &req.op {
            KvOperation::Get(key) => {
                let hit = self
                    .stores
                    .get(&req.store)
                    .is_some_and(|ov| ov.has_get(key));
                (!hit).then(|| KvOperation::Get(key.clone()))?
            }
            KvOperation::Write(write) => {
                let hit = self
                    .stores
                    .get(&req.store)
                    .is_some_and(|ov| ov.has_committed(&write.key));
                (!hit).then(|| KvOperation::Get(write.key.clone()))?
            }
            KvOperation::Delete(key) => {
                let hit = self
                    .stores
                    .get(&req.store)
                    .is_some_and(|ov| ov.has_committed(key));
                (!hit).then(|| KvOperation::Get(key.clone()))?
            }
            KvOperation::List {
                prefix,
                limit,
                value_budget,
            } => {
                let hidden = self
                    .stores
                    .get(&req.store)
                    .map_or(0, |ov| ov.hidden_prefix_count(prefix, now_ms));
                KvOperation::List {
                    prefix: prefix.clone(),
                    limit: limit.saturating_add(hidden),
                    value_budget: *value_budget,
                }
            }
        };
        Some(KvRequest {
            store: req.store.clone(),
            tag: String::new(),
            op,
        })
    }

    pub fn apply(
        &mut self,
        req: &KvRequest,
        fetched: Option<PendingKvOutcome>,
        now_ms: i64,
    ) -> String {
        if let Some(PendingKvOutcome::QueriedGet {
            value,
            store_keys,
            store_bytes,
        }) = fetched
        {
            let ov = self
                .stores
                .entry(req.store.clone())
                .or_insert_with(|| StoreOverlay::new(store_keys, store_bytes));
            let key = match &req.op {
                KvOperation::Get(k) | KvOperation::Delete(k) => k.clone(),
                KvOperation::Write(w) => w.key.clone(),
                KvOperation::List { .. } => unreachable!(),
            };
            ov.seed_committed(key, value);
        } else if let KvOperation::List {
            prefix,
            limit,
            value_budget,
        } = &req.op
        {
            let entries = match fetched {
                Some(PendingKvOutcome::QueriedList(entries)) => entries,
                _ => Vec::new(),
            };
            let mut merged: BTreeMap<String, Option<String>> = entries.into_iter().collect();
            if let Some(ov) = self.stores.get_mut(&req.store) {
                ov.merge_list(&mut merged, prefix, value_budget.is_some(), now_ms);
            }
            let mut keys = Vec::new();
            let mut out_entries = Vec::new();
            let mut total = 0u64;
            for (k, val) in merged.into_iter().take(*limit) {
                let qk = json_quote(&k);
                if let Some(budget) = value_budget {
                    let v = val.unwrap_or_default();
                    total = total.saturating_add(v.len() as u64);
                    if total > *budget {
                        return r#"{"error":"quota_exceeded"}"#.to_string();
                    }
                    out_entries.push(format!("[{qk},{}]", json_quote(&v)));
                }
                keys.push(qk);
            }
            let entries_part = value_budget.map_or_else(String::new, |_| {
                format!(r#","entries":[{}]"#, out_entries.join(","))
            });
            return format!(r#"{{"ok":{{"keys":[{}]{entries_part}}}}}"#, keys.join(","));
        }

        let ov = self
            .stores
            .entry(req.store.clone())
            .or_insert_with(|| StoreOverlay::new(0, 0));
        ov.apply_op(&req.op, now_ms)
    }

    pub fn into_mutations(self, limits: &[(&str, u64, u64)], now_ms: i64) -> Vec<KvRequest> {
        let mut out = Vec::new();
        for (store, ov) in self.stores {
            if let Some(&(_, max_keys, max_total_bytes)) =
                limits.iter().find(|&&(name, _, _)| name == store)
            {
                ov.into_mutations(&store, max_keys, max_total_bytes, now_ms, &mut out);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tts_wal::{KvCodec, MemKv, PendingKvOp};

    struct RawCodec;

    impl KvCodec for RawCodec {
        fn encode(&self, _store: &str, value: &str) -> Result<String, String> {
            Ok(value.to_string())
        }

        fn decode(&self, _store: &str, value: &str) -> Result<String, String> {
            Ok(value.to_string())
        }
    }

    fn run_op(ov: &mut KvOverlay, mem: &mut MemKv, op: KvOperation, now: i64) -> String {
        let req = KvRequest {
            store: "s".into(),
            tag: "0".into(),
            op,
        };
        let fetched = ov
            .needs_query(&req, now)
            .map(|q| mem.execute(&PendingKvOp::Query(q), now, &RawCodec).unwrap());
        ov.apply(&req, fetched, now)
    }

    #[test]
    fn stages_reads_writes_cas_deletes_ttl_and_quotas_without_mutating_committed_store() {
        let mut mem = MemKv::default();
        let now = 1_000;
        let seed = vec![KvRequest {
            store: "s".into(),
            tag: String::new(),
            op: KvOperation::Write(KvWrite {
                key: "k1".into(),
                value: "v1".into(),
                condition: KvCondition::Always,
                ttl_ms: None,
                max_keys: 2,
                max_total_bytes: 64,
            }),
        }];
        assert!(matches!(
            mem.execute(&PendingKvOp::Batch(seed), now, &RawCodec)
                .unwrap(),
            PendingKvOutcome::BatchCommitted(true)
        ));

        let mut ov = KvOverlay::default();
        assert_eq!(
            run_op(&mut ov, &mut mem, KvOperation::Get("k1".into()), now),
            r#"{"ok":{"value":"v1"}}"#
        );
        let put_k2 = KvOperation::Write(KvWrite {
            key: "k2".into(),
            value: "v2".into(),
            condition: KvCondition::Absent,
            ttl_ms: Some(500),
            max_keys: 2,
            max_total_bytes: 64,
        });
        assert_eq!(
            run_op(&mut ov, &mut mem, put_k2, now),
            r#"{"ok":{"inserted":true,"current":"v2"}}"#
        );
        let put_k3_over = KvOperation::Write(KvWrite {
            key: "k3".into(),
            value: "v3".into(),
            condition: KvCondition::Always,
            ttl_ms: None,
            max_keys: 2,
            max_total_bytes: 64,
        });
        assert_eq!(
            run_op(&mut ov, &mut mem, put_k3_over, now),
            r#"{"error":"quota_exceeded"}"#
        );
        let cas_k1 = KvOperation::Write(KvWrite {
            key: "k1".into(),
            value: "v1b".into(),
            condition: KvCondition::Matches(Some("v1".into())),
            ttl_ms: None,
            max_keys: 2,
            max_total_bytes: 64,
        });
        assert_eq!(
            run_op(&mut ov, &mut mem, cas_k1, now),
            r#"{"ok":{"swapped":true,"current":"v1b"}}"#
        );
        assert_eq!(
            run_op(
                &mut ov,
                &mut mem,
                KvOperation::List {
                    prefix: "".into(),
                    limit: 10,
                    value_budget: Some(16),
                },
                now,
            ),
            r#"{"ok":{"keys":["k1","k2"],"entries":[["k1","v1b"],["k2","v2"]]}}"#
        );
        assert_eq!(
            run_op(&mut ov, &mut mem, KvOperation::Get("k2".into()), now + 600),
            r#"{"ok":{"value":null}}"#
        );
        assert_eq!(
            run_op(
                &mut ov,
                &mut mem,
                KvOperation::Delete("k1".into()),
                now + 600
            ),
            r#"{"ok":{"existed":true}}"#
        );
        assert_eq!(
            run_op(
                &mut ov,
                &mut mem,
                KvOperation::List {
                    prefix: "".into(),
                    limit: 10,
                    value_budget: None,
                },
                now + 600,
            ),
            r#"{"ok":{"keys":[]}}"#
        );
        let get_k1 = KvRequest {
            store: "s".into(),
            tag: String::new(),
            op: KvOperation::Get("k1".into()),
        };
        let committed_check = mem
            .execute(&PendingKvOp::Query(get_k1.clone()), now + 600, &RawCodec)
            .unwrap();
        assert!(matches!(
            committed_check,
            PendingKvOutcome::QueriedGet { value: Some((v, _)), .. } if v == "v1"
        ));
        let mutations = ov.into_mutations(&[("s", 2, 64)], now + 600);
        assert!(matches!(
            mem.execute(&PendingKvOp::Batch(mutations), now + 600, &RawCodec)
                .unwrap(),
            PendingKvOutcome::BatchCommitted(true)
        ));
        let after_commit = mem
            .execute(&PendingKvOp::Query(get_k1), now + 600, &RawCodec)
            .unwrap();
        assert!(matches!(
            after_commit,
            PendingKvOutcome::QueriedGet { value: None, .. }
        ));
    }
}
