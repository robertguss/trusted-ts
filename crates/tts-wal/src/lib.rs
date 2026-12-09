//! Shared SQLite WAL persistence, hash-chain verification, compaction, and read-only recovery (`contract/boxes.md` §6.8–§6.9, §8).

mod chain;
mod counters;
mod group;
mod json_scan;
mod reader;
mod store;
mod workflows;
mod writer;

pub use chain::{ChainVerdict, GENESIS_HASH, SnapHashView, TurnHashView};
pub use group::{
    KvCodec, KvCondition, KvOperation, KvRequest, KvWrite, MemKv, PendingKvOp, PendingKvOutcome,
    PendingWalTurn, kv_now_ms,
};
pub use reader::{ActorSummary, StrictIntegrity, StrictVerifyReader, TurnSummaryRow, WalReader};
pub use store::{
    CompactPlan, CompactResult, ProcessPlan, RecoveryPlan, SnapshotRow, WalCompactor, WalStats,
    WalStore,
};

pub use workflows::{OpenStep, PendingWorkflow, TurnRow};
pub use writer::{WalAck, WalCommand, WalWriter};

#[cfg(test)]
mod tests {
    use rusqlite::{Connection, params};

    use super::{
        GENESIS_HASH, KvCondition, KvOperation, KvRequest, KvWrite, PendingKvOp, PendingKvOutcome,
        PendingWalTurn, WalReader, WalStore,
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
        let req = |op| {
            Some(PendingKvOp::Request(KvRequest {
                store: "main".into(),
                tag: r#""t""#.into(),
                op,
            }))
        };
        let put = |key: &str, value: &str| {
            req(KvOperation::Write(KvWrite {
                key: key.into(),
                value: value.into(),
                max_keys: 1,
                max_total_bytes: 1024,
                condition: KvCondition::Always,
                ttl_ms: None,
            }))
        };
        let items = vec![
            (
                batch_turn(1, r#"{"from":"schedule","name":"hb","tick":2}"#),
                put("a", "one"),
            ),
            (
                batch_turn(2, r#"{"from":"schedule","name":"hb","tick":1}"#),
                req(KvOperation::Get("a".into())),
            ),
            (
                batch_turn(3, r#"{"from":"caller","msg":{}}"#),
                put("b", "two"),
            ),
            (
                batch_turn(4, r#"{"from":"caller","msg":{}}"#),
                req(KvOperation::Delete("a".into())),
            ),
            (
                batch_turn(5, r#"{"from":"caller","msg":{}}"#),
                req(KvOperation::List {
                    prefix: String::new(),
                    limit: 10,
                    value_budget: None,
                }),
            ),
        ];
        let out = store.commit_batch(&items).unwrap();
        assert_eq!(out.len(), 5);
        assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
        for ((_, outcome), expected) in out.iter().zip([
            r#""ok":{"existed":false}"#,
            r#""ok":{"value":"one"}"#,
            r#""error":"quota_exceeded""#,
            r#""ok":{"existed":true}"#,
            r#""ok":{"keys":[]}"#,
        ]) {
            assert!(
                matches!(outcome, Some(PendingKvOutcome::Answer(answer)) if answer.contains(expected))
            );
        }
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
        let ro = WalReader::open(&db).unwrap();
        let tail = ro.load_turns(None, None).unwrap();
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

        {
            let store = WalStore::open(&db).unwrap();
            assert_eq!(store.next_schedule_tick("hb"), 5);
            assert_eq!(store.next_schedule_tick("other"), 1);
        }

        let _ = WalReader::backup(db.to_str().unwrap(), bak.to_str().unwrap()).unwrap();
        {
            let bak_store = WalStore::open(&bak).unwrap();
            assert_eq!(bak_store.next_schedule_tick("hb"), 5);
        }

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
        assert_eq!(PendingKvOp::prefix_upper_bound("u:").as_deref(), Some("u;"));
        assert_eq!(
            PendingKvOp::prefix_upper_bound("a\u{D7FF}").as_deref(),
            Some("a\u{E000}")
        );
        assert_eq!(
            PendingKvOp::prefix_upper_bound("a\u{10FFFF}").as_deref(),
            Some("b")
        );
        assert_eq!(PendingKvOp::prefix_upper_bound("\u{10FFFF}"), None);
    }
}
