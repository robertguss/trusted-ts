//! Dedicated SQLite WAL writer and commit acknowledgments (`contract/boxes.md` §6.8, §6.9).

use std::collections::HashMap;
use std::sync::mpsc::{self, Receiver, SyncSender};
use std::thread::{self, JoinHandle};

use crate::{
    KvCodec, KvRequest, PendingKvOp, PendingKvOutcome, PendingWalTurn, SnapshotRow, WalStats,
    WalStore,
};

pub enum WalCommand {
    Commit(u64, PendingWalTurn, Option<PendingKvOp>),
    QueryKv(u64, KvRequest),
    CommitCodeMode(u64, PendingWalTurn, Vec<KvRequest>, Option<String>),
    SaveSnapshot(SnapshotRow, Vec<(u64, String, i64)>),
    Unprunable(String),
    Compact,
    Flush(u64),
    Shutdown,
}

pub enum WalAck {
    Committed {
        batch_ids: Vec<u64>,
        results: Vec<(u64, PendingWalTurn, Option<PendingKvOutcome>)>,
    },
    KvQueried(u64, PendingKvOutcome),
    CodeModeCommitted {
        id: u64,
        seq: u64,
        committed: bool,
    },
    Updated,
    Compacted((u64, u64, u64, u64)),
    Flushed(u64),
    Shutdown,
}

type Reply = Result<(WalAck, WalStats), String>;

pub struct WalWriter {
    pub commands: SyncSender<WalCommand>,
    pub replies: Receiver<Reply>,
    pub thread: JoinHandle<()>,
    pub stats: WalStats,
    pub snapshot_progress: HashMap<String, (u64, u64)>,
    pub next_workflow: u64,
}

impl WalWriter {
    pub fn start(
        store: WalStore,
        codec: impl KvCodec + Send + 'static,
        wake: impl Fn() + Send + 'static,
    ) -> std::io::Result<WalWriter> {
        let snapshot_progress = store
            .snapshot_progress()
            .map(|(name, seq, turns)| (name.to_owned(), (seq, turns)))
            .collect();
        let stats = store.stats();
        let next_workflow = store.next_workflow;
        let (commands, rx) = mpsc::sync_channel(256);
        let (tx, replies) = mpsc::channel();
        let thread = thread::Builder::new()
            .name("tts-wal".into())
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    write_commands(store, codec, &rx, &tx, &wake)
                }));
                let error = match result {
                    Ok(Ok(())) => None,
                    Ok(Err(error)) => Some(error),
                    Err(_) => Some("WAL writer panicked".into()),
                };
                if let Some(error) = error {
                    let _ = tx.send(Err(error));
                    wake();
                }
            })?;
        Ok(WalWriter {
            commands,
            replies,
            thread,
            stats,
            snapshot_progress,
            next_workflow,
        })
    }
}

fn write_commands(
    mut store: WalStore,
    codec: impl KvCodec,
    rx: &Receiver<WalCommand>,
    tx: &mpsc::Sender<Reply>,
    wake: &impl Fn(),
) -> Result<(), String> {
    let mut next = None;
    while let Some(command) = next.take().or_else(|| rx.recv().ok()) {
        let ack = match command {
            WalCommand::Commit(id, turn, op) => {
                let mut batch_ids = vec![id];
                let mut items = vec![(turn, op)];
                while let Ok(command) = rx.try_recv() {
                    match command {
                        WalCommand::Commit(id, turn, op) => {
                            batch_ids.push(id);
                            items.push((turn, op));
                        }
                        other => {
                            next = Some(other);
                            break;
                        }
                    }
                }
                let committed = store.commit_batch_with(&items, &codec)?;
                let results = items
                    .into_iter()
                    .zip(committed)
                    .map(|((turn, _), (seq, outcome))| (seq, turn, outcome))
                    .collect();
                WalAck::Committed { batch_ids, results }
            }
            WalCommand::QueryKv(id, query) => {
                WalAck::KvQueried(id, store.query_kv(&query, &codec)?)
            }
            WalCommand::CommitCodeMode(id, turn, mutations, fail_effect_json) => {
                let (seq, committed) = store.commit_codemode(
                    &turn,
                    &mutations,
                    fail_effect_json.as_deref(),
                    &codec,
                )?;
                WalAck::CodeModeCommitted { id, seq, committed }
            }
            WalCommand::SaveSnapshot(snapshot, timers) => {
                store.save_checkpoint(&snapshot, &timers)?;
                WalAck::Updated
            }
            WalCommand::Unprunable(process) => {
                store.mark_unprunable(&process);
                WalAck::Updated
            }
            WalCommand::Compact => WalAck::Compacted(store.prune_online()?),
            WalCommand::Flush(id) => {
                store.refresh_kv_counters()?;
                WalAck::Flushed(id)
            }
            WalCommand::Shutdown => WalAck::Shutdown,
        };
        let shutdown = matches!(ack, WalAck::Shutdown);
        if tx.send(Ok((ack, store.stats()))).is_err() {
            break;
        }
        wake();
        if shutdown {
            break;
        }
    }
    Ok(())
}
