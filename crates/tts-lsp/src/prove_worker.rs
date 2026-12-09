//! Debounced background warm-`Z3Session` proof worker for `tts lsp`.

use std::collections::{BTreeMap, HashMap};
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tts_engine::compiler::check_diag::check_and_compile_in_memory;
use tts_kernel::names::Names;
use tts_prove::smt::find_z3;
use tts_prove::symexec::verify_actor_program_with_session;
use tts_prove::z3_session::Z3Session;

use super::analysis::{DocState, merged_diagnostics, publish_diagnostics_notification};
use super::rpc::write_message;

const DEBOUNCE: Duration = Duration::from_millis(40);
const LSP_Z3_UNWIND: usize = 16;
const LSP_Z3_TIMEOUT_MS: u64 = 5_000;

struct ProveJob {
    uri: String,
    path: PathBuf,
    version: i64,
    text: String,
    ready_at: Instant,
}

#[derive(Default)]
struct QueueState {
    pending: BTreeMap<String, ProveJob>,
    shutdown: bool,
}

pub(crate) struct ProveWorker {
    queue: Arc<(Mutex<QueueState>, Condvar)>,
    handle: Option<JoinHandle<()>>,
}

impl ProveWorker {
    pub(crate) fn spawn<W: Write + Send + 'static>(
        docs: Arc<Mutex<HashMap<String, DocState>>>,
        writer: Arc<Mutex<W>>,
    ) -> Option<Self> {
        let (z3_bin, _) = find_z3().ok()?;
        let _ = tts_kernel::region::reserved();
        let queue = Arc::new((Mutex::new(QueueState::default()), Condvar::new()));
        let worker_queue = Arc::clone(&queue);
        let handle = thread::Builder::new()
            .name("tts-lsp-prove".to_string())
            .spawn(move || worker_loop(z3_bin, worker_queue, docs, writer))
            .ok()?;
        Some(Self {
            queue,
            handle: Some(handle),
        })
    }

    pub(crate) fn enqueue(&self, uri: String, path: PathBuf, version: i64, text: String) {
        let (lock, cv) = &*self.queue;
        let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
        if st.shutdown {
            return;
        }
        st.pending.insert(
            uri.clone(),
            ProveJob {
                uri,
                path,
                version,
                text,
                ready_at: Instant::now() + DEBOUNCE,
            },
        );
        cv.notify_one();
    }

    pub(crate) fn cancel_uri(&self, uri: &str) {
        let (lock, _) = &*self.queue;
        let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
        st.pending.remove(uri);
    }

    pub(crate) fn shutdown(&mut self) {
        {
            let (lock, cv) = &*self.queue;
            let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
            st.shutdown = true;
            st.pending.clear();
            cv.notify_all();
        }
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ProveWorker {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn pop_ready_job(queue: &(Mutex<QueueState>, Condvar)) -> Option<ProveJob> {
    let (lock, cv) = queue;
    let mut st = lock.lock().unwrap_or_else(PoisonError::into_inner);
    loop {
        if st.shutdown {
            return None;
        }
        let now = Instant::now();
        let next_key = st
            .pending
            .iter()
            .min_by_key(|(_, j)| j.ready_at)
            .map(|(k, j)| (k.clone(), j.ready_at));
        match next_key {
            None => {
                st = cv.wait(st).unwrap_or_else(PoisonError::into_inner);
            }
            Some((key, ready_at)) if ready_at <= now => {
                return st.pending.remove(&key);
            }
            Some((_, ready_at)) => {
                let wait = ready_at.saturating_duration_since(now);
                let (guard, _) = cv
                    .wait_timeout(st, wait)
                    .unwrap_or_else(PoisonError::into_inner);
                st = guard;
            }
        }
    }
}

fn worker_loop<W: Write + Send + 'static>(
    z3_bin: PathBuf,
    queue: Arc<(Mutex<QueueState>, Condvar)>,
    docs: Arc<Mutex<HashMap<String, DocState>>>,
    writer: Arc<Mutex<W>>,
) {
    let mut session = Z3Session::new(z3_bin);
    while let Some(job) = pop_ready_job(&queue) {
        let mut names = Names::default();
        let (check_diags, compiled) =
            check_and_compile_in_memory(&job.path, Some(&job.text), &mut names);
        if !check_diags.is_empty() {
            continue;
        }
        let Ok((program, meta)) = compiled else {
            continue;
        };
        let stem = job
            .path
            .file_name()
            .map(|n| n.to_string_lossy())
            .unwrap_or_default();
        let actor_name = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
        let Ok(report) = verify_actor_program_with_session(
            &actor_name,
            &actor_name,
            &program,
            &names,
            &meta,
            &mut session,
            LSP_Z3_UNWIND,
            LSP_Z3_TIMEOUT_MS,
        ) else {
            continue;
        };
        let notif = {
            let mut guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(doc) = guard.get_mut(&job.uri) else {
                continue;
            };
            if doc.version != job.version {
                continue;
            }
            doc.proof_report = Some((job.version, report));
            let merged = merged_diagnostics(doc);
            publish_diagnostics_notification(&job.uri, &merged)
        };
        let mut out = writer.lock().unwrap_or_else(PoisonError::into_inner);
        let _ = write_message(&mut *out, &notif);
    }
}
