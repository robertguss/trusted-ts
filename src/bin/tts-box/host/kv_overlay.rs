//! Leaf Code Mode execution state and synthetic frame tagging (`contract/boxes.md` §7.4).

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::time::Instant;

use tts_dx::codemode::{CodeModePolicySpec, compile_codemode_script};
use tts_dx::kv_overlay::KvOverlay;
use tts_vm::{CompiledEval, EvalError, Session};
use tts_wal::KvRequest;

use super::super::router::FrameId;

const CODEMODE_FRAME_BIT: u64 = 1 << 63;

pub(super) fn run_id_from_frame(frame: FrameId) -> Option<u64> {
    (frame & CODEMODE_FRAME_BIT != 0).then_some(frame & !CODEMODE_FRAME_BIT)
}

pub(super) fn codemode_frame(run_id: u64) -> FrameId {
    run_id | CODEMODE_FRAME_BIT
}

pub(super) enum CodeModeOrigin {
    Stdio {
        id_raw: String,
    },
    Http {
        conn_id: u64,
    },
    McpStdio {
        rpc_id: String,
    },
    McpHttp {
        conn_id: u64,
        rpc_id: String,
        session_id: Option<String>,
    },
}

impl CodeModeOrigin {
    pub(super) fn transport(&self) -> &'static str {
        match self {
            Self::Stdio { .. } => "stdio",
            Self::Http { .. } => "http",
            Self::McpStdio { .. } | Self::McpHttp { .. } => "mcp",
        }
    }

    pub(super) fn id_raw(&self) -> Option<&str> {
        match self {
            Self::Stdio { id_raw } => Some(id_raw.as_str()),
            Self::Http { .. } | Self::McpStdio { .. } | Self::McpHttp { .. } => None,
        }
    }
}

pub(super) struct CodeModeRun {
    pub(super) origin: CodeModeOrigin,
    pub(super) code: String,
    pub(super) traceparent: Option<String>,
    pub(super) session: Session,
    pub(super) overlay: KvOverlay,
    pub(super) deadline: Instant,
}

pub(super) struct PendingCodeModeReply {
    pub(super) origin: CodeModeOrigin,
    pub(super) ok_reply: String,
    pub(super) fail_reply: String,
    pub(super) ok_is_err: bool,
}

#[derive(Default)]
pub(super) struct CodeModeState {
    policy: Option<CodeModePolicySpec>,
    runs: BTreeMap<u64, CodeModeRun>,
    kv_queries: HashMap<u64, (u64, KvRequest)>,
    pending_commits: HashMap<u64, PendingCodeModeReply>,
    answers: VecDeque<(u64, String)>,
    next_run: u64,
}

impl CodeModeState {
    pub(super) fn with_policy(policy: CodeModePolicySpec) -> Self {
        Self {
            policy: Some(policy),
            next_run: 1,
            ..Self::default()
        }
    }

    pub(super) fn compile(
        &self,
        code: &str,
        cap: Option<usize>,
        fuel: Option<u64>,
        json_depth: usize,
        max_result_bytes: usize,
    ) -> Option<Result<CompiledEval, EvalError>> {
        self.policy.as_ref().map(|policy| {
            compile_codemode_script(policy, code, cap, fuel, json_depth, max_result_bytes)
        })
    }

    pub(super) fn has_active(&self) -> bool {
        !self.runs.is_empty() || !self.pending_commits.is_empty() || !self.answers.is_empty()
    }

    pub(super) fn active_count(&self) -> usize {
        self.runs.len() + self.pending_commits.len()
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.runs.values().map(|r| r.deadline).min()
    }

    pub(super) fn alloc_run_id(&mut self) -> u64 {
        let id = self.next_run.max(1);
        self.next_run = id.wrapping_add(1).max(1);
        id
    }

    pub(super) fn park_run(&mut self, run_id: u64, run: CodeModeRun) {
        self.runs.insert(run_id, run);
    }

    pub(super) fn take_run(&mut self, run_id: u64) -> Option<CodeModeRun> {
        self.runs.remove(&run_id)
    }

    pub(super) fn take_expired(&mut self, now: Instant) -> Vec<CodeModeRun> {
        let ids: Vec<u64> = self
            .runs
            .iter()
            .filter(|(_, r)| r.deadline <= now)
            .map(|(&id, _)| id)
            .collect();
        ids.into_iter()
            .filter_map(|id| self.runs.remove(&id))
            .collect()
    }

    pub(super) fn insert_kv_query(&mut self, query_id: u64, run_id: u64, req: KvRequest) {
        self.kv_queries.insert(query_id, (run_id, req));
    }

    pub(super) fn take_kv_query(&mut self, query_id: u64) -> Option<(u64, KvRequest)> {
        self.kv_queries.remove(&query_id)
    }

    pub(super) fn insert_commit(&mut self, commit_id: u64, pending: PendingCodeModeReply) {
        self.pending_commits.insert(commit_id, pending);
    }

    pub(super) fn take_commit(&mut self, commit_id: u64) -> Option<PendingCodeModeReply> {
        self.pending_commits.remove(&commit_id)
    }

    pub(super) fn push_answer(&mut self, run_id: u64, body: &str) {
        self.answers.push_back((run_id, format!("{{{body}}}")));
    }

    pub(super) fn has_pending_answers(&self) -> bool {
        !self.answers.is_empty()
    }

    pub(super) fn take_answer(&mut self) -> Option<(u64, String)> {
        self.answers.pop_front()
    }

    pub(super) fn take_answer_for(&mut self, run_id: u64) -> Option<String> {
        let pos = self.answers.iter().position(|(id, _)| *id == run_id)?;
        self.answers.remove(pos).map(|(_, ans)| ans)
    }
}
