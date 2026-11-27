//! Bounded exponential-backoff supervision and pre-restart stamp verification (`contract/boxes.md` §5, §6.4).

use std::collections::VecDeque;
use std::fs;
use std::path::Path;
use std::time::{Duration, Instant};

use super::sandbox::path::beside;

#[derive(Clone, Copy)]
pub struct RestartPolicy {
    pub initial_ms: u64,
    pub max_ms: u64,
    pub max_restarts: usize,
    pub window: Duration,
}

pub struct Supervisor {
    policy: Option<RestartPolicy>,
    history: VecDeque<Instant>,
    due: Option<Instant>,
    permanently_dead: bool,
}

impl Supervisor {
    pub fn new(policy: Option<RestartPolicy>) -> Self {
        Supervisor {
            policy,
            history: VecDeque::new(),
            due: None,
            permanently_dead: false,
        }
    }

    pub fn on_death(&mut self, now: Instant) -> Option<Instant> {
        let Some(policy) = self.policy else {
            self.permanently_dead = true;
            self.due = None;
            return None;
        };
        if self.permanently_dead {
            self.due = None;
            return None;
        }
        while self
            .history
            .front()
            .is_some_and(|&ts| now.saturating_duration_since(ts) > policy.window)
        {
            self.history.pop_front();
        }
        if self.history.len() >= policy.max_restarts {
            self.permanently_dead = true;
            self.due = None;
            return None;
        }
        let attempt = u32::try_from(self.history.len()).unwrap_or(30).min(30);
        let factor = 1u64.checked_shl(attempt).unwrap_or(u64::MAX);
        let delay_ms = policy.initial_ms.saturating_mul(factor).min(policy.max_ms);
        self.history.push_back(now);
        let wake = now + Duration::from_millis(delay_ms);
        self.due = Some(wake);
        Some(wake)
    }

    pub fn next_due(&self) -> Option<Instant> {
        self.due
    }

    pub fn take_ready(&mut self, now: Instant) -> bool {
        if self.due.is_some_and(|at| at <= now) {
            self.due = None;
            true
        } else {
            false
        }
    }

    pub fn trip_permanent(&mut self) {
        self.due = None;
        self.permanently_dead = true;
    }
}

pub fn stamp_matches(folder: &Path, approved: &str) -> bool {
    let stamp = beside(folder, ".stamp");
    fs::read_to_string(stamp)
        .ok()
        .is_some_and(|text| text.strip_suffix('\n') == Some(approved))
}

pub const STDERR_RING_CAP: usize = 4096;

pub struct StderrRing {
    buf: Box<[u8; STDERR_RING_CAP]>,
    start: usize,
    len: usize,
}

impl Default for StderrRing {
    fn default() -> Self {
        StderrRing {
            buf: Box::new([0; STDERR_RING_CAP]),
            start: 0,
            len: 0,
        }
    }
}

impl StderrRing {
    pub fn push(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        if bytes.len() >= STDERR_RING_CAP {
            let tail = &bytes[bytes.len() - STDERR_RING_CAP..];
            self.buf.copy_from_slice(tail);
            self.start = 0;
            self.len = STDERR_RING_CAP;
            return;
        }
        for &b in bytes {
            if self.len < STDERR_RING_CAP {
                let write_at = (self.start + self.len) % STDERR_RING_CAP;
                self.buf[write_at] = b;
                self.len += 1;
            } else {
                self.buf[self.start] = b;
                self.start = (self.start + 1) % STDERR_RING_CAP;
            }
        }
    }

    pub fn take_bytes(&mut self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.len);
        for i in 0..self.len {
            out.push(self.buf[(self.start + i) % STDERR_RING_CAP]);
        }
        self.start = 0;
        self.len = 0;
        out
    }
}
