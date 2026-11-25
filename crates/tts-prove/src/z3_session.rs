//! Persistent incremental `z3 -in -smt2` solver session with `(push)`/`(pop)` framing (`contract.md` §10.2).

use std::collections::HashMap;
use std::fmt::Write as FmtWrite;
use std::io::{BufRead, BufReader, BufWriter, Write as IoWrite};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use super::smt::{CheckResult, SMT_PRELUDE, parse_get_value, run_z3_batch_oneshot, run_z3_oneshot};

struct Z3Proc {
    child: Child,
    stdin: BufWriter<ChildStdin>,
    stdout: BufReader<ChildStdout>,
}

/// Warm interactive Z3 SMT-LIB2 solver session amortizing process startup and `SMT_PRELUDE`.
pub struct Z3Session {
    z3_bin: PathBuf,
    proc: Option<Z3Proc>,
    seq: u64,
    queries: usize,
    respawns: usize,
}

impl Z3Session {
    /// Creates a persistent session backed by `z3_bin` (spawning lazily on first query).
    pub fn new(z3_bin: PathBuf) -> Self {
        Self {
            z3_bin,
            proc: None,
            seq: 0,
            queries: 0,
            respawns: 0,
        }
    }

    /// Path to the underlying Z3 executable.
    pub fn z3_bin(&self) -> &Path {
        &self.z3_bin
    }

    /// Number of queries answered interactively over `(push)`/`(pop)` frames.
    pub fn interactive_queries(&self) -> usize {
        self.queries
    }

    /// Number of times a dead or desynchronized Z3 child process was respawned.
    pub fn respawn_count(&self) -> usize {
        self.respawns
    }

    /// Current live Z3 child OS PID, if warm.
    pub fn child_pid(&self) -> Option<u32> {
        self.proc.as_ref().map(|p| p.child.id())
    }

    /// Resets solver assertions/seeds between independent actors on a warm Z3 process so
    /// `--jobs=1` and `--jobs=<n>` observe identical solver state without respawning Z3.
    pub fn reset_context(&mut self) {
        if self.proc.is_some() {
            let mut payload = String::with_capacity(SMT_PRELUDE.len() + 16);
            payload.push_str("(reset)\n");
            payload.push_str(SMT_PRELUDE);
            let _ = self.send_and_read_until_sentinel(&payload);
        }
    }

    fn kill_and_reap(mut proc: Z3Proc) {
        drop(proc.stdin);
        let _ = proc.child.kill();
        let _ = proc.child.wait();
    }

    fn reset_proc(&mut self) {
        if let Some(proc) = self.proc.take() {
            Self::kill_and_reap(proc);
        }
    }

    fn ensure_proc(&mut self, count_respawn: bool) -> Result<(), ()> {
        if self.proc.is_some() {
            return Ok(());
        }
        let mut child = Command::new(&self.z3_bin)
            .args(["-in", "-smt2"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| ())?;
        let Some(stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(());
        };
        let Some(stdout) = child.stdout.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(());
        };
        self.proc = Some(Z3Proc {
            child,
            stdin: BufWriter::new(stdin),
            stdout: BufReader::new(stdout),
        });
        self.send_and_read_until_sentinel(SMT_PRELUDE)?;
        if count_respawn {
            self.respawns += 1;
        }
        Ok(())
    }

    fn send_and_read_until_sentinel(&mut self, payload: &str) -> Result<Vec<String>, ()> {
        self.seq = self.seq.wrapping_add(1);
        let sentinel = format!("__TTS_Z3_SYNC_{}__", self.seq);
        let Some(proc) = self.proc.as_mut() else {
            return Err(());
        };
        if proc.stdin.write_all(payload.as_bytes()).is_err()
            || writeln!(proc.stdin, "\n(echo \"{sentinel}\")").is_err()
            || proc.stdin.flush().is_err()
        {
            self.reset_proc();
            return Err(());
        }

        let mut lines = Vec::new();
        let mut buf = String::new();
        loop {
            buf.clear();
            match proc.stdout.read_line(&mut buf) {
                Ok(0) | Err(_) => {
                    self.reset_proc();
                    return Err(());
                }
                Ok(_) => {
                    let trimmed = buf.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    if trimmed.trim_matches('"') == sentinel {
                        return Ok(lines);
                    }
                    if trimmed.starts_with("(error") {
                        self.reset_proc();
                        return Err(());
                    }
                    lines.push(trimmed.to_string());
                }
            }
        }
    }

    fn query_once(
        &mut self,
        timeout_ms: u64,
        declarations_and_asserts: &str,
        model_vars: &[String],
        is_retry: bool,
    ) -> Result<CheckResult, ()> {
        self.ensure_proc(is_retry)?;
        let t_ms = timeout_ms.max(1);
        let mut cmd = String::with_capacity(declarations_and_asserts.len() + 96);
        let _ = writeln!(cmd, "(push 1)\n(set-option :timeout {t_ms})");
        cmd.push_str(declarations_and_asserts);
        cmd.push_str("\n(check-sat-using default)");
        let lines = self.send_and_read_until_sentinel(&cmd)?;
        let Some(status) = lines.first().map(String::as_str) else {
            self.reset_proc();
            return Err(());
        };
        match status {
            "unsat" => {
                self.send_and_read_until_sentinel("(pop 1)")?;
                self.queries += 1;
                Ok(CheckResult::Unsat)
            }
            "sat" => {
                if model_vars.is_empty() {
                    self.send_and_read_until_sentinel("(pop 1)")?;
                    self.queries += 1;
                    return Ok(CheckResult::Sat(HashMap::new()));
                }
                let mut gcmd = String::with_capacity(model_vars.len() * 12 + 32);
                gcmd.push_str("(get-value (");
                for (i, v) in model_vars.iter().enumerate() {
                    if i > 0 {
                        gcmd.push(' ');
                    }
                    gcmd.push_str(v);
                }
                gcmd.push_str("))\n(pop 1)");
                let mlines = self.send_and_read_until_sentinel(&gcmd)?;
                let model = parse_get_value(&mlines.join(" "));
                self.queries += 1;
                Ok(CheckResult::Sat(model))
            }
            other => {
                let reason = other.to_string();
                self.send_and_read_until_sentinel("(pop 1)")?;
                self.queries += 1;
                Ok(CheckResult::Unknown(reason))
            }
        }
    }

    /// Evaluates one SMT-LIB2 query inside a `(push 1) ... (pop 1)` frame, respawning on stream fault.
    pub fn query(
        &mut self,
        timeout_ms: u64,
        declarations_and_asserts: &str,
        model_vars: &[String],
    ) -> Result<CheckResult, String> {
        let had_proc = self.proc.is_some();
        if let Ok(res) = self.query_once(timeout_ms, declarations_and_asserts, model_vars, false) {
            return Ok(res);
        }
        if let Ok(res) = self.query_once(timeout_ms, declarations_and_asserts, model_vars, had_proc)
        {
            return Ok(res);
        }
        run_z3_oneshot(
            &self.z3_bin,
            timeout_ms,
            declarations_and_asserts,
            model_vars,
        )
    }

    fn batch_once(
        &mut self,
        timeout_ms: u64,
        declarations: &str,
        exprs: &[String],
        is_retry: bool,
    ) -> Result<Vec<String>, ()> {
        if exprs.is_empty() {
            return Ok(Vec::new());
        }
        self.ensure_proc(is_retry)?;
        let per_q_ms = timeout_ms.clamp(1, 2000);
        let mut cmd = String::with_capacity(declarations.len() + exprs.len() * 96 + 64);
        cmd.push_str("(push 1)\n");
        cmd.push_str(declarations);
        let _ = writeln!(cmd, "\n(set-option :timeout {per_q_ms})");
        for e in exprs {
            let _ = writeln!(
                cmd,
                "(push 1)\n(assert {e})\n(check-sat-using default)\n(pop 1)"
            );
        }
        cmd.push_str("(pop 1)");
        let lines = self.send_and_read_until_sentinel(&cmd)?;
        if lines.len() != exprs.len() {
            self.reset_proc();
            return Err(());
        }
        self.queries += exprs.len();
        Ok(lines)
    }

    /// Checks a batch of assertion disjuncts sharing `declarations` in one incremental frame.
    pub fn batch_statuses(
        &mut self,
        timeout_ms: u64,
        declarations: &str,
        exprs: &[String],
    ) -> Result<Vec<String>, String> {
        if exprs.is_empty() {
            return Ok(Vec::new());
        }
        let had_proc = self.proc.is_some();
        if let Ok(res) = self.batch_once(timeout_ms, declarations, exprs, false) {
            return Ok(res);
        }
        if let Ok(res) = self.batch_once(timeout_ms, declarations, exprs, had_proc) {
            return Ok(res);
        }
        run_z3_batch_oneshot(&self.z3_bin, timeout_ms, declarations, exprs)
    }
}

impl Drop for Z3Session {
    fn drop(&mut self) {
        self.reset_proc();
    }
}
