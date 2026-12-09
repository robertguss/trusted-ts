//! Durable workflow stacks and suspended timer checkpoints (`contract/boxes.md` §6.8, §6.9).

use std::collections::{BTreeMap, HashMap};

use rusqlite::{Connection, params};

use crate::chain::has_column;
use crate::json_scan::{extract_tag_raw, parse_schedule_envelope};

#[derive(Clone, Debug)]
pub struct TurnRow {
    pub seq: u64,
    pub workflow_id: u64,
    pub process: String,
    pub kind: String,
    pub cap: Option<u64>,
    pub envelope_json: String,
    pub effect_kind: String,
    pub effect_json: String,
    pub prev_hash: String,
    pub row_hash: String,
}

#[derive(Clone, Debug)]
pub struct OpenStep {
    pub seq: u64,
    pub process: String,
    pub effect_kind: String,
    pub effect_json: String,
    pub peer_tag_in_parent: Option<String>,
    pub fire_at_ms: Option<i64>,
    first_seq: u64,
    completed_peer: Option<(String, u64)>,
}

#[derive(Clone, Debug)]
pub struct PendingWorkflow {
    pub workflow_id: u64,
    pub schedule: Option<(String, u64)>,
    pub stack: Vec<OpenStep>,
}

#[derive(Default)]
pub(crate) struct Workflows(BTreeMap<u64, PendingWorkflow>);

impl PendingWorkflow {
    pub fn collect(all_turns: &[TurnRow]) -> Vec<Self> {
        let mut workflows = Workflows::default();
        for t in all_turns {
            workflows.track(
                t.workflow_id,
                t.seq,
                &t.process,
                &t.envelope_json,
                &t.effect_kind,
                &t.effect_json,
            );
        }
        workflows.0.into_values().collect()
    }
}

impl Workflows {
    pub(crate) fn track(
        &mut self,
        workflow: u64,
        seq: u64,
        process: &str,
        envelope: &str,
        kind: &str,
        effect: &str,
    ) {
        match kind {
            "ask" | "http" | "timer" | "peer" | "kv" | "crypto" => {
                let wf = self.0.entry(workflow).or_insert_with(|| PendingWorkflow {
                    workflow_id: workflow,
                    schedule: parse_schedule_envelope(envelope),
                    stack: Vec::new(),
                });
                if let Some(top) = wf.stack.last_mut().filter(|s| s.process == process) {
                    top.seq = seq;
                    top.effect_kind = kind.into();
                    top.effect_json = effect.into();
                    top.fire_at_ms = None;
                    top.completed_peer = None;
                } else {
                    let peer_tag_in_parent = wf.stack.last().and_then(|parent| {
                        (parent.effect_kind == "peer")
                            .then(|| extract_tag_raw(&parent.effect_json))
                            .flatten()
                    });
                    wf.stack.push(OpenStep {
                        seq,
                        process: process.into(),
                        effect_kind: kind.into(),
                        effect_json: effect.into(),
                        peer_tag_in_parent,
                        first_seq: seq,
                        fire_at_ms: None,
                        completed_peer: None,
                    });
                }
            }
            "reply" | "stop" | "ended" | "abort" => {
                let Some(wf) = self.0.get_mut(&workflow) else {
                    return;
                };
                let child_tag = if wf.stack.last().is_some_and(|s| s.process == process) {
                    wf.stack.pop().and_then(|child| child.peer_tag_in_parent)
                } else {
                    wf.stack.last().and_then(|parent| {
                        (parent.effect_kind == "peer")
                            .then(|| extract_tag_raw(&parent.effect_json))
                            .flatten()
                    })
                };
                if let (Some(tag), Some(parent)) = (child_tag, wf.stack.last_mut()) {
                    let (answer_kind, answer) = match kind {
                        "abort" => ("error", effect),
                        "ended" => ("error", r#""peer_ended""#),
                        _ => ("ok", effect),
                    };
                    parent.effect_kind = format!("peer_{answer_kind}");
                    parent.effect_json = format!(r#"{{"tag":{tag},"{answer_kind}":{answer}}}"#);
                    parent.completed_peer = Some((process.into(), seq));
                }
                if wf.stack.is_empty() {
                    self.0.remove(&workflow);
                }
            }
            _ => {}
        }
    }

    pub(crate) fn pending(&self) -> impl Iterator<Item = &PendingWorkflow> {
        self.0.values()
    }

    pub(crate) fn watermarks(&self) -> HashMap<String, u64> {
        let mut limits: HashMap<String, u64> = HashMap::new();
        for step in self.0.values().flat_map(|wf| &wf.stack) {
            for (process, seq) in step.completed_peer.iter().map(|(p, s)| (p, *s)).chain(
                step.fire_at_ms
                    .is_none()
                    .then_some((&step.process, step.first_seq)),
            ) {
                limits
                    .entry(process.clone())
                    .and_modify(|min| *min = (*min).min(seq))
                    .or_insert(seq);
            }
        }
        limits
    }

    fn set_deadline(&mut self, workflow: u64, seq: u64, at: Option<i64>) {
        if let Some(step) = self.0.get_mut(&workflow).and_then(|wf| wf.stack.last_mut())
            && step.seq == seq
            && step.effect_kind == "timer"
        {
            step.fire_at_ms = at;
        }
    }

    pub(crate) fn save_timer(
        &self,
        conn: &Connection,
        process: &str,
        seq: u64,
        workflow: u64,
        tag: &str,
    ) -> rusqlite::Result<()> {
        let schedule = self.0.get(&workflow).and_then(|wf| wf.schedule.as_ref());
        conn.prepare_cached(
            "INSERT OR REPLACE INTO wal_meta (k, v)
             VALUES (?1, json_object('seq', ?2, 'workflow', ?3, 'tag', ?4, 'schedule', ?5, 'tick', ?6))",
        )?.execute(params![
            format!("cps_timer:{process}"), seq as i64, workflow as i64, tag,
            schedule.map(|(name, _)| name), schedule.map(|(_, tick)| *tick as i64),
        ])?;
        Ok(())
    }

    pub(crate) fn mark_timer(&mut self, workflow: u64, seq: u64, deadline: i64) {
        self.set_deadline(workflow, seq, Some(deadline));
    }

    pub(crate) fn read(conn: &Connection) -> Result<Self, String> {
        let err = |e: rusqlite::Error| format!("WAL workflow history: {e}");
        let mut index = Self::default();
        let mut seeds = if has_column(conn, "wal_snapshots", "cps_state_json") {
            timer_seeds(conn).map_err(err)?
        } else {
            BTreeMap::new()
        };
        let candidates: Vec<_> = seeds
            .iter()
            .filter_map(|(&seq, seed)| seed.at.is_none().then_some((seed.workflow, seq)))
            .collect();
        let mut stmt = conn.prepare(
            "SELECT seq, workflow_id, process, envelope_json, effect_kind, effect_json FROM wal_turns ORDER BY seq",
        ).map_err(err)?;
        let mut rows = stmt.query([]).map_err(err)?;
        while let Some(row) = rows.next().map_err(err)? {
            let seq = row.get::<_, i64>(0).map_err(err)? as u64;
            while let Some(entry) = seeds.first_entry().filter(|e| *e.key() < seq) {
                let (seq, seed) = entry.remove_entry();
                seed.apply(&mut index, seq, false);
            }
            index.track(
                row.get::<_, i64>(1).map_err(err)? as u64,
                seq,
                row.get_ref(2)
                    .map_err(err)?
                    .as_str()
                    .map_err(|e| e.to_string())?,
                row.get_ref(3)
                    .map_err(err)?
                    .as_str()
                    .map_err(|e| e.to_string())?,
                row.get_ref(4)
                    .map_err(err)?
                    .as_str()
                    .map_err(|e| e.to_string())?,
                row.get_ref(5)
                    .map_err(err)?
                    .as_str()
                    .map_err(|e| e.to_string())?,
            );
            if let Some(seed) = seeds.remove(&seq) {
                seed.apply(&mut index, seq, true);
            }
        }
        for (seq, seed) in seeds {
            seed.apply(&mut index, seq, false);
        }
        for (workflow, seq) in candidates {
            if index
                .0
                .get(&workflow)
                .and_then(|w| w.stack.last())
                .is_some_and(|step| step.seq == seq && step.effect_kind == "timer")
            {
                return Err(format!(
                    "WAL timer checkpoint at sequence {seq} is missing its deadline"
                ));
            }
        }
        Ok(index)
    }
}

struct TimerSeed {
    process: String,
    workflow: u64,
    tag: String,
    at: Option<i64>,
    schedule: Option<(String, u64)>,
}

impl TimerSeed {
    fn apply(self, index: &mut Workflows, seq: u64, has_turn: bool) {
        if !has_turn {
            index.track(
                self.workflow,
                seq,
                &self.process,
                "null",
                "timer",
                &format!(r#"{{"afterMs":0,"tag":{}}}"#, self.tag),
            );
        }
        if let Some(wf) = index.0.get_mut(&self.workflow)
            && self.schedule.is_some()
        {
            wf.schedule = self.schedule;
        }
        index.set_deadline(self.workflow, seq, self.at);
    }
}

fn timer_seeds(conn: &Connection) -> rusqlite::Result<BTreeMap<u64, TimerSeed>> {
    let mut stmt = conn.prepare(
        "SELECT json_extract(m.v, '$.seq'), substr(m.k, 11), json_extract(m.v, '$.workflow'),
                json_extract(m.v, '$.tag'), t.fire_at_ms,
                json_extract(m.v, '$.schedule'), json_extract(m.v, '$.tick')
         FROM wal_meta m LEFT JOIN wal_timers t
           ON t.process = substr(m.k, 11) AND t.wf_id = json_extract(m.v, '$.workflow')
         WHERE m.k >= 'cps_timer:' AND m.k < 'cps_timer;'",
    )?;
    stmt.query_map([], |r| {
        let schedule = r
            .get::<_, Option<String>>(5)?
            .zip(r.get::<_, Option<i64>>(6)?)
            .map(|(name, tick)| (name, tick as u64));
        Ok((
            r.get::<_, i64>(0)? as u64,
            TimerSeed {
                process: r.get(1)?,
                workflow: r.get::<_, i64>(2)? as u64,
                tag: r.get(3)?,
                at: r.get(4)?,
                schedule,
            },
        ))
    })?
    .collect()
}
