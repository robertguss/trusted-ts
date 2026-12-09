//! In-process runner for offline WAL replay and Time Machine tools (`contract/boxes.md` §8.1, §8.3).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use tts_engine::compiler::loop_meta::AwaitSiteMeta;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};

use tts_engine::compiler::compile_file_with_meta;
use tts_engine::runtime::{Kind, Runtime};
use tts_engine::sim::manifest_spec::{JsonVal, ManifestSpec, load_manifest_spec, parse_json};
use tts_kernel::names::Names;
use tts_kernel::region::{self, RESERVE};
pub use tts_wal::{SnapshotRow, TurnRow, WalReader};

pub struct ActorCompileInfo {
    pub program_path: PathBuf,
    pub schema_hash: String,
    pub has_migrate: bool,
    pub has_invariant: bool,
    pub async_handle: bool,
    pub has_caps: bool,
    pub typed_out: bool,
    pub state_labels: BTreeSet<String>,
    pub message_labels: BTreeSet<String>,
    pub output_labels: BTreeSet<String>,
    pub await_sites: Vec<AwaitSiteMeta>,
}

fn shape_labels(schema: &ShapeSchema) -> BTreeSet<String> {
    let mut labels = BTreeSet::new();
    schema.reachable_labels(schema.root, &mut HashSet::new(), &mut labels);
    labels
}

fn output_labels(schema: &ShapeSchema) -> BTreeSet<String> {
    let roots = match &schema.nodes[schema.root as usize].kind {
        ShapeKind::Union(items) => items.as_slice(),
        _ => std::slice::from_ref(&schema.root),
    };
    let mut labels = BTreeSet::new();
    let mut seen = HashSet::new();
    for &id in roots {
        if let ShapeKind::Tuple(items) = &schema.nodes[id as usize].kind
            && let Some(&out) = items.get(1)
        {
            schema.reachable_labels(out, &mut seen, &mut labels);
        }
    }
    labels
}

pub struct CompiledManifest {
    spec: ManifestSpec,
    actors: Arc<HashMap<String, ActorCompileInfo>>,
    names: Vec<Vec<u16>>,
    kinds: Vec<Kind>,
}

impl CompiledManifest {
    pub fn actor_info(&self, kind: &str) -> Option<&ActorCompileInfo> {
        self.actors.get(kind)
    }

    pub fn actor_kinds(&self) -> Vec<&str> {
        let mut kinds: Vec<&str> = self.actors.keys().map(String::as_str).collect();
        kinds.sort_unstable();
        kinds
    }

    pub fn compile(manifest_path: &Path) -> Result<Self, String> {
        if !region::reserved() {
            return Err(format!(
                "cannot reserve {RESERVE} bytes of address space for process memory"
            ));
        }
        let spec = load_manifest_spec(manifest_path)?;
        let mut names = Names::default();
        let mut kinds = Vec::new();
        let mut actors = HashMap::new();
        for a in &spec.actors {
            if actors.contains_key(&a.kind) {
                continue;
            }
            let (program, meta) = compile_file_with_meta(&a.program, &mut names)?;
            actors.insert(
                a.kind.clone(),
                ActorCompileInfo {
                    program_path: a.program.clone(),
                    schema_hash: meta.state_schema_hash,
                    has_migrate: program.migrate.is_some(),
                    has_invariant: program.invariant.is_some(),
                    async_handle: meta.async_handle,
                    has_caps: program.async_handle,
                    state_labels: shape_labels(&meta.state_schema),
                    message_labels: shape_labels(&meta.msg_schema),
                    output_labels: output_labels(&meta.out_schema),
                    typed_out: !matches!(
                        meta.out_schema.nodes[meta.out_schema.root as usize].kind,
                        ShapeKind::Any
                    ),
                    await_sites: meta.await_sites,
                },
            );
            kinds.push(Kind {
                name: a.kind.encode_utf16().collect(),
                program,
            });
        }
        Ok(Self {
            spec,
            actors: Arc::new(actors),
            names: (0..names.count())
                .map(|id| names.units(id).to_vec())
                .collect(),
            kinds,
        })
    }
}

pub struct HeadlessHost {
    pub spec: ManifestSpec,
    actors: Arc<HashMap<String, ActorCompileInfo>>,
    rt: Runtime,
    next_id: u64,
}

impl HeadlessHost {
    pub fn actor_info(&self, kind: &str) -> Option<&ActorCompileInfo> {
        self.actors.get(kind)
    }

    pub fn from_manifest(manifest_path: &Path) -> Result<Self, String> {
        CompiledManifest::compile(manifest_path).map(|compiled| Self::from_compiled(&compiled))
    }

    pub fn from_compiled(compiled: &CompiledManifest) -> Self {
        let mut names = Names::default();
        for units in &compiled.names {
            names.intern(units);
        }
        let kinds = compiled
            .kinds
            .iter()
            .map(|kind| Kind {
                name: kind.name.clone(),
                program: kind.program.clone(),
            })
            .collect();
        let rt = Runtime::headless(compiled.spec.config.clone(), kinds, names);
        Self {
            spec: compiled.spec.clone(),
            actors: Arc::clone(&compiled.actors),
            rt,
            next_id: 1,
        }
    }

    pub fn inspect_cps_state(&self, name: &str) -> Option<JsonVal> {
        let raw = self.rt.inspect_cps_state(name)?;
        parse_json(std::str::from_utf8(&raw).ok()?).ok()
    }

    pub fn call(&mut self, body: &str) -> Result<String, String> {
        let id = self.next_id;
        self.next_id += 1;
        let line = format!(r#"{{"id":{id},{body}}}"#);
        let mut lines = self
            .rt
            .execute_line(line.as_bytes(), 1_000_000)
            .map_err(|e| format!("engine error: {e}"))?;
        if lines.len() != 1 {
            return Err(format!(
                "expected one engine reply, got {} replies",
                lines.len()
            ));
        }
        lines
            .pop()
            .ok_or_else(|| "engine produced no reply".to_string())
    }

    pub fn spawn_raw(
        &mut self,
        kind: &str,
        name: &str,
        cap: Option<u64>,
        state_json: Option<&str>,
        migrate: bool,
    ) -> Result<String, String> {
        let cap_f = cap.map_or_else(String::new, |c| format!(r#","cap":{c}"#));
        let state_f = state_json.map_or_else(String::new, |s| format!(r#","state":{s}"#));
        let mig_f = if migrate { r#","migrate":true"# } else { "" };
        self.call(&format!(
            r#""op":"spawn","kind":{},"name":{}{cap_f}{state_f}{mig_f}"#,
            json_quote(kind),
            json_quote(name)
        ))
    }

    pub fn spawn_from_snap(
        &mut self,
        kind: &str,
        name: &str,
        cap: Option<u64>,
        snap: Option<&SnapshotRow>,
    ) -> Result<bool, String> {
        let Some(s) = snap else {
            let resp = self.spawn_raw(kind, name, cap, None, false)?;
            return if is_ok_reply(&resp) {
                Ok(false)
            } else {
                Err(format!("spawn {name:?} failed: {resp}"))
            };
        };
        let info = self.actors.get(kind);
        let cur_hash = info.map_or("", |i| i.schema_hash.as_str());
        let has_migrate = info.is_some_and(|i| i.has_migrate);
        if let Some(cps) = &s.cps_state_json {
            if cur_hash != s.schema_hash {
                return Err(format!(
                    "cannot migrate {name:?}: suspended workflows in the WAL checkpoint"
                ));
            }
            let resp = self.spawn_raw(kind, name, cap, Some(cps), false)?;
            return if is_ok_reply(&resp) {
                Ok(false)
            } else {
                Err(format!(
                    "spawn suspended workflow for {name:?} failed: {resp}"
                ))
            };
        }
        if !cur_hash.is_empty() && !s.schema_hash.is_empty() && s.schema_hash != cur_hash {
            if !has_migrate {
                return Err(format!(
                    "snapshot schema mismatch for {name:?} ({} != {cur_hash}) and no migrate() exported",
                    s.schema_hash
                ));
            }
            let resp = self.spawn_raw(kind, name, cap, Some(&s.state_json), true)?;
            return if is_ok_reply(&resp) {
                Ok(true)
            } else {
                Err(format!("migrate spawn {name:?} failed: {resp}"))
            };
        }
        let resp = self.spawn_raw(kind, name, cap, Some(&s.state_json), false)?;
        if is_ok_reply(&resp) {
            return Ok(false);
        }
        if has_migrate {
            let mig_resp = self.spawn_raw(kind, name, cap, Some(&s.state_json), true)?;
            if is_ok_reply(&mig_resp) {
                return Ok(true);
            }
            return Err(format!("migrate spawn {name:?} failed: {mig_resp}"));
        }
        Err(format!("spawn {name:?} from snapshot failed: {resp}"))
    }

    pub fn rewind(&mut self, wal: &WalReader, target: &TurnRow) -> Result<String, String> {
        let seq = target.seq;
        let base_snap = wal.latest_snapshot_before(&target.process, seq)?;
        let snap_seq = base_snap.as_ref().map_or(0, |s| s.snap_seq);
        self.stop(&target.process);
        let mut alive = false;
        if let Some(s) = &base_snap {
            self.spawn_from_snap(&s.kind, &target.process, s.cap, Some(s))?;
            alive = true;
        }
        wal.for_each_turn_chunk(
            Some(&target.process),
            snap_seq + 1,
            Some(seq - 1),
            1024,
            |turns| {
                for t in turns {
                    if !alive {
                        self.spawn_from_snap(&t.kind, &target.process, t.cap, None)?;
                        alive = true;
                    }
                    let resp = self.replay_turn(t)?;
                    let parsed = parse_json(&resp).map_err(|e| format!("bad reply: {e}"))?;
                    if parsed.get("error").and_then(JsonVal::as_str) == Some("ended")
                        || t.effect_kind == "stop"
                    {
                        self.stop(&target.process);
                        alive = false;
                    }
                }
                Ok(true)
            },
        )?;
        if !alive {
            self.spawn_from_snap(&target.kind, &target.process, target.cap, None)?;
        }
        let pre_state = self
            .snapshot(&target.process)?
            .ok_or_else(|| format!("state before seq {seq} is not JSON-serializable"))?;
        Ok(pre_state)
    }

    pub fn replay_turn(&mut self, turn: &TurnRow) -> Result<String, String> {
        if turn.effect_kind == "abort" {
            if !self.rt.abort_suspended_workflow(&turn.process) {
                return Err(format!(
                    "turn seq {} has no suspended workflow to abort",
                    turn.seq
                ));
            }
            return Ok(format!(
                r#"{{"id":0,"reply":{{"abort":{}}}}}"#,
                turn.effect_json
            ));
        }
        self.send(&turn.process, &turn.envelope_json)
    }

    pub fn send(&mut self, name: &str, envelope_json: &str) -> Result<String, String> {
        self.call(&format!(
            r#""op":"send","to":{},"msg":{envelope_json}"#,
            json_quote(name)
        ))
    }

    pub fn stop(&mut self, name: &str) {
        let _ = self.call(&format!(r#""op":"stop","name":{}"#, json_quote(name)));
    }

    pub fn snapshot(&mut self, name: &str) -> Result<Option<String>, String> {
        let resp = self.call(&format!(r#""op":"snapshot","name":{}"#, json_quote(name)))?;
        let val = parse_json(&resp).map_err(|e| format!("bad snapshot reply: {e}"))?;
        if val.get("error").is_some() {
            return Ok(None);
        }
        Ok(val.get("state").map(format_json_val))
    }

    pub fn stats(&mut self, name: &str) -> Option<(u64, u64)> {
        let resp = self
            .call(&format!(r#""op":"stats","name":{}"#, json_quote(name)))
            .ok()?;
        let val = parse_json(&resp).ok()?;
        let st = val.get("stats")?;
        Some((
            st.get("used").and_then(JsonVal::as_u64).unwrap_or(0),
            st.get("handled").and_then(JsonVal::as_u64).unwrap_or(0),
        ))
    }
}

pub fn is_ok_reply(resp: &str) -> bool {
    parse_json(resp)
        .ok()
        .and_then(|v| v.get("ok").and_then(JsonVal::as_bool))
        == Some(true)
}

pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_json_val(v: &JsonVal) -> String {
    match v {
        JsonVal::Null => "null".to_string(),
        JsonVal::Bool(b) => b.to_string(),
        JsonVal::Num(n) => {
            if n.is_finite() {
                if n.fract() == 0.0 && n.abs() < 9_007_199_254_740_992.0 {
                    format!("{}", *n as i64)
                } else {
                    n.to_string()
                }
            } else {
                "null".to_string()
            }
        }
        JsonVal::Str(s) => json_quote(s),
        JsonVal::Arr(items) => {
            let parts: Vec<String> = items.iter().map(format_json_val).collect();
            format!("[{}]", parts.join(","))
        }
        JsonVal::Obj(entries) => {
            let parts: Vec<String> = entries
                .iter()
                .map(|(k, val)| format!("{}:{}", json_quote(k), format_json_val(val)))
                .collect();
            format!("{{{}}}", parts.join(","))
        }
    }
}

pub fn json_eq(a: &JsonVal, b: &JsonVal) -> bool {
    match (a, b) {
        (JsonVal::Null, JsonVal::Null) => true,
        (JsonVal::Bool(x), JsonVal::Bool(y)) => x == y,
        (JsonVal::Num(x), JsonVal::Num(y)) => x == y,
        (JsonVal::Str(x), JsonVal::Str(y)) => x == y,
        (JsonVal::Arr(xs), JsonVal::Arr(ys)) => {
            xs.len() == ys.len() && xs.iter().zip(ys).all(|(x, y)| json_eq(x, y))
        }
        (JsonVal::Obj(xs), JsonVal::Obj(ys)) => {
            xs.len() == ys.len()
                && xs.iter().all(|(kx, vx)| {
                    ys.iter()
                        .find(|(ky, _)| ky == kx)
                        .is_some_and(|(_, vy)| json_eq(vx, vy))
                })
        }
        _ => false,
    }
}
