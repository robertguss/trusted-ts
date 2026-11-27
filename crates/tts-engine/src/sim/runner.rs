//! Multi-seed preemption & invariant simulation runner (`contract.md` §10.1).

use std::path::Path;

use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::region::{self, RESERVE};

use super::manifest_spec::{JsonVal, load_manifest_spec, parse_json};
use super::synth::{
    Rng, gen_capability_reply_envelope, gen_entry_json, gen_misfit_json, quote_utf16,
};
use crate::compiler::{compile_file, typecheck_files};
use crate::runtime::{Config, Kind, Runtime};

const MAX_SLICES_PER_LINE: usize = 250_000;
const FUEL_CHOICES: [i64; 6] = [1, 2, 5, 13, 37, 127];

#[derive(Clone, Debug)]
pub struct SimOptions {
    pub seed_start: u64,
    pub seed_end: u64,
    pub steps: usize,
}

impl Default for SimOptions {
    fn default() -> Self {
        SimOptions {
            seed_start: 1,
            seed_end: 100,
            steps: 25,
        }
    }
}

#[derive(Clone, Debug)]
pub struct SimFailure {
    pub seed: u64,
    pub step: usize,
    pub actor: String,
    pub fuel: i64,
    pub reason: String,
    pub trace: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SimSummary {
    pub seeds_run: u64,
    pub turns_run: u64,
    pub misfits_rejected: u64,
}

struct TargetActor {
    instance_name: String,
    kind_name: String,
    cap: Option<u64>,
    program_idx: usize,
    has_capabilities: bool,
    schedules: Vec<String>,
}

struct CompiledSuite {
    base_config: Config,
    programs: Vec<(Vec<u16>, Program)>,
    names: Names,
    actors: Vec<TargetActor>,
}

impl CompiledSuite {
    fn build_runtime(&self, fuel: i64) -> Runtime {
        let mut cfg = self.base_config.clone();
        cfg.fuel = fuel.max(1);
        let kinds = self
            .programs
            .iter()
            .map(|(name, prog)| Kind {
                name: name.clone(),
                program: prog.clone(),
            })
            .collect();
        Runtime::headless(cfg, kinds, self.names.clone())
    }
}

fn kind_of_path(file: &Path) -> Result<(String, Vec<u16>), String> {
    let stem = file
        .file_name()
        .ok_or_else(|| format!("{}: invalid file name", file.display()))?
        .to_string_lossy();
    let kind_str = stem.strip_suffix(".ts").unwrap_or(&stem).to_string();
    let kind_u16 = kind_str.encode_utf16().collect();
    Ok((kind_str, kind_u16))
}

fn load_suite(target: &Path, run_typecheck: bool) -> Result<CompiledSuite, String> {
    if !region::reserved() {
        return Err(format!(
            "cannot reserve {RESERVE} bytes of address space for process memory"
        ));
    }
    let is_json = target
        .extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("json"));

    if is_json {
        let spec = load_manifest_spec(target)?;
        let mut unique_files = Vec::new();
        for actor in &spec.actors {
            if !unique_files.contains(&actor.program) {
                unique_files.push(actor.program.clone());
            }
        }
        if run_typecheck && !typecheck_files(&unique_files) {
            return Err("type-checking failed".to_string());
        }
        let mut names = Names::default();
        let mut programs: Vec<(Vec<u16>, Program)> = Vec::new();
        for file in &unique_files {
            let (kind_str, kind_u16) = kind_of_path(file)?;
            if programs.iter().any(|(k, _)| k == &kind_u16) {
                return Err(format!(
                    "{}: the kind {kind_str} is defined twice",
                    file.display()
                ));
            }
            let prog = compile_file(file, &mut names)?;
            programs.push((kind_u16, prog));
        }
        let mut actors = Vec::new();
        for actor in &spec.actors {
            let kind_u16: Vec<u16> = actor.kind.encode_utf16().collect();
            let program_idx = programs
                .iter()
                .position(|(k, _)| k == &kind_u16)
                .ok_or_else(|| format!("missing compiled kind {}", actor.kind))?;
            let instance_name = if actor.is_pool {
                format!("{}:sim1", actor.name)
            } else {
                actor.name.clone()
            };
            let schedules = if actor.is_pool {
                Vec::new()
            } else {
                spec.schedule
                    .iter()
                    .filter(|(_, to)| to == &actor.name)
                    .map(|(name, _)| name.clone())
                    .collect()
            };
            actors.push(TargetActor {
                instance_name,
                kind_name: actor.kind.clone(),
                cap: actor.cap,
                program_idx,
                has_capabilities: true,
                schedules,
            });
        }
        Ok(CompiledSuite {
            base_config: spec.config,
            programs,
            names,
            actors,
        })
    } else {
        if run_typecheck && !typecheck_files(&[target.to_path_buf()]) {
            return Err("type-checking failed".to_string());
        }
        let mut names = Names::default();
        let (kind_str, kind_u16) = kind_of_path(target)?;
        let program = compile_file(target, &mut names)?;
        let async_h = program.async_handle;
        Ok(CompiledSuite {
            base_config: Config::default(),
            programs: vec![(kind_u16, program)],
            names,
            actors: vec![TargetActor {
                instance_name: "a0".to_string(),
                kind_name: kind_str,
                cap: None,
                program_idx: 0,
                has_capabilities: async_h,
                schedules: Vec::new(),
            }],
        })
    }
}

fn quote_str(s: &str) -> String {
    let units: Vec<u16> = s.encode_utf16().collect();
    quote_utf16(&units)
}

fn extract_open_effect(reply_line: &str) -> Option<(&'static str, String)> {
    let parsed = parse_json(reply_line).ok()?;
    let reply = parsed.get("reply")?;
    let JsonVal::Obj(entries) = reply else {
        return None;
    };
    let [(key, effect_val)] = entries.as_slice() else {
        return None;
    };
    let kind = match key.as_str() {
        "ask" => "box",
        "http" => "http",
        "timer" => "timer",
        "peer" => "peer",
        _ => return None,
    };
    let tag_val = effect_val.get("tag")?;
    let tag_json = match tag_val {
        JsonVal::Num(n) => {
            let mut b = ryu_js::Buffer::new();
            b.format(*n).to_string()
        }
        JsonVal::Str(s) => quote_str(s),
        _ => return None,
    };
    Some((kind, tag_json))
}

fn check_reply_health(reply_line: &str) -> Result<bool, String> {
    let parsed = parse_json(reply_line).map_err(|e| format!("invalid engine reply JSON: {e}"))?;
    if let Some(err) = parsed.get("error").and_then(JsonVal::as_str) {
        match err {
            "bad_message" => return Ok(true),
            "invariant_violated" => {
                return Err(format!("invariant_violated ({reply_line})"));
            }
            "ended" => {
                let reason = parsed
                    .get("reason")
                    .and_then(JsonVal::as_str)
                    .unwrap_or("unknown");
                return Err(format!("process ended with {reason} ({reply_line})"));
            }
            other => {
                return Err(format!("unexpected engine error {other} ({reply_line})"));
            }
        }
    }
    Ok(false)
}

pub fn run_simulation(
    target: &Path,
    options: &SimOptions,
    run_typecheck: bool,
) -> Result<Result<SimSummary, SimFailure>, String> {
    let suite = load_suite(target, run_typecheck)?;
    let mut total_turns = 0u64;
    let mut total_misfits = 0u64;

    for seed in options.seed_start..=options.seed_end {
        let mut rng = Rng::new(seed);
        let fuel = FUEL_CHOICES[rng.below(FUEL_CHOICES.len())];
        let mut rt_preempt = suite.build_runtime(fuel);
        let mut rt_full = suite.build_runtime(10_000_000);
        let mut trace: Vec<String> = Vec::new();
        let mut next_id = 1u64;

        let mk_fail = |step: usize, actor: &str, reason: String, trace: Vec<String>| SimFailure {
            seed,
            step,
            actor: actor.to_string(),
            fuel,
            reason,
            trace,
        };
        let mut exec_both = |line: String,
                             step: usize,
                             actor_name: &str,
                             trace: &mut Vec<String>|
         -> Result<String, SimFailure> {
            trace.push(line.clone());
            let out_p = rt_preempt
                .execute_line(line.as_bytes(), MAX_SLICES_PER_LINE)
                .map_err(|r| mk_fail(step, actor_name, r.to_string(), trace.clone()))?;
            let out_f = rt_full
                .execute_line(line.as_bytes(), MAX_SLICES_PER_LINE)
                .map_err(|r| mk_fail(step, actor_name, r.to_string(), trace.clone()))?;
            if out_p != out_f || out_p.len() != 1 {
                return Err(mk_fail(
                    step,
                    actor_name,
                    format!(
                        "preemption mismatch: fuel={fuel} gave {out_p:?}, unpreempted gave {out_f:?}"
                    ),
                    trace.clone(),
                ));
            }
            Ok(out_p.into_iter().next().unwrap())
        };

        // 1. Spawn every actor in the suite and check initial invariant holds!
        for actor in &suite.actors {
            let cap_part = actor
                .cap
                .map_or(String::new(), |c| format!(r#","cap":{c}"#));
            let spawn_line = format!(
                r#"{{"id":{next_id},"op":"spawn","kind":{},"name":{}{cap_part}}}"#,
                quote_str(&actor.kind_name),
                quote_str(&actor.instance_name)
            );
            next_id += 1;
            let reply = match exec_both(spawn_line, 0, &actor.instance_name, &mut trace) {
                Ok(r) => r,
                Err(fail) => return Ok(Err(fail)),
            };
            let ok = parse_json(&reply)
                .ok()
                .and_then(|j| j.get("ok")?.as_bool())
                .unwrap_or(false);
            if !ok {
                return Ok(Err(mk_fail(
                    0,
                    &actor.instance_name,
                    format!("spawn failed: {reply}"),
                    trace,
                )));
            }
        }

        // 2. Drive `options.steps` adversarial turns across actors!
        let mut sched_ticks: Vec<Vec<u64>> = suite
            .actors
            .iter()
            .map(|a| vec![1; a.schedules.len()])
            .collect();
        for step_idx in 1..=options.steps {
            let actor_idx = (step_idx - 1 + (seed as usize)) % suite.actors.len();
            let actor = &suite.actors[actor_idx];
            let (_, prog) = &suite.programs[actor.program_idx];
            let msg_json = if rng.chance(15, 100) {
                gen_misfit_json(&prog.message, &mut rng)
            } else {
                let has_sched = !actor.schedules.is_empty();
                let entry_opt = gen_entry_json(
                    &prog.message,
                    &suite.names,
                    prog.async_handle,
                    actor.has_capabilities && (has_sched || suite.actors.len() > 1),
                    &mut rng,
                    step_idx - 1,
                );
                if has_sched && (entry_opt.is_none() || rng.chance(1, 2)) {
                    let s_idx = (step_idx - 1) % actor.schedules.len();
                    let tick = sched_ticks[actor_idx][s_idx];
                    sched_ticks[actor_idx][s_idx] += 1;
                    format!(
                        r#"{{"from":"schedule","name":{},"tick":{tick}}}"#,
                        quote_str(&actor.schedules[s_idx])
                    )
                } else {
                    entry_opt.unwrap_or_else(|| gen_misfit_json(&prog.message, &mut rng))
                }
            };

            let send_line = format!(
                r#"{{"id":{next_id},"op":"send","to":{},"msg":{msg_json}}}"#,
                quote_str(&actor.instance_name)
            );
            next_id += 1;
            let reply = match exec_both(send_line, step_idx, &actor.instance_name, &mut trace) {
                Ok(r) => r,
                Err(fail) => return Ok(Err(fail)),
            };
            total_turns += 1;

            // Allow `bad_reply` when random message echoes cycles/deep data, while catching all crashes & invariant violations!
            let parsed_reply = parse_json(&reply).ok();
            let err_code = parsed_reply
                .as_ref()
                .and_then(|j| j.get("error"))
                .and_then(JsonVal::as_str);
            if matches!(err_code, Some("bad_reply" | "too_large")) {
                continue;
            }
            match check_reply_health(&reply) {
                Ok(was_misfit) => total_misfits += u64::from(was_misfit),
                Err(reason) => {
                    return Ok(Err(mk_fail(step_idx, &actor.instance_name, reason, trace)));
                }
            }

            // If simulating a manifest actor that returned an outbound capability effect, drive up to 3 continuation envelopes!
            if actor.has_capabilities {
                let mut cur_reply = reply;
                for _ in 0..3 {
                    let Some((eff_kind, tag_json)) = extract_open_effect(&cur_reply) else {
                        break;
                    };
                    let Some(cont_env) = gen_capability_reply_envelope(
                        eff_kind,
                        &tag_json,
                        &prog.message,
                        &suite.names,
                        &mut rng,
                    ) else {
                        break;
                    };
                    let cont_line = format!(
                        r#"{{"id":{next_id},"op":"send","to":{},"msg":{cont_env}}}"#,
                        quote_str(&actor.instance_name)
                    );
                    next_id += 1;
                    let next_rep =
                        match exec_both(cont_line, step_idx, &actor.instance_name, &mut trace) {
                            Ok(r) => r,
                            Err(fail) => return Ok(Err(fail)),
                        };
                    total_turns += 1;
                    if let Err(reason) = check_reply_health(&next_rep) {
                        return Ok(Err(mk_fail(step_idx, &actor.instance_name, reason, trace)));
                    }
                    cur_reply = next_rep;
                }
            }
        }

        // 3. End-of-seed state snapshot equivalence check across preemptive vs unpreempted runtimes!
        for actor in &suite.actors {
            let snap_line = format!(
                r#"{{"id":{next_id},"op":"snapshot","name":{}}}"#,
                quote_str(&actor.instance_name)
            );
            next_id += 1;
            if let Err(fail) = exec_both(snap_line, options.steps, &actor.instance_name, &mut trace)
            {
                return Ok(Err(fail));
            }
        }
    }

    Ok(Ok(SimSummary {
        seeds_run: options.seed_end - options.seed_start + 1,
        turns_run: total_turns,
        misfits_rejected: total_misfits,
    }))
}
