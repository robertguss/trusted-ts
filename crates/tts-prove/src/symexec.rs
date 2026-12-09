//! Z3 verification-condition generator (`init_invariant`, `handle_no_panic`, `inductive_invariant`) and VM counterexample confirmer.

use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use tts_engine::compiler::meta::ProgramMeta;
use tts_engine::runtime::{Config, Kind, Runtime};
use tts_engine::sim::manifest_spec::{JsonVal, parse_json};
use tts_engine::sim::synth::{is_async_answer_member, quote_utf16};
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::message::Type;
use tts_kernel::names::Names;
use tts_kernel::value::{Tag, Value};

use super::domain::SymCtx;
use super::exec::{explore_fn, synthesize_candidates_for_unwind};
use super::smt::{
    CheckResult, SmtVal, push_conds, smt_and_all, smt_not, smt_real_literal, smt_string_literal,
};
pub use super::types::ObligationStatus;
use super::types::{
    InstSource, JsonTpl, LoopCertEntry, LoopFailure, ProveEnv, SymArr, SymField, SymHeap, SymMap,
    SymVal,
};
use super::unwind_sym::{FaultPath, UnwindPath, flatten_choices, format_loc, returns_true_smt};
use super::z3_session::Z3Session;

#[derive(Clone, Debug)]
pub struct Counterexample {
    pub location: String,
    pub state_json: Option<String>,
    pub msg_json: Option<String>,
    pub vm_confirmation: Option<String>,
}

#[derive(Clone, Debug)]
pub struct ObligationReport {
    pub name: &'static str,
    pub paths_checked: usize,
    pub status: ObligationStatus,
    pub detail: String,
    pub counterexample: Option<Counterexample>,
    pub candidate_invariants: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ActorProofReport {
    pub actor: String,
    pub obligations: Vec<ObligationReport>,
    pub(crate) loop_invariants: Vec<LoopCertEntry>,
}

struct CexEnv<'a> {
    kind_name: &'a str,
    env: ProveEnv<'a>,
    state_tpl: &'a JsonTpl,
    msg_tpl: &'a JsonTpl,
}

impl CexEnv<'_> {
    fn build(
        &self,
        ctx: &SymCtx<'_>,
        model: &HashMap<String, SmtVal>,
        location: String,
    ) -> Counterexample {
        let st_j = ctx.materialize(self.state_tpl, model);
        let msg_j = ctx.materialize(self.msg_tpl, model);
        let vm_c = confirm_in_vm(
            self.kind_name,
            self.env.program,
            self.env.names,
            st_j.as_deref(),
            msg_j.as_deref(),
        );
        Counterexample {
            location,
            state_json: st_j,
            msg_json: msg_j,
            vm_confirmation: vm_c,
        }
    }

    fn retry_from_start(&self, cex: &Counterexample) -> Option<Counterexample> {
        let (mut vm, _) = spawn_vm(self.kind_name, self.env.program, self.env.names, None)?;
        let snapshot = vm
            .execute_line(br#"{"id":2,"op":"snapshot","name":"p"}"#, 10_000)
            .ok()?;
        let state = snapshot
            .first()?
            .strip_prefix(r#"{"id":2,"state":"#)?
            .strip_suffix('}')?;
        let confirmed = confirm_in_vm(
            self.kind_name,
            self.env.program,
            self.env.names,
            Some(state),
            Some(cex.msg_json.as_deref()?),
        )?;
        vm_transition_violation(&confirmed).then(|| Counterexample {
            state_json: Some(state.to_string()),
            vm_confirmation: Some(confirmed),
            ..cex.clone()
        })
    }
}

fn nearby_integer_model(model: &SmtModel) -> SmtModel {
    model
        .iter()
        .map(|(name, val)| {
            let val = match val {
                SmtVal::Real(n)
                    if n.abs() <= 9007199254740991.0 && (n.round() - n).abs() <= 0.000001 =>
                {
                    SmtVal::Real(n.round())
                }
                other => other.clone(),
            };
            (name.clone(), val)
        })
        .collect()
}

fn confirms_transition_violation(cex: &Counterexample) -> bool {
    cex.vm_confirmation
        .as_deref()
        .is_some_and(vm_transition_violation)
}

fn vm_transition_violation(line: &str) -> bool {
    let Ok(reply) = parse_json(line) else {
        return false;
    };
    reply
        .get("id")
        .and_then(JsonVal::as_u64)
        .is_some_and(|id| id >= 2)
        && reply.get("error").and_then(JsonVal::as_str) == Some("invariant_violated")
}

fn vm_transition_error(line: &str) -> bool {
    let Ok(reply) = parse_json(line) else {
        return false;
    };
    reply
        .get("id")
        .and_then(JsonVal::as_u64)
        .is_some_and(|id| id >= 2)
        && reply.get("error").is_some()
}

pub(crate) fn timer_cex_uses_cancelled(
    kind_name: &str,
    program: &Program,
    names: &Names,
    state_json: Option<&str>,
    msg_json: Option<&str>,
) -> bool {
    let ok_reply = replay_in_vm(kind_name, program, names, state_json, msg_json, false);
    !ok_reply.as_deref().is_some_and(vm_transition_error)
}

fn confirm_in_vm(
    kind_name: &str,
    program: &Program,
    names: &Names,
    state_json: Option<&str>,
    msg_json: Option<&str>,
) -> Option<String> {
    let first = replay_in_vm(kind_name, program, names, state_json, msg_json, false);
    if program.async_handle
        && msg_json.is_some()
        && !first.as_deref().is_some_and(vm_transition_error)
    {
        let cancelled = replay_in_vm(kind_name, program, names, state_json, msg_json, true);
        if cancelled.as_deref().is_some_and(vm_transition_error) {
            return cancelled;
        }
    }
    first
}

fn spawn_vm(
    kind_name: &str,
    program: &Program,
    names: &Names,
    state_json: Option<&str>,
) -> Option<(Runtime, String)> {
    let kind_units: Vec<u16> = kind_name.encode_utf16().collect();
    let mut rt = Runtime::headless(
        Config::default(),
        vec![Kind {
            name: kind_units.clone(),
            program: program.clone(),
        }],
        names.clone(),
    );
    let kind_q = quote_utf16(&kind_units);
    let spawn_line = match state_json {
        Some(st) => format!(r#"{{"id":1,"op":"spawn","kind":{kind_q},"name":"p","state":{st}}}"#),
        None => format!(r#"{{"id":1,"op":"spawn","kind":{kind_q},"name":"p"}}"#),
    };
    let spawn_out = rt
        .execute_line(spawn_line.as_bytes(), 10_000)
        .ok()?
        .into_iter()
        .next()?;
    Some((rt, spawn_out))
}

fn replay_in_vm(
    kind_name: &str,
    program: &Program,
    names: &Names,
    state_json: Option<&str>,
    msg_json: Option<&str>,
    cancelled: bool,
) -> Option<String> {
    let (mut rt, spawn_out) = spawn_vm(kind_name, program, names, state_json)?;
    let Some(msg) = msg_json.filter(|_| !spawn_out.contains(r#""error":"#)) else {
        return Some(spawn_out);
    };
    let send_line = format!(r#"{{"id":2,"op":"send","to":"p","msg":{msg}}}"#);
    let mut reply = rt
        .execute_line(send_line.as_bytes(), 10_000)
        .ok()?
        .into_iter()
        .next()?;
    if program.async_handle {
        let timer_error = if cancelled {
            r#","error":"cancelled""#
        } else {
            ""
        };
        for id in 3..=18 {
            let Some(tag) = parse_json(&reply).ok().and_then(|out| {
                let tag = out.get("reply")?.get("timer")?.get("tag")?.as_str()?;
                Some(quote_utf16(&tag.encode_utf16().collect::<Vec<_>>()))
            }) else {
                break;
            };
            let resume = format!(
                r#"{{"id":{id},"op":"send","to":"p","msg":{{"from":"timer","tag":{tag}{timer_error}}}}}"#
            );
            reply = rt
                .execute_line(resume.as_bytes(), 10_000)
                .ok()?
                .into_iter()
                .next()?;
        }
    }
    Some(reply)
}

struct ObTrack {
    paths: usize,
    outcome: (
        ObligationStatus,
        String,
        Option<Counterexample>,
        Vec<String>,
    ),
}

impl ObTrack {
    fn proved(detail: &str) -> Self {
        ObTrack {
            paths: 0,
            outcome: (
                ObligationStatus::Proved,
                detail.to_string(),
                None,
                Vec::new(),
            ),
        }
    }

    fn is_proved(&self) -> bool {
        self.outcome.0 == ObligationStatus::Proved
    }

    fn add_paths(&mut self, count: usize) {
        self.paths += count;
    }

    fn fail(&mut self, status: ObligationStatus, detail: String, cex: Option<Counterexample>) {
        self.outcome = (status, detail, cex, Vec::new());
    }

    fn fail_with_candidates(
        &mut self,
        status: ObligationStatus,
        detail: String,
        cex: Option<Counterexample>,
        candidates: Vec<String>,
    ) {
        self.outcome = (status, detail, cex, candidates);
    }

    fn into_report(self, name: &'static str) -> ObligationReport {
        let (status, detail, counterexample, candidate_invariants) = self.outcome;
        ObligationReport {
            name,
            paths_checked: self.paths.max(1),
            status,
            detail,
            counterexample,
            candidate_invariants,
        }
    }
}

fn plain_cex(location: String, vm_confirmation: Option<String>) -> Counterexample {
    Counterexample {
        location,
        state_json: None,
        msg_json: None,
        vm_confirmation,
    }
}

type SmtModel = HashMap<String, SmtVal>;

fn first_sat_fault<'a>(
    ctx: &mut SymCtx<'_>,
    prefix: &[String],
    faults: &'a [FaultPath],
) -> Result<Option<(&'a FaultPath, SmtModel)>, String> {
    for f in faults {
        let mut cs = prefix.to_vec();
        if push_conds(&mut cs, &f.conds)
            && let CheckResult::Sat(model) = ctx.query(&smt_and_all(&cs))?
        {
            return Ok(Some((f, model)));
        }
    }
    Ok(None)
}

fn first_non_unsat_unwind<'a>(
    ctx: &mut SymCtx<'_>,
    prefix: &[String],
    unwinds: &'a [UnwindPath],
) -> Result<Option<&'a UnwindPath>, String> {
    for u in unwinds {
        let mut cs = prefix.to_vec();
        if push_conds(&mut cs, &u.conds)
            && !matches!(ctx.query(&smt_and_all(&cs))?, CheckResult::Unsat)
        {
            return Ok(Some(u));
        }
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
pub fn verify_actor_program(
    actor_name: &str,
    kind_name: &str,
    program: &Program,
    names: &Names,
    meta: &ProgramMeta,
    z3_bin: &Path,
    unwind: usize,
    timeout_ms: u64,
) -> Result<ActorProofReport, String> {
    let mut session = Z3Session::new(z3_bin.to_path_buf());
    verify_actor_program_with_session(
        actor_name,
        kind_name,
        program,
        names,
        meta,
        &mut session,
        unwind,
        timeout_ms,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn verify_actor_program_with_session(
    actor_name: &str,
    kind_name: &str,
    program: &Program,
    names: &Names,
    meta: &ProgramMeta,
    session: &mut Z3Session,
    unwind: usize,
    timeout_ms: u64,
) -> Result<ActorProofReport, String> {
    session.reset_context();
    let env = ProveEnv {
        program,
        names,
        meta,
    };
    let mut obligations = Vec::new();

    if let Some(inv_fn) = program.invariant {
        obligations.push(check_init_invariant(
            kind_name, env, session, unwind, timeout_ms, inv_fn,
        )?);
    }

    let branch_types: Vec<u32> = match &program.message.types[program.message.root as usize] {
        Type::Union(members) => members
            .iter()
            .map(|m| m.ty)
            .filter(|&bty| {
                !program.async_handle || !is_async_answer_member(&program.message, names, bty)
            })
            .collect(),
        _ => vec![program.message.root],
    };

    let mut panic = ObTrack::proved(
        "0 `error` or `unsupported` faults across all reachable `(state, msg)` branches",
    );
    let mut ind = ObTrack::proved(
        "all returning `[nextState, reply]` transitions preserve `invariant(nextState) === true`",
    );
    let mut loop_certs: Vec<LoopCertEntry> = Vec::new();
    let mut loop_fail: Option<(LoopFailure, Option<String>, Option<String>)> = None;
    let mut unconfirmed = None;

    for branch_ty in branch_types {
        let mut ctx = SymCtx::new(env, session, timeout_ms);
        let mut heap = SymHeap::default();
        let (state_val, state_tpl) = ctx.instantiate(
            InstSource::State(meta.state_schema.root),
            &mut heap,
            true,
            (0, &[]),
        );
        let (msg_val, msg_tpl) =
            ctx.instantiate(InstSource::Msg(branch_ty), &mut heap, true, (0, &[]));
        if !ctx.take_inst_unwinds().is_empty() {
            for obligation in [&mut panic, &mut ind] {
                if obligation.is_proved() {
                    obligation.fail(
                        ObligationStatus::Unproved,
                        "input schema exceeds symbolic instantiation depth".to_string(),
                        None,
                    );
                }
            }
            continue;
        }
        let cex_env = CexEnv {
            kind_name,
            env,
            state_tpl: &state_tpl,
            msg_tpl: &msg_tpl,
        };

        let inv_pre = if let Some(inv_fn) = program.invariant {
            let pre = explore_fn(
                env,
                &mut ctx,
                inv_fn,
                std::slice::from_ref(&state_val),
                heap.clone(),
                Vec::new(),
                unwind,
            );
            if let Some(bound) = first_non_unsat_unwind(&mut ctx, &[], &pre.unwinds)? {
                let cands = synthesize_candidates_for_unwind(env, &mut ctx, bound, unwind);
                for obligation in [&mut panic, &mut ind] {
                    if obligation.is_proved() {
                        obligation.fail_with_candidates(
                            ObligationStatus::Unproved,
                            format!(
                                "symbolic bound exceeded in invariant(state) at {}",
                                bound.location
                            ),
                            Some(plain_cex(bound.location.clone(), None)),
                            cands.clone(),
                        );
                    }
                }
                continue;
            }
            returns_true_smt(&pre.returns)
        } else {
            "true".to_string()
        };
        if inv_pre == "false" {
            continue;
        }

        let handle_sum = explore_fn(
            env,
            &mut ctx,
            program.handle,
            &[state_val, msg_val],
            heap,
            vec![inv_pre],
            unwind,
        );
        panic.add_paths(handle_sum.paths_checked.max(1));
        if let Some(lf) = ctx.finish_loop_results(&mut loop_certs)
            && loop_fail.is_none()
        {
            let st_j = lf
                .model
                .as_ref()
                .and_then(|m| ctx.materialize(&state_tpl, m));
            let msg_j = lf.model.as_ref().and_then(|m| ctx.materialize(&msg_tpl, m));
            loop_certs.push(LoopCertEntry {
                location: lf.location.clone(),
                kind: "explicit (@invariant)",
                formula: lf.detail.clone(),
                status: lf.status,
            });
            loop_fail = Some((lf, st_j, msg_j));
        }

        if panic.is_proved() && !handle_sum.faults.is_empty() {
            let mut common = BTreeMap::<_, Vec<String>>::new();
            for fault in &handle_sum.faults {
                common
                    .entry((&fault.location, fault.reason.as_str()))
                    .and_modify(|conds| conds.retain(|cond| fault.conds.contains(cond)))
                    .or_insert_with(|| fault.conds.clone());
            }
            let grouped: Vec<_> = common.values().map(|conds| smt_and_all(conds)).collect();
            let exprs: Vec<String> = handle_sum
                .faults
                .iter()
                .map(|f| smt_and_all(&f.conds))
                .collect();
            let faults = if grouped.len() < exprs.len() && ctx.quick_unsat(&grouped)? {
                CheckResult::Unsat
            } else {
                ctx.check_disjuncts(&exprs)?
            };
            match faults {
                CheckResult::Unsat => {}
                CheckResult::Unknown(r) => panic.fail(
                    ObligationStatus::Unproved,
                    format!("solver returned `{r}` checking `handle` faults"),
                    None,
                ),
                CheckResult::Sat(_) => {
                    if let Some((f, model)) = first_sat_fault(&mut ctx, &[], &handle_sum.faults)? {
                        panic.fail(
                            ObligationStatus::Falsified,
                            format!("reachable `{}` fault in `handle`", f.reason.as_str()),
                            Some(cex_env.build(&ctx, &model, f.location.clone())),
                        );
                    } else {
                        panic.fail(
                            ObligationStatus::Unproved,
                            "solver found a possible `handle` fault without an individual witness"
                                .to_string(),
                            None,
                        );
                    }
                }
            }
        }

        if (panic.is_proved() || (program.invariant.is_some() && ind.is_proved()))
            && !handle_sum.unwinds.is_empty()
        {
            let exprs: Vec<String> = handle_sum
                .unwinds
                .iter()
                .map(|u| smt_and_all(&u.conds))
                .collect();
            if !matches!(ctx.check_disjuncts(&exprs)?, CheckResult::Unsat)
                && let Some(u) = first_non_unsat_unwind(&mut ctx, &[], &handle_sum.unwinds)?
            {
                let cands = synthesize_candidates_for_unwind(env, &mut ctx, u, unwind);
                for ob in [&mut panic, &mut ind] {
                    if ob.is_proved() {
                        ob.fail_with_candidates(
                            ObligationStatus::Unproved,
                            format!(
                                "incomplete symbolic path (--unwind={unwind}) at {}",
                                u.location
                            ),
                            Some(plain_cex(u.location.clone(), None)),
                            cands.clone(),
                        );
                    }
                }
            }
        }

        let mut branch_ind_viols: Vec<String> = Vec::new();
        let mut common_paths: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (rconds, rheap, rval) in handle_sum.returns {
            for (cs_ret, ret_leaf) in flatten_choices(&rval) {
                let mut path_cs = rconds.clone();
                if !push_conds(&mut path_cs, &cs_ret) {
                    continue;
                }
                let SymVal::Arr(ret_aid) = ret_leaf else {
                    if panic.is_proved()
                        && let CheckResult::Sat(model) = ctx.query(&smt_and_all(&path_cs))?
                    {
                        panic.fail(
                            ObligationStatus::Falsified,
                            "`handle` returned non-tuple value (`ended: \"error\"`)".to_string(),
                            Some(cex_env.build(
                                &ctx,
                                &model,
                                format_loc(program, program.handle, 0),
                            )),
                        );
                    }
                    continue;
                };
                let Some(inv_fn) = program.invariant.filter(|_| ind.is_proved()) else {
                    continue;
                };
                let next_state = match rheap.array(ret_aid) {
                    SymArr::Exact(items) => items.first().cloned().unwrap_or(SymVal::Undefined),
                    SymArr::Symbolic { .. } => SymVal::Undefined,
                };
                let post_sum = explore_fn(
                    env,
                    &mut ctx,
                    inv_fn,
                    &[next_state],
                    rheap.clone(),
                    Vec::new(),
                    unwind,
                );
                ind.add_paths(post_sum.paths_checked.max(1));

                if let Some((f, model)) = first_sat_fault(&mut ctx, &path_cs, &post_sum.faults)? {
                    ind.fail(
                        ObligationStatus::Falsified,
                        format!("`invariant(nextState)` faults with `{}`", f.reason.as_str()),
                        Some(cex_env.build(&ctx, &model, f.location.clone())),
                    );
                } else if let Some(u) =
                    first_non_unsat_unwind(&mut ctx, &path_cs, &post_sum.unwinds)?
                {
                    let cands = synthesize_candidates_for_unwind(env, &mut ctx, u, unwind);
                    ind.fail_with_candidates(
                        ObligationStatus::Unproved,
                        format!("loop bound (--unwind={unwind}) exceeded in `invariant(nextState)` at {}", u.location),
                        Some(plain_cex(u.location.clone(), None)),
                        cands,
                    );
                } else {
                    let violation = smt_not(&returns_true_smt(&post_sum.returns));
                    if push_conds(&mut path_cs, std::slice::from_ref(&violation)) {
                        let conj = smt_and_all(&path_cs);
                        if !branch_ind_viols.contains(&conj) {
                            branch_ind_viols.push(conj);
                            common_paths
                                .entry(violation)
                                .and_modify(|common| common.retain(|cond| path_cs.contains(cond)))
                                .or_insert(path_cs);
                        }
                    }
                }
            }
        }

        if let Some(inv_fn) = program.invariant
            && ind.is_proved()
            && !branch_ind_viols.is_empty()
        {
            let viol_loc = format_loc(program, inv_fn, 0);
            let viol_msg = "`invariant(nextState)` evaluates to non-`true` (`invariant_violated`)";
            let weaker_paths: Vec<_> = common_paths
                .values()
                .map(|conds| smt_and_all(conds))
                .collect();
            let res =
                if weaker_paths.len() < branch_ind_viols.len() && ctx.quick_unsat(&weaker_paths)? {
                    CheckResult::Unsat
                } else {
                    ctx.check_disjuncts_with_retry(&branch_ind_viols, true)?
                };
            match res {
                CheckResult::Unsat => {}
                CheckResult::Sat(model) => {
                    let mut cex = cex_env.build(&ctx, &model, viol_loc.clone());
                    if !confirms_transition_violation(&cex) {
                        let nearby = nearby_integer_model(&model);
                        let alternative = cex_env.build(&ctx, &nearby, viol_loc.clone());
                        if confirms_transition_violation(&alternative) {
                            cex = alternative;
                        } else if let Some(initial) = cex_env.retry_from_start(&alternative) {
                            cex = initial;
                        }
                    }
                    if !confirms_transition_violation(&cex)
                        && let CheckResult::Sat(integers) =
                            ctx.query_with_integer_inputs(&branch_ind_viols)?
                    {
                        let alternative = cex_env.build(&ctx, &integers, viol_loc);
                        if confirms_transition_violation(&alternative) {
                            cex = alternative;
                        }
                    }
                    if confirms_transition_violation(&cex) {
                        ind.fail(ObligationStatus::Falsified, viol_msg.to_string(), Some(cex));
                    } else {
                        unconfirmed = Some(cex);
                    }
                }
                CheckResult::Unknown(r) => ind.fail(
                    ObligationStatus::Unproved,
                    format!("solver returned `{r}`)"),
                    None,
                ),
            }
        }
    }

    if ind.is_proved()
        && let Some(cex) = unconfirmed
    {
        ind.fail(
            ObligationStatus::Unproved,
            "the VM did not reproduce the symbolic invariant violation".to_string(),
            Some(cex),
        );
    }

    let loop_rep = match loop_fail {
        Some((lf, st_j, msg_j)) => {
            let vm_c = (lf.status == ObligationStatus::Falsified)
                .then(|| {
                    confirm_in_vm(kind_name, program, names, st_j.as_deref(), msg_j.as_deref())
                })
                .flatten();
            Some(ObligationReport {
                name: "loop_invariant",
                paths_checked: loop_certs.len().max(1),
                status: lf.status,
                detail: lf.detail,
                counterexample: Some(Counterexample {
                    location: lf.location,
                    state_json: st_j,
                    msg_json: msg_j,
                    vm_confirmation: vm_c,
                }),
                candidate_invariants: lf.candidate_invariants,
            })
        }
        None if !loop_certs.is_empty() => Some(ObligationReport {
            name: "loop_invariant",
            paths_checked: loop_certs.len(),
            status: ObligationStatus::Proved,
            detail: format!(
                "{} loop invariant(s) proved by Z3 Floyd-Hoare induction (initiation + consecution)",
                loop_certs.len()
            ),
            counterexample: None,
            candidate_invariants: Vec::new(),
        }),
        None => None,
    };
    obligations.extend(loop_rep);

    obligations.push(panic.into_report("handle_no_panic"));
    if program.invariant.is_some() {
        obligations.push(ind.into_report("inductive_invariant"));
    }
    if let Some(mig_fn) = program.migrate {
        obligations.extend(check_migrate_obligations(
            kind_name, env, session, unwind, timeout_ms, mig_fn,
        )?);
    }

    Ok(ActorProofReport {
        actor: actor_name.to_string(),
        obligations,
        loop_invariants: loop_certs,
    })
}

fn confirm_migrate_in_vm(
    kind_name: &str,
    program: &Program,
    names: &Names,
    old_state_json: Option<&str>,
) -> Option<String> {
    let old = old_state_json?;
    let kind_units: Vec<u16> = kind_name.encode_utf16().collect();
    let mut rt = Runtime::headless(
        Config::default(),
        vec![Kind {
            name: kind_units.clone(),
            program: program.clone(),
        }],
        names.clone(),
    );
    let kind_q = quote_utf16(&kind_units);
    let spawn_line = format!(
        r#"{{"id":1,"op":"spawn","kind":{kind_q},"name":"p","state":{old},"migrate":true}}"#
    );
    rt.execute_line(spawn_line.as_bytes(), 10_000)
        .ok()?
        .into_iter()
        .next()
}

fn check_migrate_obligations(
    kind_name: &str,
    env: ProveEnv<'_>,
    session: &mut Z3Session,
    unwind: usize,
    timeout_ms: u64,
    mig_fn: u32,
) -> Result<Vec<ObligationReport>, String> {
    let mut ctx = SymCtx::new(env, session, timeout_ms);
    let mut heap = SymHeap::default();
    let root = env.meta.prev_state_schema.as_ref().map_or(0, |s| s.root);
    let (old_val, old_tpl) =
        ctx.instantiate(InstSource::PrevState(root), &mut heap, true, (0, &[]));
    if !ctx.take_inst_unwinds().is_empty() {
        let names = ["migrate_no_panic", "migrate_preserves_invariant"];
        let count = 1 + usize::from(env.program.invariant.is_some());
        return Ok(names[..count]
            .iter()
            .map(|name| ObligationReport {
                name,
                paths_checked: 1,
                status: ObligationStatus::Unproved,
                detail: "old state schema exceeds symbolic instantiation depth".to_string(),
                counterexample: None,
                candidate_invariants: Vec::new(),
            })
            .collect());
    }
    let mut pre_unwind: Option<String> = None;
    let pre_conds = if let Some(prev_inv_fn) = env.program.prev_invariant {
        let pre = explore_fn(
            env,
            &mut ctx,
            prev_inv_fn,
            std::slice::from_ref(&old_val),
            heap.clone(),
            Vec::new(),
            unwind,
        );
        pre_unwind =
            first_non_unsat_unwind(&mut ctx, &[], &pre.unwinds)?.map(|u| u.location.clone());
        let cond = returns_true_smt(&pre.returns);
        if cond == "false" && pre_unwind.is_none() {
            let mut out = vec![ObligationReport {
                name: "migrate_no_panic",
                paths_checked: 1,
                status: ObligationStatus::Proved,
                detail: "vacuously proved (prevInvariant is unsatisfiable)".to_string(),
                counterexample: None,
                candidate_invariants: Vec::new(),
            }];
            if env.program.invariant.is_some() {
                out.push(ObligationReport {
                    name: "migrate_preserves_invariant",
                    paths_checked: 1,
                    status: ObligationStatus::Proved,
                    detail: "vacuously proved (prevInvariant is unsatisfiable)".to_string(),
                    counterexample: None,
                    candidate_invariants: Vec::new(),
                });
            }
            return Ok(out);
        }
        vec![cond]
    } else {
        Vec::new()
    };

    let mig_sum = explore_fn(
        env,
        &mut ctx,
        mig_fn,
        std::slice::from_ref(&old_val),
        heap,
        pre_conds,
        unwind,
    );
    let mut no_panic = ObTrack::proved(
        "0 `error` or `unsupported` faults across all reachable `PrevState` values in `migrate`",
    );
    no_panic.add_paths(mig_sum.paths_checked.max(1));
    let build_cex = |ctx: &SymCtx<'_>, model: &SmtModel, location: String| {
        let st_j = ctx.materialize(&old_tpl, model);
        let vm_c = confirm_migrate_in_vm(kind_name, env.program, env.names, st_j.as_deref());
        Counterexample {
            location,
            state_json: st_j,
            msg_json: None,
            vm_confirmation: vm_c,
        }
    };

    if !mig_sum.faults.is_empty() {
        let exprs: Vec<String> = mig_sum
            .faults
            .iter()
            .map(|f| smt_and_all(&f.conds))
            .collect();
        match ctx.check_disjuncts(&exprs)? {
            CheckResult::Unsat => {}
            CheckResult::Unknown(r) => no_panic.fail(
                ObligationStatus::Unproved,
                format!("solver returned `{r}` checking `migrate` faults"),
                None,
            ),
            CheckResult::Sat(_) => {
                if let Some((f, model)) = first_sat_fault(&mut ctx, &[], &mig_sum.faults)? {
                    no_panic.fail(
                        ObligationStatus::Falsified,
                        format!("reachable `{}` fault in `migrate`", f.reason.as_str()),
                        Some(build_cex(&ctx, &model, f.location.clone())),
                    );
                } else {
                    no_panic.fail(
                        ObligationStatus::Unproved,
                        "solver found a possible `migrate` fault without an individual witness"
                            .to_string(),
                        None,
                    );
                }
            }
        }
    }
    let incomplete = match pre_unwind {
        Some(loc) => Some(format!(
            "incomplete symbolic path in `prevInvariant(old)` at {loc}"
        )),
        None => first_non_unsat_unwind(&mut ctx, &[], &mig_sum.unwinds)?.map(|u| {
            format!(
                "incomplete symbolic path in `migrate` (--unwind={unwind}) at {}",
                u.location
            )
        }),
    };
    if no_panic.is_proved()
        && let Some(reason) = &incomplete
    {
        no_panic.fail(ObligationStatus::Unproved, reason.clone(), None);
    }

    let mut reports = vec![no_panic.into_report("migrate_no_panic")];
    if let Some(inv_fn) = env.program.invariant {
        let mut pres = ObTrack::proved(
            "every `migrate(old)` result satisfies `invariant(migrate(old)) === true`",
        );
        pres.add_paths(mig_sum.returns.len().max(1));
        let mut viols: Vec<String> = Vec::new();
        for (ret_conds, ret_heap, ret_val) in &mig_sum.returns {
            for (r_conds, new_state) in flatten_choices(ret_val) {
                let mut conds = ret_conds.clone();
                if !pres.is_proved() || !push_conds(&mut conds, &r_conds) {
                    continue;
                }
                let inv_sum = explore_fn(
                    env,
                    &mut ctx,
                    inv_fn,
                    &[new_state],
                    ret_heap.clone(),
                    Vec::new(),
                    unwind,
                );
                if let Some((f, model)) = first_sat_fault(&mut ctx, &conds, &inv_sum.faults)? {
                    pres.fail(
                        ObligationStatus::Falsified,
                        format!(
                            "`invariant(migrate(old))` faults with `{}`",
                            f.reason.as_str()
                        ),
                        Some(build_cex(&ctx, &model, f.location.clone())),
                    );
                } else if let Some(u) = first_non_unsat_unwind(&mut ctx, &conds, &inv_sum.unwinds)?
                {
                    pres.fail(
                        ObligationStatus::Unproved,
                        format!(
                            "loop bound (--unwind={unwind}) exceeded in `invariant(migrate(old))` at {}",
                            u.location
                        ),
                        None,
                    );
                } else if push_conds(&mut conds, &[smt_not(&returns_true_smt(&inv_sum.returns))]) {
                    viols.push(smt_and_all(&conds));
                }
            }
        }
        if pres.is_proved() && !viols.is_empty() {
            match ctx.check_disjuncts(&viols)? {
                CheckResult::Unsat => {}
                CheckResult::Sat(model) => pres.fail(
                    ObligationStatus::Falsified,
                    "`migrate(old)` violates `invariant(state)`".to_string(),
                    Some(build_cex(&ctx, &model, format_loc(env.program, mig_fn, 0))),
                ),
                CheckResult::Unknown(r) => pres.fail(
                    ObligationStatus::Unproved,
                    format!("solver returned `{r}` checking `migrate_preserves_invariant`"),
                    None,
                ),
            }
        }
        if pres.is_proved()
            && let Some(reason) = incomplete
        {
            pres.fail(ObligationStatus::Unproved, reason, None);
        }
        reports.push(pres.into_report("migrate_preserves_invariant"));
    }
    Ok(reports)
}

fn load_image(image: &Image, val: Value, heap: &mut SymHeap) -> SymVal {
    match val.tag() {
        Tag::Number => SymVal::Num(smt_real_literal(val.as_number().unwrap_or(0.0))),
        Tag::Undefined => SymVal::Undefined,
        Tag::Null => SymVal::Null,
        Tag::False => SymVal::Bool("false".to_string()),
        Tag::True => SymVal::Bool("true".to_string()),
        Tag::Str => SymVal::Str(smt_string_literal(image.units(val))),
        Tag::Arr => {
            let items = (0..image.array_len(val))
                .map(|i| load_image(image, image.array_item(val, i), heap))
                .collect();
            SymVal::Arr(heap.alloc_arr(SymArr::Exact(items)))
        }
        Tag::Obj => {
            let fields = (0..image.object_len(val))
                .map(|i| {
                    let (k, v) = image.object_entry(val, i);
                    (k as u32, SymField::definite(load_image(image, v, heap)))
                })
                .collect();
            SymVal::Obj(heap.alloc_obj(fields))
        }
        Tag::Map | Tag::Set => {
            let is_set = val.tag() == Tag::Set;
            let entries = image
                .map_entries(val)
                .into_iter()
                .map(|(k, v)| {
                    let sv = if is_set {
                        SymVal::Undefined
                    } else {
                        load_image(image, v, heap)
                    };
                    (smt_string_literal(image.units(k)), sv)
                })
                .collect();
            let id = heap.alloc_map(SymMap {
                entries,
                ..SymMap::empty(None)
            });
            if is_set {
                SymVal::Set(id)
            } else {
                SymVal::Map(id)
            }
        }
    }
}

fn check_init_invariant(
    kind_name: &str,
    env: ProveEnv<'_>,
    session: &mut Z3Session,
    unwind: usize,
    timeout_ms: u64,
    inv_fn: u32,
) -> Result<ObligationReport, String> {
    let mut ctx = SymCtx::new(env, session, timeout_ms);
    let mut heap = SymHeap::default();
    let start_val = load_image(&env.program.start, env.program.start.root(), &mut heap);
    let summary = explore_fn(
        env,
        &mut ctx,
        inv_fn,
        &[start_val],
        heap,
        Vec::new(),
        unwind,
    );
    let mut ob = ObTrack::proved("initial `start` satisfies `invariant(start) === true`");
    ob.add_paths(summary.paths_checked);
    let init_cex = |location: String| {
        plain_cex(
            location,
            confirm_in_vm(kind_name, env.program, env.names, None, None),
        )
    };

    for f in &summary.faults {
        match ctx.query(&smt_and_all(&f.conds))? {
            CheckResult::Unsat => {}
            CheckResult::Sat(_) => {
                ob.fail(
                    ObligationStatus::Falsified,
                    format!("`invariant(start)` faults with `{}`", f.reason.as_str()),
                    Some(init_cex(f.location.clone())),
                );
                break;
            }
            CheckResult::Unknown(r) => {
                ob.fail(
                    ObligationStatus::Unproved,
                    format!("solver returned `{r}` checking `invariant(start)`"),
                    None,
                );
                break;
            }
        }
    }

    if ob.is_proved()
        && let Some(u) = summary.unwinds.first()
    {
        let cands = synthesize_candidates_for_unwind(env, &mut ctx, u, unwind);
        ob.fail_with_candidates(
            ObligationStatus::Unproved,
            format!(
                "loop unwinding bound ({unwind}) exceeded in `invariant(start)` at {}",
                u.location
            ),
            Some(plain_cex(u.location.clone(), None)),
            cands,
        );
    }

    if ob.is_proved() {
        match ctx.query(&smt_not(&returns_true_smt(&summary.returns)))? {
            CheckResult::Unsat => {}
            CheckResult::Sat(_) => ob.fail(
                ObligationStatus::Falsified,
                "`invariant(start)` does not evaluate to `true`".to_string(),
                Some(init_cex(format_loc(env.program, inv_fn, 0))),
            ),
            CheckResult::Unknown(r) => ob.fail(
                ObligationStatus::Unproved,
                format!("solver returned `{r}` on `init_invariant`"),
                None,
            ),
        }
    }

    Ok(ob.into_report("init_invariant"))
}
