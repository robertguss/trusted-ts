//! Z3 verification-condition generator (`init_invariant`, `handle_no_panic`, `inductive_invariant`) and VM counterexample confirmer.

use std::collections::HashMap;
use std::path::Path;

use tts_engine::compiler::meta::ProgramMeta;
use tts_engine::runtime::{Config, Kind, Runtime};
use tts_engine::sim::synth::{is_async_answer_member, quote_utf16};
use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::message::Type;
use tts_kernel::names::Names;
use tts_kernel::value::{Tag, Value};

use super::domain::SymCtx;
use super::exec::explore_fn;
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
}

fn confirm_in_vm(
    kind_name: &str,
    program: &Program,
    names: &Names,
    state_json: Option<&str>,
    msg_json: Option<&str>,
) -> Option<String> {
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
    let spawn_out = rt.execute_line(spawn_line.as_bytes(), 10_000).ok()?;
    let Some(msg) = msg_json else {
        return spawn_out.into_iter().next();
    };
    if spawn_out.first().is_some_and(|l| l.contains(r#""error":"#)) {
        return spawn_out.into_iter().next();
    }
    let send_line = format!(r#"{{"id":2,"op":"send","to":"p","msg":{msg}}}"#);
    rt.execute_line(send_line.as_bytes(), 10_000)
        .ok()?
        .into_iter()
        .next()
}

struct ObTrack {
    paths: usize,
    status: ObligationStatus,
    detail: String,
    cex: Option<Counterexample>,
}

impl ObTrack {
    fn proved(detail: &str) -> Self {
        ObTrack {
            paths: 0,
            status: ObligationStatus::Proved,
            detail: detail.to_string(),
            cex: None,
        }
    }

    fn is_proved(&self) -> bool {
        self.status == ObligationStatus::Proved
    }

    fn fail(&mut self, status: ObligationStatus, detail: String, cex: Option<Counterexample>) {
        self.status = status;
        self.detail = detail;
        self.cex = cex;
    }

    fn into_report(self, name: &'static str) -> ObligationReport {
        ObligationReport {
            name,
            paths_checked: self.paths.max(1),
            status: self.status,
            detail: self.detail,
            counterexample: self.cex,
        }
    }
}

fn unwind_cex(location: String) -> Counterexample {
    Counterexample {
        location,
        state_json: None,
        msg_json: None,
        vm_confirmation: None,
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

    for branch_ty in branch_types {
        let mut ctx = SymCtx::new(env, session, timeout_ms);
        let mut heap = SymHeap::default();
        let (state_val, state_tpl) = ctx.instantiate(
            InstSource::State(meta.state_schema.root),
            &mut heap,
            true,
            0,
        );
        let (msg_val, msg_tpl) = ctx.instantiate(InstSource::Msg(branch_ty), &mut heap, true, 0);
        let cex_env = CexEnv {
            kind_name,
            env,
            state_tpl: &state_tpl,
            msg_tpl: &msg_tpl,
        };

        let inv_pre = if let Some(inv_fn) = program.invariant {
            let pre_sum = explore_fn(
                env,
                &mut ctx,
                inv_fn,
                std::slice::from_ref(&state_val),
                heap.clone(),
                Vec::new(),
                unwind,
            );
            returns_true_smt(&pre_sum.returns)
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
        panic.paths += handle_sum.paths_checked.max(1);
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
            let fault_exprs: Vec<String> = handle_sum
                .faults
                .iter()
                .map(|f| smt_and_all(&f.conds))
                .collect();
            match ctx.check_disjuncts(&fault_exprs)? {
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
                    }
                }
            }
        }

        if panic.is_proved() && !handle_sum.unwinds.is_empty() {
            let unwind_exprs: Vec<String> = handle_sum
                .unwinds
                .iter()
                .map(|u| smt_and_all(&u.conds))
                .collect();
            if !matches!(ctx.check_disjuncts(&unwind_exprs)?, CheckResult::Unsat)
                && let Some(u) = first_non_unsat_unwind(&mut ctx, &[], &handle_sum.unwinds)?
            {
                panic.fail(
                    ObligationStatus::Unproved,
                    format!(
                        "loop/recursion bound (--unwind={unwind}) exceeded at {}",
                        u.location
                    ),
                    Some(unwind_cex(u.location.clone())),
                );
            }
        }

        let mut branch_ind_viols: Vec<String> = Vec::new();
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

                let Some(inv_fn) = program.invariant else {
                    continue;
                };
                if !ind.is_proved() {
                    continue;
                }

                let next_state = match &rheap.arrays[ret_aid] {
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
                ind.paths += post_sum.paths_checked.max(1);

                if let Some((f, model)) = first_sat_fault(&mut ctx, &path_cs, &post_sum.faults)? {
                    ind.fail(
                        ObligationStatus::Falsified,
                        format!("`invariant(nextState)` faults with `{}`", f.reason.as_str()),
                        Some(cex_env.build(&ctx, &model, f.location.clone())),
                    );
                } else if let Some(u) =
                    first_non_unsat_unwind(&mut ctx, &path_cs, &post_sum.unwinds)?
                {
                    ind.fail(
                        ObligationStatus::Unproved,
                        format!(
                            "loop bound (--unwind={unwind}) exceeded in `invariant(nextState)` at {}",
                            u.location
                        ),
                        Some(unwind_cex(u.location.clone())),
                    );
                } else {
                    let inv_post_true = returns_true_smt(&post_sum.returns);
                    let mut viol = path_cs;
                    if push_conds(&mut viol, &[smt_not(&inv_post_true)]) {
                        let conj = smt_and_all(&viol);
                        if !branch_ind_viols.contains(&conj) {
                            branch_ind_viols.push(conj);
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
            match ctx.check_disjuncts(&branch_ind_viols)? {
                CheckResult::Unsat => {}
                CheckResult::Sat(model) => ind.fail(
                    ObligationStatus::Falsified,
                    viol_msg.to_string(),
                    Some(cex_env.build(&ctx, &model, viol_loc)),
                ),
                CheckResult::Unknown(r) => {
                    for single in &branch_ind_viols {
                        match ctx.query(single)? {
                            CheckResult::Unsat => {}
                            CheckResult::Sat(model) => {
                                ind.fail(
                                    ObligationStatus::Falsified,
                                    viol_msg.to_string(),
                                    Some(cex_env.build(&ctx, &model, viol_loc)),
                                );
                                break;
                            }
                            CheckResult::Unknown(r2) => {
                                ind.fail(
                                    ObligationStatus::Unproved,
                                    format!(
                                        "solver returned `{r2}` checking `inductive_invariant` (after `{r}`)"
                                    ),
                                    None,
                                );
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some((lf, st_j, msg_j)) = loop_fail {
        obligations.push(ObligationReport {
            name: "loop_invariant",
            paths_checked: loop_certs.len().max(1),
            status: lf.status,
            detail: lf.detail,
            counterexample: Some(Counterexample {
                location: lf.location,
                state_json: st_j,
                msg_json: msg_j,
                vm_confirmation: None,
            }),
        });
    } else if !loop_certs.is_empty() {
        obligations.push(ObligationReport {
            name: "loop_invariant",
            paths_checked: loop_certs.len(),
            status: ObligationStatus::Proved,
            detail: format!(
                "{} loop invariant(s) proved by Z3 Floyd-Hoare induction (initiation + consecution)",
                loop_certs.len()
            ),
            counterexample: None,
        });
    }

    obligations.push(panic.into_report("handle_no_panic"));
    if program.invariant.is_some() {
        obligations.push(ind.into_report("inductive_invariant"));
    }

    Ok(ActorProofReport {
        actor: actor_name.to_string(),
        obligations,
        loop_invariants: loop_certs,
    })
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
    ob.paths = summary.paths_checked;
    let init_cex = |location: String| Counterexample {
        location,
        state_json: None,
        msg_json: None,
        vm_confirmation: confirm_in_vm(kind_name, env.program, env.names, None, None),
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

    if ob.is_proved() && !summary.unwinds.is_empty() {
        ob.fail(
            ObligationStatus::Unproved,
            format!(
                "loop unwinding bound ({unwind}) exceeded in `invariant(start)` at {}",
                summary.unwinds[0].location
            ),
            Some(unwind_cex(summary.unwinds[0].location.clone())),
        );
    }

    if ob.is_proved() {
        let formula = smt_not(&returns_true_smt(&summary.returns));
        match ctx.query(&formula)? {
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
