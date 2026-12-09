//! Shared CPS state, liveness pruning, and eval async CPS lowering (`contract/contract.md` §10.4).

use std::collections::{BTreeSet, HashMap};

use oxc_ast::ast::{Expression, Function};
use tts_kernel::bytecode::{self, Op};

use super::super::check::cps_caps::CapOp;
use super::super::check::eval_caps::EvalCapsInfo;
use super::super::diag::{Allowed, refuse};
use super::{Context, Emitter, declared_in};

pub(super) const SLOT_ANS: u32 = 5;
pub(super) const SLOT_LOCALS: u32 = 6;
pub(super) const SLOT_RESUME_K: u32 = 7;
pub(super) const FIRST_USER_SLOT: u32 = 8;

const SLOT_EVAL_ARG0: u32 = 0;
const SLOT_EVAL_CTRL: u32 = 1;

pub(super) struct AwaitCapture {
    pub(super) save_pc: usize,
    pub(super) after_restore_pc: usize,
    pub(super) captured: Vec<u32>,
}

pub(super) enum CpsMode<'a, 'c> {
    Actor {
        caps_ops: &'c BTreeSet<CapOp>,
        ask_err_keys: &'c [&'a str],
    },
    Eval {
        tools: &'c HashMap<&'a str, Vec<(usize, usize)>>,
    },
}

pub(super) struct CpsState<'a, 'c> {
    pub(super) mode: CpsMode<'a, 'c>,
    pub(super) resume_pcs: Vec<u32>,
    pub(super) captures: Vec<AwaitCapture>,
}

impl<'a, 'c, 'n> Emitter<'a, 'c, 'n> {
    pub(super) fn cps(&self) -> &CpsState<'a, 'c> {
        self.cps.as_ref().expect("invariant: CPS state initialized")
    }

    pub(super) fn cps_mut(&mut self) -> &mut CpsState<'a, 'c> {
        self.cps.as_mut().expect("invariant: CPS state initialized")
    }

    pub(super) fn is_actor_cps(&self) -> bool {
        matches!(
            self.cps.as_ref().map(|c| &c.mode),
            Some(CpsMode::Actor { .. })
        )
    }

    pub(super) fn is_eval_cps(&self) -> bool {
        matches!(
            self.cps.as_ref().map(|c| &c.mode),
            Some(CpsMode::Eval { .. })
        )
    }

    pub(super) fn emit_get_to_slot(&mut self, src_slot: u32, key: u32, dst_slot: u32) {
        self.emit_ops(&[Op::Load(src_slot), Op::Get(key), Op::Store(dst_slot)]);
    }

    pub(super) fn emit_runtime_error(&mut self) {
        self.emit_ops(&[Op::Null, Op::Length, Op::Return]);
    }

    pub(super) fn prune_dead_cps_captures(&mut self) {
        let captures = std::mem::take(&mut self.cps_mut().captures);
        if captures.is_empty() {
            return;
        }
        let n = self.code.len();
        loop {
            let mut live_in: Vec<BTreeSet<u32>> = vec![BTreeSet::new(); n];
            let mut changed = true;
            while changed {
                changed = false;
                for pc in (0..n).rev() {
                    let op = self.code[pc];
                    let mut cur = BTreeSet::new();
                    let next = pc + 1;
                    match op {
                        Op::Return | Op::Throw => {}
                        Op::Jump(t) => cur.extend(live_in[t as usize].iter().copied()),
                        Op::JumpIfNot(t) | Op::And(t) | Op::Or(t) => {
                            if next < n {
                                cur.extend(live_in[next].iter().copied());
                            }
                            cur.extend(live_in[t as usize].iter().copied());
                        }
                        _ => {
                            if next < n {
                                cur.extend(live_in[next].iter().copied());
                            }
                        }
                    }
                    if !matches!(op, Op::Store(_)) {
                        for h in &self.handlers {
                            if pc >= h.start as usize && pc < h.end as usize {
                                cur.extend(live_in[h.target as usize].iter().copied());
                            }
                        }
                    }
                    match op {
                        Op::Store(s) => {
                            cur.remove(&s);
                        }
                        Op::Load(s) => {
                            cur.insert(s);
                        }
                        _ => {}
                    }
                    if cur != live_in[pc] {
                        live_in[pc] = cur;
                        changed = true;
                    }
                }
            }
            let mut pruned = false;
            for cap in &captures {
                let live = &live_in[cap.after_restore_pc];
                for (idx, &slot) in cap.captured.iter().enumerate() {
                    if !live.contains(&slot) && self.code[cap.save_pc + idx] == Op::Load(slot) {
                        self.code[cap.save_pc + idx] = Op::Undefined;
                        pruned = true;
                    }
                }
            }
            if !pruned {
                break;
            }
        }
    }

    pub(crate) fn compile_async_eval(
        context: &mut Context<'a, '_>,
        function: &'a Function<'a>,
        caps_info: &EvalCapsInfo<'a>,
    ) -> Allowed<bytecode::Function> {
        let Some(body) = &function.body else {
            return refuse(function.span, "a function needs a body");
        };
        let Some(caps_name) = caps_info.caps_name else {
            let mut em = Emitter::new(context, function.span);
            em.allow_await = true;
            for name in &caps_info.param_names {
                em.declare(name, false);
            }
            while em.slots <= SLOT_ANS {
                em.scratch_slot();
            }
            em.scopes[0].later = declared_in(&body.statements);
            for stmt in &body.statements {
                em.statement(stmt)?;
            }
            em.current_span = body.span;
            em.emit_ops(&[Op::Undefined, Op::Return]);
            let params = caps_info.param_names.len() as u32;
            return Ok(em.into_function("main", params, params));
        };

        let mut em = Emitter::new(context, function.span);
        em.allow_await = true;
        em.caps_name = Some(caps_name);
        em.cps = Some(CpsState {
            mode: CpsMode::Eval {
                tools: &caps_info.tools,
            },
            resume_pcs: Vec::new(),
            captures: Vec::new(),
        });

        em.declare(caps_info.param_names[0], false);
        while em.slots < FIRST_USER_SLOT {
            em.scratch_slot();
        }
        for key in [
            "__tts_eval_suspend",
            "__tts_eval_done",
            "cap",
            "args",
            "value",
            "k",
            "locals",
            "__tts_eval_ok",
            "__tts_eval_err",
        ] {
            em.intern(key);
        }

        let (k_locals, k_k) = (em.intern("locals"), em.intern("k"));
        em.emit_ops(&[Op::Load(SLOT_EVAL_CTRL), Op::Undefined, Op::Ne]);
        let start_body = em.jump(Op::JumpIfNot);
        em.emit_get_to_slot(SLOT_EVAL_ARG0, k_locals, SLOT_LOCALS);
        em.emit_get_to_slot(SLOT_EVAL_ARG0, k_k, SLOT_RESUME_K);
        let to_dispatch = em.jump(Op::Jump);

        em.land(start_body);
        em.scopes[0].later = declared_in(&body.statements);
        for stmt in &body.statements {
            em.statement(stmt)?;
        }
        em.current_span = body.span;
        let done_shape = em.eval_done_shape();
        em.emit_ops(&[Op::True, Op::Undefined, Op::Object(done_shape), Op::Return]);

        em.land(to_dispatch);
        let pcs = em.cps().resume_pcs.clone();
        for (idx, &rpc) in pcs.iter().enumerate() {
            em.emit(Op::Load(SLOT_RESUME_K));
            em.emit_number((idx + 1) as f64);
            em.emit(Op::Ne);
            let j = em.jump(Op::JumpIfNot);
            em.land_to(j, rpc);
        }
        em.emit_runtime_error();
        em.prune_dead_cps_captures();
        Ok(em.into_function("main", 2, 2))
    }

    pub(super) fn eval_done_shape(&mut self) -> u32 {
        let keys = vec![self.intern("__tts_eval_done"), self.intern("value")];
        self.intern_shape(keys)
    }

    pub(super) fn emit_eval_tool_await(
        &mut self,
        tool: &'a str,
        args: Vec<&'a Expression<'a>>,
    ) -> Allowed<()> {
        let live_slots = self.slots;
        let mut arg_slots = Vec::with_capacity(args.len());
        for expr in args {
            self.expression(expr)?;
            arg_slots.push(self.emit_store_scratch());
        }
        for &s in &arg_slots {
            self.emit(Op::Load(s));
        }
        self.emit(Op::Array(arg_slots.len() as u32));
        let args_arr_slot = self.emit_store_scratch();

        let mut captured: Vec<u32> = vec![SLOT_EVAL_ARG0];
        captured.extend(FIRST_USER_SLOT..live_slots);
        let save_pc = self.code.len();
        for &s in &captured {
            self.emit(Op::Load(s));
        }
        self.emit(Op::Array(captured.len() as u32));
        let locals_arr_slot = self.emit_store_scratch();

        let k_id = (self.cps().resume_pcs.len() + 1) as u32;
        let keys = vec![
            self.intern("__tts_eval_suspend"),
            self.intern("cap"),
            self.intern("args"),
            self.intern("k"),
            self.intern("locals"),
        ];
        let shape = self.intern_shape(keys);
        self.emit(Op::True);
        self.emit_text_str(tool);
        self.emit(Op::Load(args_arr_slot));
        self.emit_number(f64::from(k_id));
        self.emit(Op::Load(locals_arr_slot));
        self.emit_ops(&[Op::Object(shape), Op::Return]);

        self.slots = live_slots;
        let resume_pc = self.code.len() as u32;
        self.cps_mut().resume_pcs.push(resume_pc);
        for (idx, &s) in captured.iter().enumerate() {
            self.emit(Op::Load(SLOT_LOCALS));
            self.emit_number(idx as f64);
            self.emit_ops(&[Op::Index, Op::Store(s)]);
        }
        let after_restore_pc = self.code.len();
        self.cps_mut().captures.push(AwaitCapture {
            save_pc,
            after_restore_pc,
            captured,
        });

        let k_err = self.intern("__tts_eval_err");
        let k_ok = self.intern("__tts_eval_ok");
        self.emit_ops(&[
            Op::Load(SLOT_EVAL_CTRL),
            Op::Get(k_err),
            Op::Undefined,
            Op::Ne,
        ]);
        let ok_path = self.jump(Op::JumpIfNot);
        let d0 = self.depth;
        self.emit_ops(&[Op::Load(SLOT_EVAL_CTRL), Op::Get(k_err), Op::Throw]);
        self.depth = d0;
        self.land(ok_path);
        self.emit_ops(&[Op::Load(SLOT_EVAL_CTRL), Op::Get(k_ok), Op::Store(SLOT_ANS)]);
        Ok(())
    }
}
