//! Iterative stable bottom-up merge sort lowering for 1-arg `a.toSorted(cmp)` and `a.sort(cmp)`.

use oxc_allocator::Allocator;
use oxc_ast::ast::{Argument, Expression};
use oxc_parser::Parser;
use oxc_span::{GetSpan, SourceType, Span};
use tts_kernel::bytecode::{Builtin, Op};

use super::super::diag::{self, Allowed, Refused, line_col, refuse, refuse_kind};
use super::super::loop_meta::{
    CompiledLoopInv, LoopKindMeta, LoopMeta, check_pure_code, find_loop_invariant_jsdoc,
};
use super::{Context, Emitter, Local, Scope};

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn compile_loop_inv(&mut self, stmt_start: u32) -> Allowed<Option<CompiledLoopInv>> {
        if self.context.loop_invs.is_none() {
            return Ok(None);
        }
        let Some((at, inv_src)) =
            find_loop_invariant_jsdoc(self.context.source, self.context.comments, stmt_start)?
        else {
            return Ok(None);
        };
        diag::nesting(&inv_src).map_err(|r| Refused { at, what: r.what })?;
        let alloc = Allocator::default();
        let inv_text = inv_src.clone();
        let expr = Parser::new(&alloc, &inv_text, SourceType::ts())
            .parse_expression()
            .map_err(|errs| Refused {
                at,
                what: format!(
                    "invalid @invariant expression: {}",
                    errs.first().map_or("syntax error", |e| &*e.message)
                ),
            })?;

        let frozen_scopes: Vec<Scope<'_>> = self
            .scopes
            .iter()
            .map(|sc| Scope {
                declared: sc
                    .declared
                    .iter()
                    .map(|(&k, loc)| {
                        (
                            k,
                            Local {
                                slot: loc.slot,
                                constant: true,
                            },
                        )
                    })
                    .collect(),
                regexes: sc.regexes.clone(),
                mocks: Default::default(),
                later: sc.later.clone(),
            })
            .collect();
        let (live_slots, caps_name) = (self.slots, self.caps_name);
        let lc = line_col(self.context.source, at);
        let mut tmp_ctx = Context {
            functions: self.context.functions.clone(),
            consts: self.context.consts.clone(),
            arity: std::mem::take(&mut self.context.arity),
            aliases: self.context.aliases.clone(),
            disallowed_aliases: self.context.disallowed_aliases.clone(),
            names: self.context.names,
            program: std::mem::take(&mut self.context.program),
            numbers: std::mem::take(&mut self.context.numbers),
            texts: std::mem::take(&mut self.context.texts),
            shapes: std::mem::take(&mut self.context.shapes),
            source: &inv_text,
            comments: &[],
            file_id: self.context.file_id,
            cur_fn_id: self.context.cur_fn_id,
            loop_invs: None,
            await_sites: None,
            test_mode: false,
            test_handles: Default::default(),
            async_helpers: Vec::new(),
            module_functions: Vec::new(),
            module_consts: Vec::new(),
            module_aliases: Vec::new(),
            module_disallowed_aliases: Vec::new(),
            module_sources: Vec::new(),
            module_comments: Vec::new(),
        };

        let emit_res = {
            let mut inv_em = Emitter::new(&mut tmp_ctx, Span::new(at, at));
            inv_em.scopes = frozen_scopes;
            inv_em.caps_name = caps_name;
            inv_em.slots = live_slots;
            inv_em.most_slots = live_slots;
            inv_em
                .expression(&expr)
                .map_err(|r| Refused { at, what: r.what })
                .and_then(|()| {
                    check_pure_code(&inv_em.code, live_slots, at)?;
                    inv_em.emit(Op::Return);
                    inv_em.spans.fill(lc);
                    Ok(inv_em.into_function("__loop_inv", live_slots, live_slots))
                })
        };
        self.context.arity = tmp_ctx.arity;
        self.context.program = tmp_ctx.program;
        self.context.numbers = tmp_ctx.numbers;
        self.context.texts = tmp_ctx.texts;
        self.context.shapes = tmp_ctx.shapes;
        Ok(Some((at, inv_src, emit_res?)))
    }

    pub(super) fn finish_loop_meta(
        &mut self,
        pcs: (u32, Option<u32>, u32, u32, u32),
        kind: LoopKindMeta,
        compiled_inv: Option<CompiledLoopInv>,
    ) {
        let (head_pc, guard_jump_pc, body_pc, live_slots, stmt_start) = pcs;
        let exit_pc = self.code.len() as u32;
        let Some(loops) = self.context.loop_invs.as_mut() else {
            return;
        };
        let loc_at = compiled_inv.as_ref().map_or(stmt_start, |c| c.0);
        let (line, col) = line_col(self.context.source, loc_at);
        let file = self
            .context
            .program
            .files
            .get(self.context.file_id as usize)
            .map_or("<input>", String::as_str);
        let (inv_src, inv_fn) = match compiled_inv {
            Some((_, src, f)) => (Some(src), Some(f)),
            None => (None, None),
        };
        let mut slot_names = vec![None; live_slots as usize];
        for scope in &self.scopes {
            for (&name, loc) in &scope.declared {
                if let Some(entry) = slot_names.get_mut(loc.slot as usize) {
                    *entry = Some(name.to_string());
                }
            }
        }
        loops.push(LoopMeta {
            fn_id: self.context.cur_fn_id,
            head_pc,
            guard_jump_pc,
            body_pc,
            exit_pc,
            live_slots,
            slot_names,
            kind,
            location: format!("{file}:{line}:{col}"),
            inv_src,
            inv_fn,
        });
    }
    pub(super) fn emit_array_sort(
        &mut self,
        call_span: Span,
        method_name: &str,
        in_place: bool,
        arg: &'a Argument<'a>,
    ) -> Allowed<()> {
        let Some(expr) = arg.as_expression() else {
            return refuse_kind(arg);
        };
        let Expression::ArrowFunctionExpression(arrow) = expr else {
            return refuse(
                arg.span(),
                format!("{method_name} requires an inline arrow function comparator"),
            );
        };
        let param_names = self.validate_inline_arrow(method_name, 2, arrow)?;

        let saved_slots = self.slots;
        self.emit(Op::Receiver);
        let arr_slot = self.emit_store_scratch();
        self.emit_check_array_receiver(arr_slot);

        self.emit_ops(&[Op::Load(arr_slot), Op::Builtin(Builtin::Slice, 0)]);
        let src_slot = self.emit_store_scratch();
        self.emit_ops(&[Op::Load(src_slot), Op::Length]);
        let len_slot = self.emit_store_scratch();
        let width_slot = self.emit_num_scratch(1.0);
        self.emit(Op::Undefined);
        let dst_slot = self.emit_store_scratch();

        let [base_slot, mid_slot, end_slot, i_slot, j_slot] =
            std::array::from_fn(|_| self.emit_num_scratch(0.0));
        let [left_val_slot, right_val_slot, cb_res_slot] = std::array::from_fn(|_| {
            self.emit(Op::Undefined);
            self.emit_store_scratch()
        });

        let (outer_head, live_slots) = (self.code.len() as u32, self.slots);
        self.emit_ops(&[Op::Load(width_slot), Op::Load(len_slot), Op::Lt]);
        let outer_exit = self.jump(Op::JumpIfNot);
        let outer_body = self.code.len() as u32;

        self.emit_ops(&[Op::Array(0), Op::Store(dst_slot)]);
        self.emit_num_store(0.0, base_slot);

        let pair_head = self.code.len() as u32;
        self.emit_ops(&[Op::Load(base_slot), Op::Load(len_slot), Op::Lt]);
        let pair_exit = self.jump(Op::JumpIfNot);

        for (from_s, dst_s) in [(base_slot, mid_slot), (mid_slot, end_slot)] {
            self.emit_ops(&[
                Op::Undefined,
                Op::Load(from_s),
                Op::Load(width_slot),
                Op::Add,
                Op::Load(len_slot),
                Op::Builtin(Builtin::MathMin, 2),
                Op::Store(dst_s),
            ]);
        }

        self.emit_ops(&[
            Op::Load(base_slot),
            Op::Store(i_slot),
            Op::Load(mid_slot),
            Op::Store(j_slot),
        ]);

        let merge_head = self.code.len() as u32;
        self.emit_ops(&[Op::Load(i_slot), Op::Load(mid_slot), Op::Lt]);
        let both_ok = self.jump(Op::And);
        self.emit_ops(&[Op::Load(j_slot), Op::Load(end_slot), Op::Lt]);
        self.land(both_ok);
        let merge_exit = self.jump(Op::JumpIfNot);

        for (idx_s, val_s) in [(i_slot, left_val_slot), (j_slot, right_val_slot)] {
            self.emit_ops(&[
                Op::Load(src_slot),
                Op::Load(idx_s),
                Op::Index,
                Op::Store(val_s),
            ]);
        }

        let cmp_start_pc = self.code.len() as u32;
        self.emit_inline_arrow_to_slot(
            arrow,
            &param_names,
            &[left_val_slot, right_val_slot],
            cb_res_slot,
            false,
        )?;
        self.emit(Op::Load(cb_res_slot));
        self.emit_number(0.0);
        self.emit(Op::Gt);
        let cmp_end_pc = self.code.len() as u32;

        let take_left = self.jump(Op::JumpIfNot);
        self.emit_sort_take(dst_slot, right_val_slot, j_slot);
        let after_pick = self.jump(Op::Jump);

        self.land(take_left);
        self.emit_sort_take(dst_slot, left_val_slot, i_slot);

        self.land(after_pick);
        self.emit(Op::Jump(merge_head));
        self.land(merge_exit);

        for (idx_s, lim_s) in [(i_slot, mid_slot), (j_slot, end_slot)] {
            let rem_head = self.code.len() as u32;
            self.emit_ops(&[Op::Load(idx_s), Op::Load(lim_s), Op::Lt]);
            let rem_exit = self.jump(Op::JumpIfNot);
            self.emit_ops(&[
                Op::Load(dst_slot),
                Op::Load(src_slot),
                Op::Load(idx_s),
                Op::Index,
                Op::Push,
                Op::Pop,
            ]);
            self.emit_inc_slot(idx_s);
            self.emit(Op::Jump(rem_head));
            self.land(rem_exit);
        }

        self.emit_ops(&[
            Op::Load(end_slot),
            Op::Store(base_slot),
            Op::Jump(pair_head),
        ]);
        self.land(pair_exit);

        self.emit_ops(&[
            Op::Load(dst_slot),
            Op::Store(src_slot),
            Op::Load(width_slot),
        ]);
        self.emit_number(2.0);
        self.emit_ops(&[Op::Mul, Op::Store(width_slot), Op::Jump(outer_head)]);
        self.land(outer_exit);

        if in_place {
            let clr_head = self.code.len() as u32;
            self.emit_ops(&[Op::Load(arr_slot), Op::Length]);
            self.emit_number(0.0);
            self.emit(Op::Gt);
            let clr_exit = self.jump(Op::JumpIfNot);
            self.emit_ops(&[
                Op::Load(arr_slot),
                Op::Builtin(Builtin::Pop, 0),
                Op::Pop,
                Op::Jump(clr_head),
            ]);
            self.land(clr_exit);
            self.emit_ops(&[
                Op::Load(arr_slot),
                Op::Load(src_slot),
                Op::Builtin(Builtin::ArrSpread, 1),
                Op::Pop,
            ]);
        }

        self.finish_loop_meta(
            (
                outer_head,
                Some(outer_exit as u32),
                outer_body,
                live_slots,
                call_span.start,
            ),
            LoopKindMeta::Sort {
                arr_slot,
                src_slot,
                left_val_slot,
                right_val_slot,
                cmp_start_pc,
                cmp_end_pc,
                in_place,
            },
            None,
        );
        self.emit(Op::Load(if in_place { arr_slot } else { src_slot }));
        self.slots = saved_slots;
        Ok(())
    }

    fn emit_sort_take(&mut self, dst_slot: u32, val_slot: u32, idx_slot: u32) {
        self.emit_arr_push_slot(dst_slot, val_slot);
        self.emit_inc_slot(idx_slot);
    }
}
