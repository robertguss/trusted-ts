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

    #[allow(clippy::too_many_arguments)]
    pub(super) fn finish_loop_meta(
        &mut self,
        head_pc: u32,
        guard_jump_pc: Option<u32>,
        body_pc: u32,
        live_slots: u32,
        kind: LoopKindMeta,
        stmt_start: u32,
        compiled_inv: Option<CompiledLoopInv>,
    ) {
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
        let location = format!("{file}:{line}:{col}");
        let (inv_src, inv_fn) = match compiled_inv {
            Some((_, src, f)) => (Some(src), Some(f)),
            None => (None, None),
        };
        loops.push(LoopMeta {
            fn_id: self.context.cur_fn_id,
            head_pc,
            guard_jump_pc,
            body_pc,
            exit_pc,
            live_slots,
            kind,
            location,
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
        let arr_slot = self.scratch_slot();
        self.emit(Op::Store(arr_slot));
        self.emit_check_array_receiver(arr_slot);

        self.emit(Op::Load(arr_slot));
        self.emit(Op::Builtin(Builtin::Slice, 0));
        let src_slot = self.scratch_slot();
        self.emit(Op::Store(src_slot));

        let len_slot = self.scratch_slot();
        self.emit(Op::Load(src_slot));
        self.emit(Op::Length);
        self.emit(Op::Store(len_slot));

        let width_slot = self.scratch_slot();
        self.emit_number(1.0);
        self.emit(Op::Store(width_slot));

        let dst_slot = self.scratch_slot();
        self.emit(Op::Undefined);
        self.emit(Op::Store(dst_slot));

        let base_slot = self.scratch_slot();
        let mid_slot = self.scratch_slot();
        let end_slot = self.scratch_slot();
        let i_slot = self.scratch_slot();
        let j_slot = self.scratch_slot();
        for s in [base_slot, mid_slot, end_slot, i_slot, j_slot] {
            self.emit_number(0.0);
            self.emit(Op::Store(s));
        }
        let left_val_slot = self.scratch_slot();
        let right_val_slot = self.scratch_slot();
        let cb_res_slot = self.scratch_slot();
        for s in [left_val_slot, right_val_slot, cb_res_slot] {
            self.emit(Op::Undefined);
            self.emit(Op::Store(s));
        }

        let outer_head = self.code.len() as u32;
        let live_slots = self.slots;
        self.emit(Op::Load(width_slot));
        self.emit(Op::Load(len_slot));
        self.emit(Op::Lt);
        let outer_exit = self.jump(Op::JumpIfNot);
        let outer_body = self.code.len() as u32;

        self.emit(Op::Array(0));
        self.emit(Op::Store(dst_slot));
        self.emit_number(0.0);
        self.emit(Op::Store(base_slot));

        let pair_head = self.code.len() as u32;
        self.emit(Op::Load(base_slot));
        self.emit(Op::Load(len_slot));
        self.emit(Op::Lt);
        let pair_exit = self.jump(Op::JumpIfNot);

        for (from_s, dst_s) in [(base_slot, mid_slot), (mid_slot, end_slot)] {
            self.emit(Op::Undefined);
            self.emit(Op::Load(from_s));
            self.emit(Op::Load(width_slot));
            self.emit(Op::Add);
            self.emit(Op::Load(len_slot));
            self.emit(Op::Builtin(Builtin::MathMin, 2));
            self.emit(Op::Store(dst_s));
        }

        self.emit(Op::Load(base_slot));
        self.emit(Op::Store(i_slot));
        self.emit(Op::Load(mid_slot));
        self.emit(Op::Store(j_slot));

        let merge_head = self.code.len() as u32;
        self.emit(Op::Load(i_slot));
        self.emit(Op::Load(mid_slot));
        self.emit(Op::Lt);
        let both_ok = self.jump(Op::And);
        self.emit(Op::Load(j_slot));
        self.emit(Op::Load(end_slot));
        self.emit(Op::Lt);
        self.land(both_ok);
        let merge_exit = self.jump(Op::JumpIfNot);

        for (idx_s, val_s) in [(i_slot, left_val_slot), (j_slot, right_val_slot)] {
            self.emit(Op::Load(src_slot));
            self.emit(Op::Load(idx_s));
            self.emit(Op::Index);
            self.emit(Op::Store(val_s));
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
            self.emit(Op::Load(idx_s));
            self.emit(Op::Load(lim_s));
            self.emit(Op::Lt);
            let rem_exit = self.jump(Op::JumpIfNot);
            self.emit(Op::Load(dst_slot));
            self.emit(Op::Load(src_slot));
            self.emit(Op::Load(idx_s));
            self.emit(Op::Index);
            self.emit(Op::Push);
            self.emit(Op::Pop);
            self.emit_inc_slot(idx_s);
            self.emit(Op::Jump(rem_head));
            self.land(rem_exit);
        }

        self.emit(Op::Load(end_slot));
        self.emit(Op::Store(base_slot));
        self.emit(Op::Jump(pair_head));
        self.land(pair_exit);

        self.emit(Op::Load(dst_slot));
        self.emit(Op::Store(src_slot));
        self.emit(Op::Load(width_slot));
        self.emit_number(2.0);
        self.emit(Op::Mul);
        self.emit(Op::Store(width_slot));
        self.emit(Op::Jump(outer_head));
        self.land(outer_exit);

        if in_place {
            let clr_head = self.code.len() as u32;
            self.emit(Op::Load(arr_slot));
            self.emit(Op::Length);
            self.emit_number(0.0);
            self.emit(Op::Gt);
            let clr_exit = self.jump(Op::JumpIfNot);
            self.emit(Op::Load(arr_slot));
            self.emit(Op::Builtin(Builtin::Pop, 0));
            self.emit(Op::Pop);
            self.emit(Op::Jump(clr_head));
            self.land(clr_exit);
            self.emit(Op::Load(arr_slot));
            self.emit(Op::Load(src_slot));
            self.emit(Op::Builtin(Builtin::ArrSpread, 1));
            self.emit(Op::Pop);
        }

        self.finish_loop_meta(
            outer_head,
            Some(outer_exit as u32),
            outer_body,
            live_slots,
            LoopKindMeta::Sort {
                arr_slot,
                src_slot,
                left_val_slot,
                right_val_slot,
                cmp_start_pc,
                cmp_end_pc,
                in_place,
            },
            call_span.start,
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
