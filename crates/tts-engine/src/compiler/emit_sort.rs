//! Iterative stable bottom-up merge sort lowering for 1-arg `a.toSorted(cmp)` and `a.sort(cmp)`.

use oxc_ast::ast::{Argument, Expression};
use oxc_span::{GetSpan, Span};
use tts_kernel::bytecode::{Builtin, Op};

use super::allow::{Allowed, refuse, refuse_kind};
use super::emit::Emitter;
use super::loop_meta::LoopKindMeta;

impl<'a> Emitter<'a, '_, '_> {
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

        self.emit(Op::Undefined);
        self.emit(Op::Load(base_slot));
        self.emit(Op::Load(width_slot));
        self.emit(Op::Add);
        self.emit(Op::Load(len_slot));
        self.emit(Op::Builtin(Builtin::MathMin, 2));
        self.emit(Op::Store(mid_slot));

        self.emit(Op::Undefined);
        self.emit(Op::Load(mid_slot));
        self.emit(Op::Load(width_slot));
        self.emit(Op::Add);
        self.emit(Op::Load(len_slot));
        self.emit(Op::Builtin(Builtin::MathMin, 2));
        self.emit(Op::Store(end_slot));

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

        self.emit(Op::Load(src_slot));
        self.emit(Op::Load(i_slot));
        self.emit(Op::Index);
        self.emit(Op::Store(left_val_slot));

        self.emit(Op::Load(src_slot));
        self.emit(Op::Load(j_slot));
        self.emit(Op::Index);
        self.emit(Op::Store(right_val_slot));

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
        self.emit(Op::Load(dst_slot));
        self.emit(Op::Load(right_val_slot));
        self.emit(Op::Push);
        self.emit(Op::Pop);
        self.emit(Op::Load(j_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(j_slot));
        let after_pick = self.jump(Op::Jump);

        self.land(take_left);
        self.emit(Op::Load(dst_slot));
        self.emit(Op::Load(left_val_slot));
        self.emit(Op::Push);
        self.emit(Op::Pop);
        self.emit(Op::Load(i_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(i_slot));

        self.land(after_pick);
        self.emit(Op::Jump(merge_head));
        self.land(merge_exit);

        let left_rem_head = self.code.len() as u32;
        self.emit(Op::Load(i_slot));
        self.emit(Op::Load(mid_slot));
        self.emit(Op::Lt);
        let left_rem_exit = self.jump(Op::JumpIfNot);
        self.emit(Op::Load(dst_slot));
        self.emit(Op::Load(src_slot));
        self.emit(Op::Load(i_slot));
        self.emit(Op::Index);
        self.emit(Op::Push);
        self.emit(Op::Pop);
        self.emit(Op::Load(i_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(i_slot));
        self.emit(Op::Jump(left_rem_head));
        self.land(left_rem_exit);

        let right_rem_head = self.code.len() as u32;
        self.emit(Op::Load(j_slot));
        self.emit(Op::Load(end_slot));
        self.emit(Op::Lt);
        let right_rem_exit = self.jump(Op::JumpIfNot);
        self.emit(Op::Load(dst_slot));
        self.emit(Op::Load(src_slot));
        self.emit(Op::Load(j_slot));
        self.emit(Op::Index);
        self.emit(Op::Push);
        self.emit(Op::Pop);
        self.emit(Op::Load(j_slot));
        self.emit_number(1.0);
        self.emit(Op::Add);
        self.emit(Op::Store(j_slot));
        self.emit(Op::Jump(right_rem_head));
        self.land(right_rem_exit);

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
}
