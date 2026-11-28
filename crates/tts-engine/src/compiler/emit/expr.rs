use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, SimpleAssignmentTarget, UpdateExpression,
};
use oxc_span::Span;
use oxc_syntax::operator::{AssignmentOperator, UpdateOperator};
use tts_kernel::bytecode::{Builtin, Op};

use super::super::diag::{Allowed, refuse, refuse_kind};
use super::Emitter;

#[derive(Clone, Copy)]
enum LogicalAssignKind {
    Or,
    And,
    Nullish,
}

#[derive(Clone, Copy)]
enum AssignOpKind {
    Simple,
    Compound(Op),
    Logical(LogicalAssignKind),
}

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn resolve_mutable_local(
        &self,
        name: &str,
        span: Span,
        check_cb: bool,
    ) -> Allowed<u32> {
        if self.caps_name == Some(name) {
            return refuse(
                span,
                format!("the caps parameter {name} may not be assigned to"),
            );
        }
        let Some(local) = self.resolve(name, span)? else {
            if self.has_local_regex(name) || self.context.consts.contains_key(name) {
                return refuse(span, format!("the constant {name} may not be assigned to"));
            }
            return refuse(
                span,
                format!("{name} is not a local or a parameter and may not be assigned to"),
            );
        };
        if local.constant {
            return refuse(span, format!("the constant {name} may not be assigned to"));
        }
        if check_cb
            && let Some(cb) = &self.callback
            && local.slot < cb.min_mutable_slot
        {
            return refuse(
                span,
                format!("outer binding {name} may not be mutated inside an inline callback"),
            );
        }
        Ok(local.slot)
    }

    fn emit_logical_assign_guard(&mut self, kind: LogicalAssignKind) -> usize {
        match kind {
            LogicalAssignKind::And => self.jump(Op::JumpIfNot),
            LogicalAssignKind::Or => {
                self.emit(Op::Not);
                self.jump(Op::JumpIfNot)
            }
            LogicalAssignKind::Nullish => {
                let cur_slot = self.emit_store_scratch();
                self.emit_is_nullish(cur_slot);
                self.jump(Op::JumpIfNot)
            }
        }
    }

    fn emit_member_compound_or_logical(
        &mut self,
        op_kind: AssignOpKind,
        addr_slots: &[u32],
        read_op: Op,
        write_op: Op,
        rhs: &'a oxc_ast::ast::Expression<'a>,
    ) -> Allowed<()> {
        let emit_addr = |em: &mut Self| {
            for &s in addr_slots {
                em.emit(Op::Load(s));
            }
        };
        match op_kind {
            AssignOpKind::Compound(op) => {
                emit_addr(self);
                emit_addr(self);
                self.emit(read_op);
                self.expression(rhs)?;
                self.emit_ops(&[op, write_op]);
            }
            AssignOpKind::Logical(lkind) => {
                emit_addr(self);
                self.emit(read_op);
                let done = self.emit_logical_assign_guard(lkind);
                emit_addr(self);
                self.expression(rhs)?;
                self.emit(write_op);
                self.land(done);
            }
            AssignOpKind::Simple => unreachable!(),
        }
        Ok(())
    }

    pub(super) fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Allowed<()> {
        use AssignOpKind::{Compound as C, Logical as L, Simple};
        use AssignmentOperator as AO;
        let op_kind = match assignment.operator {
            AO::Assign => Simple,
            AO::Addition => C(Op::Add),
            AO::Subtraction => C(Op::Sub),
            AO::Multiplication => C(Op::Mul),
            AO::Division => C(Op::Div),
            AO::Remainder => C(Op::Rem),
            AO::Exponential => C(Op::Builtin(Builtin::Pow, 1)),
            AO::BitwiseAnd => C(Op::Builtin(Builtin::BitAnd, 1)),
            AO::BitwiseOR => C(Op::Builtin(Builtin::BitOr, 1)),
            AO::BitwiseXOR => C(Op::Builtin(Builtin::BitXor, 1)),
            AO::ShiftLeft => C(Op::Builtin(Builtin::Shl, 1)),
            AO::ShiftRight => C(Op::Builtin(Builtin::Shr, 1)),
            AO::ShiftRightZeroFill => C(Op::Builtin(Builtin::Ushr, 1)),
            AO::LogicalOr => L(LogicalAssignKind::Or),
            AO::LogicalAnd => L(LogicalAssignKind::And),
            AO::LogicalNullish => L(LogicalAssignKind::Nullish),
        };
        let saved = self.slots;
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(target) => {
                let slot = self.resolve_mutable_local(target.name.as_str(), target.span, true)?;
                if matches!(op_kind, Simple) {
                    self.expression(&assignment.right)?;
                    self.emit(Op::Store(slot));
                } else {
                    self.emit_member_compound_or_logical(
                        op_kind,
                        &[],
                        Op::Load(slot),
                        Op::Store(slot),
                        &assignment.right,
                    )?;
                }
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                let key = self.member(member)?;
                if matches!(op_kind, Simple) {
                    self.expression(&assignment.right)?;
                    self.emit(Op::Set(key));
                } else {
                    let obj_slot = self.emit_store_scratch();
                    let read_op = match member.property.name.as_str() {
                        "length" => Op::Length,
                        "size" => Op::Size,
                        _ => Op::Get(key),
                    };
                    self.emit_member_compound_or_logical(
                        op_kind,
                        &[obj_slot],
                        read_op,
                        Op::Set(key),
                        &assignment.right,
                    )?;
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                self.expression(&member.object)?;
                if matches!(op_kind, Simple) {
                    self.expression(&member.expression)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::SetIndex);
                } else {
                    let arr_slot = self.emit_store_scratch();
                    self.expression(&member.expression)?;
                    let idx_slot = self.emit_store_scratch();
                    self.emit_member_compound_or_logical(
                        op_kind,
                        &[arr_slot, idx_slot],
                        Op::Index,
                        Op::SetIndex,
                        &assignment.right,
                    )?;
                }
            }
            other => return refuse_kind(other),
        }
        self.slots = saved;
        Ok(())
    }

    fn emit_member_update(
        &mut self,
        addr_slots: &[u32],
        read_op: Op,
        write_op: Op,
        sub_rhs: f64,
        keep_value: bool,
        prefix: bool,
    ) {
        let load_addr = |em: &mut Self| {
            for &s in addr_slots {
                em.emit(Op::Load(s));
            }
        };
        if !keep_value {
            load_addr(self);
        }
        load_addr(self);
        self.emit(read_op);
        if !keep_value {
            self.emit_number(sub_rhs);
            self.emit_ops(&[Op::Sub, write_op]);
            return;
        }
        let val_slot = if prefix {
            self.emit_number(sub_rhs);
            self.emit(Op::Sub);
            let s = self.emit_store_scratch();
            load_addr(self);
            self.emit(Op::Load(s));
            s
        } else {
            let s = self.emit_store_scratch();
            load_addr(self);
            self.emit(Op::Load(s));
            self.emit_number(sub_rhs);
            self.emit(Op::Sub);
            s
        };
        self.emit_ops(&[write_op, Op::Load(val_slot)]);
    }

    pub(super) fn update_expression(
        &mut self,
        upd: &'a UpdateExpression<'a>,
        keep_value: bool,
    ) -> Allowed<()> {
        // Subtracting -1.0 for `++` (and +1.0 for `--`) via `Op::Sub` preserves exact
        // IEEE-754 float semantics while rejecting non-number operands with `unsupported` (situation 2).
        let sub_rhs = match upd.operator {
            UpdateOperator::Increment => -1.0,
            UpdateOperator::Decrement => 1.0,
        };
        match &upd.argument {
            SimpleAssignmentTarget::AssignmentTargetIdentifier(target) => {
                let slot = self.resolve_mutable_local(target.name.as_str(), target.span, true)?;
                if !keep_value || upd.prefix {
                    self.emit(Op::Load(slot));
                    self.emit_number(sub_rhs);
                    self.emit_ops(&[Op::Sub, Op::Store(slot)]);
                    if keep_value {
                        self.emit(Op::Load(slot));
                    }
                } else {
                    let saved = self.slots;
                    self.emit(Op::Load(slot));
                    let old_slot = self.emit_store_scratch();
                    self.emit(Op::Load(old_slot));
                    self.emit_number(sub_rhs);
                    self.emit_ops(&[Op::Sub, Op::Store(slot), Op::Load(old_slot)]);
                    self.slots = saved;
                }
            }
            SimpleAssignmentTarget::StaticMemberExpression(member) => {
                let saved = self.slots;
                let key = self.member(member)?;
                let obj_slot = self.emit_store_scratch();
                self.emit_member_update(
                    &[obj_slot],
                    Op::Get(key),
                    Op::Set(key),
                    sub_rhs,
                    keep_value,
                    upd.prefix,
                );
                self.slots = saved;
            }
            SimpleAssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                let saved = self.slots;
                self.expression(&member.object)?;
                let arr_slot = self.emit_store_scratch();
                self.expression(&member.expression)?;
                let idx_slot = self.emit_store_scratch();
                self.emit_member_update(
                    &[arr_slot, idx_slot],
                    Op::Index,
                    Op::SetIndex,
                    sub_rhs,
                    keep_value,
                    upd.prefix,
                );
                self.slots = saved;
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }
}
