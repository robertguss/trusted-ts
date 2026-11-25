use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, SimpleAssignmentTarget, UpdateExpression,
};
use oxc_syntax::operator::{AssignmentOperator, UpdateOperator};
use tts_kernel::bytecode::{Builtin, Op};

use super::allow::{self, Allowed, refuse, refuse_kind};
use super::emit::Emitter;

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
    fn emit_logical_assign_guard(&mut self, kind: LogicalAssignKind) -> usize {
        match kind {
            LogicalAssignKind::And => self.jump(Op::JumpIfNot),
            LogicalAssignKind::Or => {
                self.emit(Op::Not);
                self.jump(Op::JumpIfNot)
            }
            LogicalAssignKind::Nullish => {
                let cur_slot = self.scratch_slot();
                self.emit(Op::Store(cur_slot));
                self.emit(Op::Load(cur_slot));
                self.emit(Op::Null);
                self.emit(Op::Eq);
                let is_null = self.jump(Op::Or);
                self.emit(Op::Load(cur_slot));
                self.emit(Op::Undefined);
                self.emit(Op::Eq);
                self.land(is_null);
                self.jump(Op::JumpIfNot)
            }
        }
    }

    fn emit_static_prop_read(&mut self, prop: &str, key: u32) {
        match prop {
            "length" => self.emit(Op::Length),
            "size" => self.emit(Op::Size),
            _ => self.emit(Op::Get(key)),
        }
    }

    pub(super) fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Allowed<()> {
        let op_kind = match assignment.operator {
            AssignmentOperator::Assign => AssignOpKind::Simple,
            AssignmentOperator::Addition => AssignOpKind::Compound(Op::Add),
            AssignmentOperator::Subtraction => AssignOpKind::Compound(Op::Sub),
            AssignmentOperator::Multiplication => AssignOpKind::Compound(Op::Mul),
            AssignmentOperator::Division => AssignOpKind::Compound(Op::Div),
            AssignmentOperator::Remainder => AssignOpKind::Compound(Op::Rem),
            AssignmentOperator::Exponential => AssignOpKind::Compound(Op::Builtin(Builtin::Pow, 1)),
            AssignmentOperator::BitwiseAnd => {
                AssignOpKind::Compound(Op::Builtin(Builtin::BitAnd, 1))
            }
            AssignmentOperator::BitwiseOR => AssignOpKind::Compound(Op::Builtin(Builtin::BitOr, 1)),
            AssignmentOperator::BitwiseXOR => {
                AssignOpKind::Compound(Op::Builtin(Builtin::BitXor, 1))
            }
            AssignmentOperator::ShiftLeft => AssignOpKind::Compound(Op::Builtin(Builtin::Shl, 1)),
            AssignmentOperator::ShiftRight => AssignOpKind::Compound(Op::Builtin(Builtin::Shr, 1)),
            AssignmentOperator::ShiftRightZeroFill => {
                AssignOpKind::Compound(Op::Builtin(Builtin::Ushr, 1))
            }
            AssignmentOperator::LogicalOr => AssignOpKind::Logical(LogicalAssignKind::Or),
            AssignmentOperator::LogicalAnd => AssignOpKind::Logical(LogicalAssignKind::And),
            AssignmentOperator::LogicalNullish => AssignOpKind::Logical(LogicalAssignKind::Nullish),
        };
        match &assignment.left {
            AssignmentTarget::AssignmentTargetIdentifier(target) => {
                let name = target.name.as_str();
                if self.caps_name == Some(name) {
                    return refuse(
                        target.span,
                        format!("the caps parameter {name} may not be assigned to"),
                    );
                }
                let Some(local) = self.resolve(name, target.span)? else {
                    if self.context.consts.contains_key(name) {
                        return refuse(
                            target.span,
                            format!("the constant {name} may not be assigned to"),
                        );
                    }
                    return refuse(
                        target.span,
                        format!("{name} is not a local or a parameter and may not be assigned to"),
                    );
                };
                if local.constant {
                    return refuse(
                        target.span,
                        format!("the constant {name} may not be assigned to"),
                    );
                }
                if let Some(cb) = &self.callback
                    && local.slot < cb.min_mutable_slot
                {
                    return refuse(
                        target.span,
                        format!(
                            "outer binding {name} may not be mutated inside an inline callback"
                        ),
                    );
                }
                match op_kind {
                    AssignOpKind::Simple => {
                        self.expression(&assignment.right)?;
                        self.emit(Op::Store(local.slot));
                    }
                    AssignOpKind::Compound(op) => {
                        self.emit(Op::Load(local.slot));
                        self.expression(&assignment.right)?;
                        self.emit(op);
                        self.emit(Op::Store(local.slot));
                    }
                    AssignOpKind::Logical(lkind) => {
                        let saved = self.slots;
                        self.emit(Op::Load(local.slot));
                        let done = self.emit_logical_assign_guard(lkind);
                        self.expression(&assignment.right)?;
                        self.emit(Op::Store(local.slot));
                        self.land(done);
                        self.slots = saved;
                    }
                }
            }
            AssignmentTarget::StaticMemberExpression(member) => match op_kind {
                AssignOpKind::Simple => {
                    let key = self.member(member)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::Set(key));
                }
                AssignOpKind::Compound(op) => {
                    if member.optional {
                        return refuse(member.span, "optional chaining is not allowed");
                    }
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    let prop = member.property.name.as_str();
                    allow::property(member.property.span, prop)?;
                    let key = self.context.names.intern_str(prop);
                    let obj_slot = self.scratch_slot();
                    self.emit(Op::Store(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit_static_prop_read(prop, key);
                    self.expression(&assignment.right)?;
                    self.emit(op);
                    self.emit(Op::Set(key));
                    self.slots = saved;
                }
                AssignOpKind::Logical(lkind) => {
                    if member.optional {
                        return refuse(member.span, "optional chaining is not allowed");
                    }
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    let prop = member.property.name.as_str();
                    allow::property(member.property.span, prop)?;
                    let key = self.context.names.intern_str(prop);
                    let obj_slot = self.scratch_slot();
                    self.emit(Op::Store(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit_static_prop_read(prop, key);
                    let done = self.emit_logical_assign_guard(lkind);
                    self.emit(Op::Load(obj_slot));
                    self.expression(&assignment.right)?;
                    self.emit(Op::Set(key));
                    self.land(done);
                    self.slots = saved;
                }
            },
            AssignmentTarget::ComputedMemberExpression(member) if !member.optional => match op_kind
            {
                AssignOpKind::Simple => {
                    self.expression(&member.object)?;
                    self.expression(&member.expression)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::SetIndex);
                }
                AssignOpKind::Compound(op) => {
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    let arr_slot = self.scratch_slot();
                    self.emit(Op::Store(arr_slot));
                    self.expression(&member.expression)?;
                    let idx_slot = self.scratch_slot();
                    self.emit(Op::Store(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    self.expression(&assignment.right)?;
                    self.emit(op);
                    self.emit(Op::SetIndex);
                    self.slots = saved;
                }
                AssignOpKind::Logical(lkind) => {
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    let arr_slot = self.scratch_slot();
                    self.emit(Op::Store(arr_slot));
                    self.expression(&member.expression)?;
                    let idx_slot = self.scratch_slot();
                    self.emit(Op::Store(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    let done = self.emit_logical_assign_guard(lkind);
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.expression(&assignment.right)?;
                    self.emit(Op::SetIndex);
                    self.land(done);
                    self.slots = saved;
                }
            },
            other => return refuse_kind(other),
        }
        Ok(())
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
                let name = target.name.as_str();
                if self.caps_name == Some(name) {
                    return refuse(
                        target.span,
                        format!("the caps parameter {name} may not be assigned to"),
                    );
                }
                let Some(local) = self.resolve(name, target.span)? else {
                    if self.context.consts.contains_key(name) {
                        return refuse(
                            target.span,
                            format!("the constant {name} may not be assigned to"),
                        );
                    }
                    return refuse(
                        target.span,
                        format!("{name} is not a local or a parameter and may not be assigned to"),
                    );
                };
                if local.constant {
                    return refuse(
                        target.span,
                        format!("the constant {name} may not be assigned to"),
                    );
                }
                if let Some(cb) = &self.callback
                    && local.slot < cb.min_mutable_slot
                {
                    return refuse(
                        target.span,
                        format!(
                            "outer binding {name} may not be mutated inside an inline callback"
                        ),
                    );
                }
                if !keep_value || upd.prefix {
                    self.emit(Op::Load(local.slot));
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::Store(local.slot));
                    if keep_value {
                        self.emit(Op::Load(local.slot));
                    }
                } else {
                    let saved = self.slots;
                    let old_slot = self.scratch_slot();
                    self.emit(Op::Load(local.slot));
                    self.emit(Op::Store(old_slot));
                    self.emit(Op::Load(old_slot));
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::Store(local.slot));
                    self.emit(Op::Load(old_slot));
                    self.slots = saved;
                }
            }
            SimpleAssignmentTarget::StaticMemberExpression(member) => {
                if member.optional {
                    return refuse(member.span, "optional chaining is not allowed");
                }
                allow::property(member.property.span, &member.property.name)?;
                let key = self.context.names.intern_str(&member.property.name);
                let saved = self.slots;
                self.expression(&member.object)?;
                let obj_slot = self.scratch_slot();
                self.emit(Op::Store(obj_slot));
                if !keep_value {
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Get(key));
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::Set(key));
                } else {
                    let val_slot = self.scratch_slot();
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Get(key));
                    if upd.prefix {
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(obj_slot));
                        self.emit(Op::Load(val_slot));
                    } else {
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(obj_slot));
                        self.emit(Op::Load(val_slot));
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                    }
                    self.emit(Op::Set(key));
                    self.emit(Op::Load(val_slot));
                }
                self.slots = saved;
            }
            SimpleAssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                let saved = self.slots;
                self.expression(&member.object)?;
                let arr_slot = self.scratch_slot();
                self.emit(Op::Store(arr_slot));
                self.expression(&member.expression)?;
                let idx_slot = self.scratch_slot();
                self.emit(Op::Store(idx_slot));
                if !keep_value {
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    self.emit_number(sub_rhs);
                    self.emit(Op::Sub);
                    self.emit(Op::SetIndex);
                } else {
                    let val_slot = self.scratch_slot();
                    self.emit(Op::Load(arr_slot));
                    self.emit(Op::Load(idx_slot));
                    self.emit(Op::Index);
                    if upd.prefix {
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(arr_slot));
                        self.emit(Op::Load(idx_slot));
                        self.emit(Op::Load(val_slot));
                    } else {
                        self.emit(Op::Store(val_slot));
                        self.emit(Op::Load(arr_slot));
                        self.emit(Op::Load(idx_slot));
                        self.emit(Op::Load(val_slot));
                        self.emit_number(sub_rhs);
                        self.emit(Op::Sub);
                    }
                    self.emit(Op::SetIndex);
                    self.emit(Op::Load(val_slot));
                }
                self.slots = saved;
            }
            other => return refuse_kind(other),
        }
        Ok(())
    }
}
