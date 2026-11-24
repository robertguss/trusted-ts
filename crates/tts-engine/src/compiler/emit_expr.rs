use oxc_ast::ast::{
    AssignmentExpression, AssignmentTarget, SimpleAssignmentTarget, UpdateExpression,
};
use oxc_syntax::operator::{AssignmentOperator, UpdateOperator};
use tts_kernel::bytecode::Op;

use super::allow::{self, Allowed, refuse, refuse_kind, refuse_operator};
use super::emit::Emitter;

impl<'a> Emitter<'a, '_, '_> {
    pub(super) fn assignment(&mut self, assignment: &'a AssignmentExpression<'a>) -> Allowed<()> {
        let compound_op = match assignment.operator {
            AssignmentOperator::Assign => None,
            AssignmentOperator::Addition => Some(Op::Add),
            AssignmentOperator::Subtraction => Some(Op::Sub),
            AssignmentOperator::Multiplication => Some(Op::Mul),
            AssignmentOperator::Division => Some(Op::Div),
            AssignmentOperator::Remainder => Some(Op::Rem),
            other => return refuse_operator(assignment.span, other.as_str()),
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
                if let Some(op) = compound_op {
                    self.emit(Op::Load(local.slot));
                    self.expression(&assignment.right)?;
                    self.emit(op);
                } else {
                    self.expression(&assignment.right)?;
                }
                self.emit(Op::Store(local.slot));
            }
            AssignmentTarget::StaticMemberExpression(member) => {
                if let Some(op) = compound_op {
                    if member.optional {
                        return refuse(member.span, "optional chaining is not allowed");
                    }
                    let saved = self.slots;
                    self.expression(&member.object)?;
                    allow::property(member.property.span, &member.property.name)?;
                    let key = self.context.names.intern_str(&member.property.name);
                    let obj_slot = self.scratch_slot();
                    self.emit(Op::Store(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Load(obj_slot));
                    self.emit(Op::Get(key));
                    self.expression(&assignment.right)?;
                    self.emit(op);
                    self.emit(Op::Set(key));
                    self.slots = saved;
                } else {
                    let key = self.member(member)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::Set(key));
                }
            }
            AssignmentTarget::ComputedMemberExpression(member) if !member.optional => {
                if let Some(op) = compound_op {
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
                } else {
                    self.expression(&member.object)?;
                    self.expression(&member.expression)?;
                    self.expression(&assignment.right)?;
                    self.emit(Op::SetIndex);
                }
            }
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
