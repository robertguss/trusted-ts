use std::collections::{BTreeMap, BTreeSet};

use tts_engine::compiler::loop_meta::LoopMeta;
use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_kernel::bytecode::{Builtin, Op, stack_effect};
use tts_kernel::message::{Literal, Type};
use tts_kernel::names::{LENGTH, SIZE};

use crate::types::{ElemOrigin, ProveEnv, SymVal};
use crate::unwind_sym::{PathState, flatten_choices};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) enum ValTag {
    Num,
    Str,
    Bool,
    Null,
    Undef,
    OpaqueTuple,
    CapAnswer(u32, u32),
    Obj(usize),
    Arr(usize),
    Map(usize),
    Set(usize),
    LocalObj(u32, u32),
    LocalArr(u32, u32),
    Unknown,
}

pub(super) type Tags = BTreeSet<ValTag>;

#[derive(Default)]
pub(super) struct ModSet {
    pub(super) slots: BTreeMap<u32, Tags>,
    pub(super) obj_fields: BTreeSet<(usize, u32)>,
    pub(super) arrays: BTreeSet<usize>,
    pub(super) maps: BTreeSet<usize>,
    pub(super) loop_consts: Vec<f64>,
    cells: BTreeMap<(ValTag, Option<u32>), Tags>,
    allocation_fields: BTreeMap<ValTag, BTreeSet<u32>>,
}

impl ModSet {
    pub(super) fn values(&self, target: ValTag, field: Option<u32>) -> Tags {
        self.cells
            .get(&(target, field))
            .cloned()
            .unwrap_or_default()
    }

    pub(super) fn definite_on_allocation(&self, target: ValTag, field: u32) -> bool {
        self.allocation_fields
            .get(&target)
            .is_some_and(|fields| fields.contains(&field))
    }

    pub(super) fn fields(&self, target: ValTag) -> impl Iterator<Item = (u32, &Tags)> {
        self.cells
            .range((target, None)..=(target, Some(u32::MAX)))
            .filter_map(|((_, key), values)| key.map(|key| (key, values)))
    }
}

pub(super) fn tags(val: &SymVal) -> Tags {
    flatten_choices(val)
        .into_iter()
        .map(|(_, v)| match v {
            SymVal::Num(_) => ValTag::Num,
            SymVal::Str(_) => ValTag::Str,
            SymVal::Bool(_) => ValTag::Bool,
            SymVal::Null => ValTag::Null,
            SymVal::Undefined => ValTag::Undef,
            SymVal::Obj(id) => ValTag::Obj(id),
            SymVal::Arr(id) => ValTag::Arr(id),
            SymVal::Map(id) => ValTag::Map(id),
            SymVal::Set(id) => ValTag::Set(id),
            SymVal::Choice { .. } => unreachable!(),
        })
        .collect()
}

fn literal_tag(lit: &Literal) -> ValTag {
    match lit {
        Literal::Text(_) => ValTag::Str,
        Literal::Number(_) => ValTag::Num,
        Literal::Bool(_) => ValTag::Bool,
        Literal::Null => ValTag::Null,
    }
}

fn schema_tags(
    env: ProveEnv<'_>,
    id: u32,
    schema: Option<&ShapeSchema>,
    active: &mut BTreeSet<u32>,
) -> Tags {
    if !active.insert(id) {
        return Tags::from([ValTag::Unknown]);
    }
    let tag = if let Some(schema) = schema {
        match schema.nodes.get(id as usize).map(|n| &n.kind) {
            Some(ShapeKind::Number) => ValTag::Num,
            Some(ShapeKind::String) => ValTag::Str,
            Some(ShapeKind::Boolean) => ValTag::Bool,
            Some(ShapeKind::Null) => ValTag::Null,
            Some(ShapeKind::Undefined) => ValTag::Undef,
            Some(ShapeKind::Tuple(_)) => ValTag::OpaqueTuple,
            Some(ShapeKind::Literal(lit)) => literal_tag(lit),
            Some(ShapeKind::Union(members)) => {
                let result = members
                    .iter()
                    .flat_map(|&m| schema_tags(env, m, Some(schema), active))
                    .collect();
                active.remove(&id);
                return result;
            }
            _ => ValTag::Unknown,
        }
    } else {
        match env.program.message.types.get(id as usize) {
            Some(Type::Number) => ValTag::Num,
            Some(Type::String) => ValTag::Str,
            Some(Type::Boolean) => ValTag::Bool,
            Some(Type::Null) => ValTag::Null,
            Some(Type::Undefined) => ValTag::Undef,
            Some(Type::Tuple(_)) => ValTag::OpaqueTuple,
            Some(Type::Literal(lit)) => literal_tag(lit),
            Some(Type::Union(members)) => {
                let result = members
                    .iter()
                    .flat_map(|m| schema_tags(env, m.ty, None, active))
                    .collect();
                active.remove(&id);
                return result;
            }
            _ => ValTag::Unknown,
        }
    };
    active.remove(&id);
    Tags::from([tag])
}

fn origin_tags(env: ProveEnv<'_>, origin: &ElemOrigin) -> Tags {
    match origin {
        ElemOrigin::FreshBool => Tags::from([ValTag::Bool]),
        ElemOrigin::FreshNumber => Tags::from([ValTag::Num]),
        ElemOrigin::FreshString => Tags::from([ValTag::Str]),
        ElemOrigin::OpaqueTuple => Tags::from([ValTag::OpaqueTuple]),
        ElemOrigin::Shape(source, id, _) => source.schema(env.meta).map_or_else(
            || Tags::from([ValTag::Unknown]),
            |schema| schema_tags(env, *id, Some(schema), &mut BTreeSet::new()),
        ),
        ElemOrigin::MsgType(id, _) => schema_tags(env, *id, None, &mut BTreeSet::new()),
        ElemOrigin::Values(values) => values.iter().flat_map(tags).collect(),
        ElemOrigin::Filled(v) => tags(v),
        ElemOrigin::Union(origins) => origins.iter().flat_map(|o| origin_tags(env, o)).collect(),
        ElemOrigin::JsonVal(_) | ElemOrigin::Entry(..) => Tags::from([ValTag::Unknown]),
    }
}

fn extend(dst: &mut Tags, source: &Tags) -> bool {
    let prev = dst.len();
    dst.extend(source);
    dst.len() != prev
}

#[derive(Clone)]
struct AbstractFrame {
    slots: Vec<Tags>,
    stack: Vec<Tags>,
}

type Point = (bool, u32, u32);

#[derive(Default)]
struct Analysis {
    pending: BTreeSet<Point>,
    frames: BTreeMap<Point, AbstractFrame>,
    returns: BTreeMap<u32, Tags>,
    modified: ModSet,
    replay: bool,
}

impl Analysis {
    fn enqueue(&mut self, point: Point, frame: AbstractFrame) -> Option<()> {
        let changed = if let Some(old) = self.frames.get_mut(&point) {
            if old.stack.len() != frame.stack.len() {
                return None;
            }
            let mut changed = false;
            for (dst, src) in old
                .slots
                .iter_mut()
                .chain(&mut old.stack)
                .zip(frame.slots.iter().chain(&frame.stack))
            {
                changed |= extend(dst, src);
            }
            changed
        } else {
            self.frames.insert(point, frame);
            true
        };
        if changed {
            self.pending.insert(point);
        }
        Some(())
    }

    fn cell(&mut self, target: ValTag, field: Option<u32>, values: &Tags) {
        self.replay |= extend(
            self.modified.cells.entry((target, field)).or_default(),
            values,
        );
    }

    fn write(&mut self, targets: &Tags, field: Option<u32>, values: &Tags) -> Option<()> {
        for &target in targets {
            match (target, field) {
                (ValTag::Obj(id), Some(key)) => {
                    self.modified.obj_fields.insert((id, key));
                }
                (ValTag::Arr(id), None) => {
                    self.modified.arrays.insert(id);
                }
                (ValTag::Map(id) | ValTag::Set(id), None) => {
                    self.modified.maps.insert(id);
                }
                (ValTag::Unknown | ValTag::OpaqueTuple | ValTag::CapAnswer(..), _) => return None,
                _ => {}
            }
            self.cell(target, field, values);
        }
        Some(())
    }

    fn cap_fields(
        &mut self,
        env: ProveEnv<'_>,
        schema: &ShapeSchema,
        id: u32,
        tag: ValTag,
    ) -> Option<()> {
        match &schema.nodes.get(id as usize)?.kind {
            ShapeKind::Object { fields, .. } => {
                for field in fields {
                    let tags = schema_tags(env, field.ty, Some(schema), &mut BTreeSet::new());
                    self.cell(tag, Some(field.key), &tags);
                }
            }
            ShapeKind::Union(members) => {
                for &member in members {
                    self.cap_fields(env, schema, member, tag)?;
                }
            }
            _ => return None,
        }
        Some(())
    }

    fn read(&self, targets: &Tags, field: Option<u32>) -> Tags {
        let mut out = Tags::new();
        for &target in targets {
            let values = self.modified.values(target, field);
            if values.is_empty() || field.is_none() || matches!(target, ValTag::CapAnswer(..)) {
                out.insert(ValTag::Undef);
            }
            out.extend(values);
            if matches!(target, ValTag::Unknown | ValTag::OpaqueTuple)
                || self
                    .modified
                    .values(target, None)
                    .contains(&ValTag::Unknown)
                    && field.is_some()
            {
                out.insert(ValTag::Unknown);
            }
        }
        out
    }

    fn builtin(&mut self, b: Builtin, fn_id: u32, pc: u32, args: &[Tags]) -> Option<Tags> {
        use Builtin::*;
        use ValTag::*;
        let recv = &args[0];
        let arg = |i: usize| args.get(i).cloned().unwrap_or_default();
        Some(match b {
            ArrSpread => {
                let source = arg(1)
                    .into_iter()
                    .flat_map(|target| {
                        if target == Unknown {
                            Tags::from([Unknown])
                        } else {
                            self.modified.values(target, None)
                        }
                    })
                    .collect();
                self.write(recv, None, &source)?;
                recv.clone()
            }
            ArrConcat | Slice | ArrToReversed | ArrToSorted | ArrWith | ArrToSpliced | ArrFlat => {
                let target = LocalArr(fn_id, pc);
                let mut elements = self.read(recv, None);
                if b == ArrConcat {
                    elements.extend(self.read(&arg(1), None));
                } else if matches!(b, ArrWith | ArrToSpliced | ArrFlat) {
                    elements.insert(Unknown);
                }
                self.cell(target, None, &elements);
                Tags::from([target])
            }
            ArrReverse | ArrSort | ArrFill | ArrShift | ArrUnshift | Pop | ArrSplice => {
                let values = match b {
                    ArrFill | ArrUnshift => arg(1),
                    ArrSplice => Tags::from([Unknown]),
                    _ => Tags::new(),
                };
                self.write(recv, None, &values)?;
                match b {
                    ArrReverse | ArrSort | ArrFill => recv.clone(),
                    ArrShift | Pop => self.read(recv, None),
                    ArrUnshift => Tags::from([Num]),
                    _ => Tags::from([Unknown]),
                }
            }
            MapSet | SetAdd | MapDelete | MapClear => {
                let values = match b {
                    MapSet => arg(2),
                    SetAdd => arg(1),
                    _ => Tags::new(),
                };
                self.write(recv, None, &values)?;
                match b {
                    MapClear => Tags::from([Undef]),
                    MapSet => recv.clone(),
                    SetAdd => recv.clone(),
                    _ => Tags::from([Bool]),
                }
            }
            ObjAssign => {
                for source in arg(1) {
                    if source == Unknown || self.modified.values(source, None).contains(&Unknown) {
                        return None;
                    }
                    let rows: Vec<_> = self
                        .modified
                        .fields(source)
                        .map(|(key, v)| (key, v.clone()))
                        .collect();
                    for (key, v) in rows {
                        self.write(recv, Some(key), &v)?;
                    }
                }
                recv.clone()
            }
            MapGet | At => self.read(recv, None).into_iter().chain([Str]).collect(),
            IndexOf | LastIndexOf | CharCodeAt | MathFloor | MathCeil | MathRound | MathTrunc
            | MathAbs | MathMin | MathMax | ParseInt | ParseFloat | Pow | BitAnd | BitOr
            | BitXor | BitNot | Shl | Shr | Ushr | MathSqrt | MathSign | MathClz32 | MathImul
            | MathFround => Tags::from([Num]),
            StrCodePointAt => Tags::from([Num, Undef]),
            StartsWith | EndsWith | MapHas | HasKey | Includes | NumIsFinite | NumIsNaN
            | NumIsInteger | NumIsSafeInteger | ArrIsArray | ObjHasOwn | ObjIs
            | StrIsWellFormed | RegexTest => Tags::from([Bool]),
            Typeof | Trim | TrimStart | TrimEnd | ToLowerCase | ToUpperCase | PadStart | PadEnd
            | Repeat | ArrJoin | StrCharAt | StrSubstring | StrFromCharCode | StrFromCodePoint
            | StrToWellFormed | EncodeUriComponent | DecodeUriComponent | Btoa | Atob | Replace
            | ReplaceAll | RegexReplace => Tags::from([Str]),
            JsonStringify => Tags::from([Str, Undef]),
            ObjKeys | Split | RegexSplit => {
                let target = LocalArr(fn_id, pc);
                self.cell(target, None, &Tags::from([Str]));
                Tags::from([target])
            }
            MapEntries | ObjValues | ObjEntries | ObjFromEntries | JsonParse | ObjOmit | SetNew
            | SetValues | ArrayFrom | RegexMatch => Tags::from([Unknown]),
        })
    }
}

pub(super) fn discover_mod_set(
    env: ProveEnv<'_>,
    entry: &PathState,
    lm: &LoopMeta,
) -> Option<ModSet> {
    use ValTag::*;
    let program = env.program;
    let arity: Vec<_> = program.functions.iter().map(|f| f.params).collect();
    let root_fn = &program.functions[lm.fn_id as usize];
    let mut a = Analysis::default();
    let mut constants = BTreeSet::new();
    for op in &root_fn.code[lm.head_pc as usize..lm.exit_pc as usize] {
        if let Op::Number(index) = *op {
            let n = program.numbers[index as usize];
            if n.is_finite() && constants.insert(n.to_bits()) {
                a.modified.loop_consts.push(n);
            }
        }
    }
    for (id, obj) in entry.heap.indexed_objs() {
        for (&key, field) in &obj.fields {
            a.cell(Obj(id), Some(key), &tags(&field.get_val()));
        }
        if !obj.is_closed_shape() {
            a.cell(Obj(id), None, &Tags::from([Unknown]));
        }
    }
    for (id, arr) in entry.heap.indexed_arrays() {
        a.cell(Arr(id), None, &origin_tags(env, &arr.inferred_origin()));
    }
    for (id, map) in entry.heap.indexed_maps() {
        let mut values: Tags = map.entries.iter().flat_map(|(_, v)| tags(v)).collect();
        if let Some(origin) = &map.val_origin {
            values.extend(origin_tags(env, origin));
        } else if let Some(schema) = map.val_schema {
            values.extend(schema_tags(
                env,
                schema,
                Some(&env.meta.state_schema),
                &mut BTreeSet::new(),
            ));
        }
        a.cell(Map(id), None, &values);
        a.cell(Set(id), None, &Tags::from([Str]));
    }

    let frame = entry.frames.last()?;
    a.enqueue(
        (true, lm.fn_id, lm.head_pc),
        AbstractFrame {
            slots: frame.slots.iter().map(tags).collect(),
            stack: frame.stack.iter().map(tags).collect(),
        },
    )?;
    while let Some(point @ (root, fn_id, pc)) = a.pending.pop_first() {
        let func = &program.functions[fn_id as usize];
        if root && !(lm.head_pc..lm.exit_pc).contains(&pc) {
            continue;
        }
        let op = *func.code.get(pc as usize)?;
        let mut frame = a.frames[&point].clone();
        if let Some(handler) = func
            .handlers
            .iter()
            .find(|h| (h.start..h.end).contains(&pc))
        {
            if frame.stack.len() < handler.stack_depth as usize {
                return None;
            }
            let mut catch = frame.clone();
            catch.stack.truncate(handler.stack_depth as usize);
            catch.stack.push(Tags::from([Unknown]));
            a.enqueue((root, fn_id, handler.target), catch)?;
        }
        let (pops, pushes) = stack_effect(op, &program.shapes, &arity);
        let args = frame
            .stack
            .split_off(frame.stack.len().checked_sub(pops as usize)?);
        let mut result = Tags::new();
        let next = match op {
            Op::Number(_) | Op::Neg | Op::Sub | Op::Mul | Op::Div | Op::Rem => {
                result.insert(Num);
                pc + 1
            }
            Op::Length | Op::Size => {
                let field = if matches!(op, Op::Length) {
                    LENGTH
                } else {
                    SIZE
                };
                for &target in &args[0] {
                    match (op, target) {
                        (Op::Length, Arr(_) | LocalArr(..) | Str) | (Op::Size, Map(_) | Set(_)) => {
                            result.insert(Num);
                        }
                        (_, Obj(_) | LocalObj(..) | CapAnswer(..) | Unknown | OpaqueTuple) => {
                            result.extend(a.read(&Tags::from([target]), Some(field)));
                        }
                        _ => {
                            result.insert(Undef);
                        }
                    }
                }
                pc + 1
            }
            Op::Text(_) => {
                result.insert(Str);
                pc + 1
            }
            Op::Undefined => {
                result.insert(Undef);
                pc + 1
            }
            Op::Null => {
                result.insert(Null);
                pc + 1
            }
            Op::True
            | Op::False
            | Op::Not
            | Op::Eq
            | Op::Ne
            | Op::Lt
            | Op::Le
            | Op::Gt
            | Op::Ge => {
                result.insert(Bool);
                pc + 1
            }
            Op::Add => {
                if args
                    .iter()
                    .any(|v| v.contains(&Str) || v.contains(&Unknown))
                {
                    result.insert(Str);
                }
                if args
                    .iter()
                    .all(|v| v.contains(&Num) || v.contains(&Unknown))
                {
                    result.insert(Num);
                }
                pc + 1
            }
            Op::Load(slot) => {
                result.clone_from(frame.slots.get(slot as usize)?);
                pc + 1
            }
            Op::Store(slot) => {
                if root && slot < lm.live_slots {
                    let out = a.modified.slots.entry(slot).or_insert_with(|| {
                        tags(&entry.frames.last().expect("entry frame").slots[slot as usize])
                    });
                    extend(out, &args[0]);
                }
                frame.slots[slot as usize].clone_from(&args[0]);
                pc + 1
            }
            Op::Object(shape) => {
                let target = LocalObj(fn_id, pc);
                a.modified
                    .allocation_fields
                    .entry(target)
                    .or_insert_with(|| program.shapes[shape as usize].iter().copied().collect());
                for (&key, value) in program.shapes[shape as usize].iter().zip(&args) {
                    a.cell(target, Some(key), value);
                }
                result.insert(target);
                pc + 1
            }
            Op::Array(_) => {
                let target = LocalArr(fn_id, pc);
                for value in &args {
                    a.cell(target, None, value);
                }
                result.insert(target);
                pc + 1
            }
            Op::NewMap(_) => {
                result.insert(Unknown);
                pc + 1
            }
            Op::Get(key) => {
                result = a.read(&args[0], Some(key));
                pc + 1
            }
            Op::Index => {
                result = a.read(&args[0], None);
                pc + 1
            }
            Op::Set(key) => {
                a.write(&args[0], Some(key), &args[1])?;
                pc + 1
            }
            Op::SetIndex => {
                a.write(&args[0], None, &args[2])?;
                pc + 1
            }
            Op::Push => {
                if !(root
                    && program.async_handle
                    && fn_id == program.handle
                    && frame.slots.get(4) == args.first())
                {
                    a.write(&args[0], None, &args[1])?;
                }
                result.insert(Num);
                pc + 1
            }
            Op::Builtin(b, _) => {
                result = a.builtin(b, fn_id, pc, &args)?;
                pc + 1
            }
            Op::Call(callee) => {
                let mut slots =
                    vec![Tags::from([Undef]); program.functions[callee as usize].slots as usize];
                slots[..args.len()].clone_from_slice(&args);
                a.enqueue(
                    (false, callee, 0),
                    AbstractFrame {
                        slots,
                        stack: Vec::new(),
                    },
                )?;
                result = a.returns.get(&callee).cloned().unwrap_or_default();
                pc + 1
            }
            Op::Return => {
                if let Some(site) = env
                    .meta
                    .await_sites
                    .iter()
                    .find(|s| s.fn_id == fn_id && s.suspend_pc == pc)
                {
                    let schema = env.meta.caps_ans_schemas.get(site.op_name)?;
                    let tag = CapAnswer(fn_id, pc);
                    a.cap_fields(env, schema, schema.root, tag)?;
                    frame.stack.clear();
                    frame.slots[3] = Tags::from([Num]);
                    frame.slots[5] = Tags::from([tag]);
                    a.enqueue((root, fn_id, site.after_restore_pc), frame)?;
                }
                if !root {
                    a.replay |= extend(a.returns.entry(fn_id).or_default(), &args[0]);
                }
                if a.replay {
                    a.pending.extend(a.frames.keys().copied());
                    a.replay = false;
                }
                continue;
            }
            Op::Throw => continue,
            Op::Jump(target) => target,
            Op::JumpIfNot(target) => {
                a.enqueue((root, fn_id, target), frame.clone())?;
                pc + 1
            }
            Op::And(target) | Op::Or(target) => {
                let mut branch = frame.clone();
                branch.stack.push(args[0].clone());
                a.enqueue((root, fn_id, target), branch)?;
                pc + 1
            }
            Op::Pop | Op::Receiver => pc + 1,
        };
        if pushes > 0 {
            frame.stack.push(result);
        }
        a.enqueue((root, fn_id, next), frame)?;
        if a.replay {
            a.pending.extend(a.frames.keys().copied());
            a.replay = false;
        }
    }
    Some(a.modified)
}
