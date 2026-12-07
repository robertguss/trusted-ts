use std::collections::{BTreeMap, BTreeSet, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct TyId(usize);

pub(super) const NUMBER: TyId = TyId(0);
pub(super) const STRING: TyId = TyId(1);
pub(super) const BOOLEAN: TyId = TyId(2);
pub(super) const NULL: TyId = TyId(3);
pub(super) const UNDEFINED: TyId = TyId(4);
pub(super) const VOID: TyId = TyId(5);
pub(super) const UNKNOWN: TyId = TyId(6);
pub(super) const NEVER: TyId = TyId(7);
pub(super) const ANY: TyId = TyId(8);
pub(super) const INVALID: TyId = TyId(9);
pub(super) const REGEXP: TyId = TyId(10);
pub(super) const MATCH_ARRAY: TyId = TyId(11);
pub(super) const ERROR: TyId = TyId(12);
pub(super) const NON_NULL_UNKNOWN: TyId = TyId(13);

#[derive(Clone, Debug, PartialEq)]
pub(super) enum Ty {
    Number,
    String,
    Boolean,
    Null,
    Undefined,
    Void,
    Unknown,
    NonNullUnknown,
    Never,
    Any,
    Invalid,
    NumberLit(f64),
    StringLit(String),
    BoolLit(bool),
    Template(Vec<String>),
    Object(Object),
    Array(TyId, bool),
    Tuple(Vec<Field>, bool),
    Map(TyId, TyId, bool),
    Set(TyId, bool),
    RegExp,
    RegExpMatchArray,
    Error,
    Promise(TyId),
    IterableIterator(TyId),
    Func(FuncSig),
    Overloads(Vec<TyId>),
    Union(Vec<TyId>),
    Brand {
        base: TyId,
        labels: BTreeSet<String>,
    },
    Namespace(&'static str),
}

#[derive(Clone, Debug, PartialEq, Default)]
pub(super) struct Object {
    pub fields: BTreeMap<String, Field>,
    pub rest: Option<Field>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Field {
    pub ty: TyId,
    pub optional: bool,
    pub readonly: bool,
}

impl Field {
    pub(super) fn required(ty: TyId) -> Self {
        Self {
            ty,
            optional: false,
            readonly: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub(super) struct FuncSig {
    pub params: Vec<Field>,
    pub rest: Option<TyId>,
    pub ret: TyId,
}

impl FuncSig {
    pub(super) fn fixed(params: impl IntoIterator<Item = TyId>, ret: TyId) -> Self {
        Self {
            params: params.into_iter().map(Field::required).collect(),
            rest: None,
            ret,
        }
    }

    pub(super) fn param(&self, index: usize) -> Option<Field> {
        self.params
            .get(index)
            .copied()
            .or_else(|| self.rest.map(Field::required))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Mismatch {
    Type,
    Readonly,
    Optional,
    Excess,
}

pub(super) struct Types(Vec<Ty>);

impl Default for Types {
    fn default() -> Self {
        Self(vec![
            Ty::Number,
            Ty::String,
            Ty::Boolean,
            Ty::Null,
            Ty::Undefined,
            Ty::Void,
            Ty::Unknown,
            Ty::Never,
            Ty::Any,
            Ty::Invalid,
            Ty::RegExp,
            Ty::RegExpMatchArray,
            Ty::Error,
            Ty::NonNullUnknown,
        ])
    }
}

impl Types {
    pub(super) fn add(&mut self, ty: Ty) -> TyId {
        let id = TyId(self.0.len());
        self.0.push(ty);
        id
    }

    pub(super) fn set(&mut self, id: TyId, ty: Ty) {
        self.0[id.0] = ty;
    }

    pub(super) fn get(&self, id: TyId) -> &Ty {
        &self.0[id.0]
    }

    pub(super) fn base(&self, mut id: TyId) -> TyId {
        while let Ty::Brand { base, .. } = self.get(id) {
            id = *base;
        }
        id
    }

    pub(super) fn primitive(&self, id: TyId) -> TyId {
        let id = self.base(id);
        match self.get(id) {
            Ty::NumberLit(_) => NUMBER,
            Ty::StringLit(_) | Ty::Template(_) => STRING,
            Ty::BoolLit(_) => BOOLEAN,
            _ => id,
        }
    }

    pub(super) fn widen(&mut self, id: TyId) -> TyId {
        match self.get(id) {
            Ty::Union(ids) => {
                let ids = ids
                    .clone()
                    .into_iter()
                    .map(|id| self.widen(id))
                    .collect::<Vec<_>>();
                self.union(ids)
            }
            Ty::Brand { .. } => id,
            _ => self.primitive(id),
        }
    }

    pub(super) fn union(&mut self, ids: impl IntoIterator<Item = TyId>) -> TyId {
        let mut all = Vec::new();
        for id in ids {
            match self.get(id) {
                Ty::Union(members) => all.extend(members),
                Ty::Never => {}
                Ty::Any => return ANY,
                Ty::Unknown => return UNKNOWN,
                _ => all.push(id),
            }
        }
        all.sort_unstable();
        all.dedup();
        match all.as_slice() {
            [] => NEVER,
            [only] => *only,
            _ => self.add(Ty::Union(all)),
        }
    }

    pub(super) fn members(&self, id: TyId) -> Vec<TyId> {
        match self.get(id) {
            Ty::Union(ids) => ids.clone(),
            _ => vec![id],
        }
    }

    pub(super) fn optional(&mut self, field: Field) -> TyId {
        if field.optional {
            self.union([field.ty, UNDEFINED])
        } else {
            field.ty
        }
    }

    pub(super) fn await_ty(&mut self, id: TyId) -> TyId {
        match self.get(id) {
            Ty::Promise(inner) => self.await_ty(*inner),
            Ty::Union(ids) => {
                let ids = ids
                    .clone()
                    .into_iter()
                    .map(|id| self.await_ty(id))
                    .collect::<Vec<_>>();
                self.union(ids)
            }
            _ => id,
        }
    }

    pub(super) fn without(&mut self, id: TyId, reject: impl Fn(&Self, TyId) -> bool) -> TyId {
        let ids = self
            .members(id)
            .into_iter()
            .filter(|&member| !reject(self, member))
            .collect::<Vec<_>>();
        self.union(ids)
    }

    pub(super) fn nullish(&self, id: TyId) -> bool {
        matches!(self.get(id), Ty::Null | Ty::Undefined | Ty::Void)
    }

    pub(super) fn assign(&self, source: TyId, target: TyId, fresh: bool) -> Result<(), Mismatch> {
        self.relate(source, target, fresh, &mut HashSet::new())
    }

    pub(super) fn is_assignable(&self, source: TyId, target: TyId) -> bool {
        self.assign(source, target, false).is_ok()
    }

    fn relate(
        &self,
        source: TyId,
        target: TyId,
        fresh: bool,
        active: &mut HashSet<(TyId, TyId)>,
    ) -> Result<(), Mismatch> {
        if source == target
            || matches!(source, NEVER | INVALID | ANY)
            || matches!(target, UNKNOWN | INVALID | ANY)
            || !active.insert((source, target))
        {
            return Ok(());
        }
        let result = self.compare(source, target, fresh, active);
        active.remove(&(source, target));
        result
    }

    fn compare(
        &self,
        source: TyId,
        target: TyId,
        fresh: bool,
        active: &mut HashSet<(TyId, TyId)>,
    ) -> Result<(), Mismatch> {
        let mut check = |a, b| self.relate(a, b, false, active);
        match (self.get(source), self.get(target)) {
            (Ty::Union(ids), _) => ids
                .iter()
                .try_for_each(|&id| self.relate(id, target, fresh, active)),
            (_, Ty::Union(ids)) => {
                let mut mismatch = Mismatch::Type;
                for &id in ids {
                    match self.relate(source, id, fresh, active) {
                        Ok(()) => return Ok(()),
                        Err(error) if error != Mismatch::Type => mismatch = error,
                        Err(_) => {}
                    }
                }
                Err(mismatch)
            }
            (_, Ty::NonNullUnknown) if !self.nullish(source) && source != UNKNOWN => Ok(()),
            (from, Ty::Brand { base, labels }) => {
                let has_labels = matches!(from, Ty::Brand { labels: source_labels, .. } if labels.is_subset(source_labels));
                if !has_labels {
                    return Err(Mismatch::Type);
                }
                check(self.base(source), *base)
            }
            (Ty::Brand { base, .. }, _) => check(*base, target),
            (Ty::NumberLit(_), Ty::Number)
            | (Ty::StringLit(_) | Ty::Template(_), Ty::String)
            | (Ty::BoolLit(_), Ty::Boolean)
            | (Ty::Undefined, Ty::Void) => Ok(()),
            (Ty::StringLit(value), Ty::Template(parts)) if matches_template(value, parts) => Ok(()),
            (Ty::Object(from), Ty::Object(to)) => self.object_assign(from, to, fresh, active),
            (Ty::Array(a, ro), Ty::Array(b, dest)) | (Ty::Set(a, ro), Ty::Set(b, dest)) => {
                if *ro && !*dest {
                    return Err(Mismatch::Readonly);
                }
                check(*a, *b)
            }
            (Ty::Tuple(elements, ro), Ty::Array(b, dest)) => {
                if *ro && !*dest {
                    return Err(Mismatch::Readonly);
                }
                for element in elements {
                    check(element.ty, *b)?;
                    if element.optional {
                        check(UNDEFINED, *b)?;
                    }
                }
                Ok(())
            }
            (Ty::Tuple(from, ro), Ty::Tuple(to, dest)) => {
                if *ro && !*dest {
                    return Err(Mismatch::Readonly);
                }
                if from.len() > to.len() {
                    return Err(Mismatch::Type);
                }
                for (i, dst) in to.iter().enumerate() {
                    if let Some(src) = from.get(i) {
                        if src.optional && !dst.optional {
                            return Err(Mismatch::Type);
                        }
                        check(src.ty, dst.ty)?;
                    } else if !dst.optional {
                        return Err(Mismatch::Type);
                    }
                }
                Ok(())
            }
            (Ty::RegExpMatchArray, Ty::Array(b, _)) => check(STRING, *b),
            (Ty::Map(ak, av, ro), Ty::Map(bk, bv, dest)) => {
                if *ro && !*dest {
                    return Err(Mismatch::Readonly);
                }
                check(*ak, *bk)?;
                check(*av, *bv)
            }
            (Ty::Promise(a), Ty::Promise(b))
            | (Ty::IterableIterator(a), Ty::IterableIterator(b)) => check(*a, *b),
            (_, Ty::Overloads(choices)) => choices
                .iter()
                .try_for_each(|&id| self.relate(source, id, false, active)),
            (Ty::Overloads(choices), _) => choices
                .iter()
                .find_map(|&id| self.relate(id, target, false, active).ok())
                .ok_or(Mismatch::Type),
            (Ty::Func(from), Ty::Func(to)) => {
                for (i, arg) in from.params.iter().enumerate() {
                    if let Some(expected) = to.param(i) {
                        if expected.optional
                            && !arg.optional
                            && !self.is_assignable(UNDEFINED, arg.ty)
                        {
                            return Err(Mismatch::Type);
                        }
                        check(expected.ty, arg.ty)?;
                    } else if !arg.optional {
                        return Err(Mismatch::Type);
                    }
                }
                if to.ret == VOID {
                    Ok(())
                } else {
                    check(from.ret, to.ret)
                }
            }
            (a, b) if a == b => Ok(()),
            _ => Err(Mismatch::Type),
        }
    }

    fn object_assign(
        &self,
        from: &Object,
        to: &Object,
        fresh: bool,
        active: &mut HashSet<(TyId, TyId)>,
    ) -> Result<(), Mismatch> {
        for (name, want) in &to.fields {
            let Some(have) = from.fields.get(name) else {
                if want.optional {
                    continue;
                }
                return Err(Mismatch::Type);
            };
            if have.optional && !want.optional {
                return Err(Mismatch::Type);
            }
            if self.relate(have.ty, want.ty, false, active).is_err() {
                if want.optional
                    && self.is_assignable(UNDEFINED, have.ty)
                    && !self.is_assignable(UNDEFINED, want.ty)
                {
                    return Err(Mismatch::Optional);
                }
                return Err(Mismatch::Type);
            }
        }
        for (name, have) in &from.fields {
            if let Some(rest) = to.rest {
                self.relate(have.ty, rest.ty, false, active)?;
            } else if fresh && !to.fields.contains_key(name) {
                return Err(Mismatch::Excess);
            }
        }
        if let (Some(src), Some(dst)) = (from.rest, to.rest) {
            self.relate(src.ty, dst.ty, false, active)?;
        }
        Ok(())
    }

    pub(super) fn mismatch_property(
        &self,
        source: TyId,
        target: TyId,
        depth: usize,
    ) -> Option<String> {
        if depth == 0 {
            return None;
        }
        match (self.get(self.base(source)), self.get(self.base(target))) {
            (Ty::Object(from), Ty::Object(to)) => to.fields.iter().find_map(|(name, target)| {
                let source = from.fields.get(name)?;
                if self.is_assignable(source.ty, target.ty) {
                    return None;
                }
                let nested = self.mismatch_property(source.ty, target.ty, depth - 1);
                Some(nested.map_or_else(|| name.clone(), |nested| format!("{name}.{nested}")))
            }),
            (Ty::Tuple(from, _), Ty::Tuple(to, _)) => {
                from.iter().zip(to).find_map(|(source, target)| {
                    if self.is_assignable(source.ty, target.ty) {
                        None
                    } else {
                        self.mismatch_property(source.ty, target.ty, depth - 1)
                    }
                })
            }
            _ => None,
        }
    }

    pub(super) fn overlap(&self, a: TyId, b: TyId) -> bool {
        self.overlaps(a, b, &mut HashSet::new())
    }

    fn overlaps(&self, a: TyId, b: TyId, active: &mut HashSet<(TyId, TyId)>) -> bool {
        let a = self.base(a);
        let b = self.base(b);
        if a == NEVER || b == NEVER || self.is_assignable(a, b) || self.is_assignable(b, a) {
            return true;
        }
        if !active.insert((a, b)) {
            return true;
        }
        let result = match (self.get(self.base(a)), self.get(self.base(b))) {
            (Ty::Union(ids), _) => ids.iter().any(|&id| self.overlaps(id, b, active)),
            (_, Ty::Union(ids)) => ids.iter().any(|&id| self.overlaps(a, id, active)),
            (Ty::Object(from), Ty::Object(to)) => from.fields.iter().all(|(name, field)| {
                to.fields.get(name).is_none_or(|other| {
                    (field.optional && other.optional) || self.overlaps(field.ty, other.ty, active)
                })
            }),
            (Ty::Array(..) | Ty::Tuple(..), Ty::Array(..) | Ty::Tuple(..)) => true,
            _ => false,
        };
        active.remove(&(a, b));
        result
    }
}

fn matches_template(value: &str, parts: &[String]) -> bool {
    let Some((head, rest)) = parts.split_first() else {
        return false;
    };
    let Some(mut value) = value.strip_prefix(head) else {
        return false;
    };
    let Some((tail, middle)) = rest.split_last() else {
        return value.is_empty();
    };
    for part in middle {
        let Some(index) = value.find(part) else {
            return false;
        };
        value = &value[index + part.len()..];
    }
    value.ends_with(tail)
}
