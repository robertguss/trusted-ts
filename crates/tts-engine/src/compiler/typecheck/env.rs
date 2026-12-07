use std::collections::{BTreeSet, HashMap};

use oxc_ast::ast::*;
use oxc_span::{GetSpan, Span};
use oxc_syntax::operator::UnaryOperator;

use crate::compiler::bundle::{Module, display_path_from};
use crate::compiler::diag::{line_col, top_interface, top_type_alias};

use super::ty::*;

pub(in crate::compiler) struct Diagnostic {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub code: u16,
    pub message: String,
}

#[derive(Clone, Copy)]
pub(super) struct Binding {
    pub declared: TyId,
    pub mutable: bool,
    pub id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct PathKey {
    pub root: u32,
    pub fields: Vec<PathField>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) enum PathField {
    Named(String),
    Index(u32),
}

impl PathKey {
    pub(super) fn invalidated_by(&self, write: &Self) -> bool {
        if write.fields.is_empty() && self.fields.contains(&PathField::Index(write.root)) {
            return true;
        }
        self.root == write.root
            && self.fields.len() >= write.fields.len()
            && self.fields.iter().zip(&write.fields).all(
                |(a, b)| !matches!((a,b), (PathField::Named(x), PathField::Named(y)) if x != y),
            )
    }
}

pub(super) type FlowEnv = HashMap<PathKey, TyId>;
type Substitution<'a> = HashMap<&'a str, TyId>;
type Symbol<'a> = (usize, &'a str);
type FunctionCheck<'a> = fn(&mut Checker<'a>, &Function<'a>, &FunctionBody<'a>) -> TyId;
type BlockCheck<'a> = fn(&mut Checker<'a>, &FunctionBody<'a>, Option<TyId>, bool) -> TyId;
type Assign<'a> = fn(&mut Checker<'a>, &AssignmentExpression<'a>) -> TyId;
type Update<'a> = fn(&mut Checker<'a>, &UpdateExpression<'a>) -> TyId;
type BindPattern<'a> = fn(&mut Checker<'a>, &BindingPattern<'a>, TyId, bool, TyId);

#[derive(Clone, Copy)]
enum Definition<'a> {
    Alias(&'a TSTypeAliasDeclaration<'a>),
    Interface(&'a TSInterfaceDeclaration<'a>),
}

impl<'a> Definition<'a> {
    fn params(self) -> Option<&'a TSTypeParameterDeclaration<'a>> {
        match self {
            Self::Alias(node) => node.type_parameters.as_deref(),
            Self::Interface(node) => node.type_parameters.as_deref(),
        }
    }
}

pub(super) struct ExceptionPath(Option<FlowEnv>);

pub(super) struct BranchEffects {
    exceptions: Option<FlowEnv>,
    finally_writes: Option<Vec<Option<PathKey>>>,
}

pub(super) struct Checker<'a> {
    pub types: Types,
    pub modules: &'a [Module<'a>],
    pub module: usize,
    pub diagnostics: Vec<Diagnostic>,
    pub flow: FlowEnv,
    finally_writes: Option<Vec<Option<PathKey>>>,
    exceptions: Option<FlowEnv>,
    writes: Option<Vec<(PathKey, TyId)>>,
    pub observed: HashMap<(u32, u32), TyId>,
    pub assign: Assign<'a>,
    pub update: Update<'a>,
    pub block: BlockCheck<'a>,
    function: FunctionCheck<'a>,
    pub bind_pattern: BindPattern<'a>,
    deferred: HashMap<u32, (&'a str, &'a Function<'a>)>,
    inferred_diagnostics: Vec<Diagnostic>,
    infer_depth: usize,
    globals: Vec<HashMap<&'a str, Binding>>,
    scopes: Vec<HashMap<String, Binding>>,
    next_id: u32,
    definitions: HashMap<Symbol<'a>, Definition<'a>>,
    imported_types: HashMap<Symbol<'a>, Symbol<'a>>,
    instances: HashMap<(Symbol<'a>, Vec<TyId>), (TyId, usize)>,
    instance_depth: usize,
}

impl<'a> Checker<'a> {
    pub(super) fn new(
        modules: &'a [Module<'a>],
        block: BlockCheck<'a>,
        function: FunctionCheck<'a>,
        bind_pattern: BindPattern<'a>,
        assign: Assign<'a>,
        update: Update<'a>,
    ) -> Self {
        let mut checker = Self {
            modules,
            block,
            function,
            bind_pattern,
            assign,
            update,
            types: Types::default(),
            module: 0,
            diagnostics: Vec::new(),
            flow: HashMap::new(),
            observed: HashMap::new(),
            finally_writes: None,
            exceptions: None,
            writes: None,
            deferred: HashMap::new(),
            inferred_diagnostics: Vec::new(),
            infer_depth: 0,
            globals: vec![HashMap::new(); modules.len()],
            scopes: Vec::new(),
            next_id: 0,
            definitions: HashMap::new(),
            imported_types: HashMap::new(),
            instances: HashMap::new(),
            instance_depth: 0,
        };
        let mut exports = BTreeSet::new();
        for (index, module) in modules.iter().enumerate() {
            for stmt in &module.program.body {
                let definition = if let Some((alias, exported)) = top_type_alias(stmt) {
                    Some((alias.id.name.as_str(), Definition::Alias(alias), exported))
                } else {
                    top_interface(stmt).map(|(node, exported)| {
                        (node.id.name.as_str(), Definition::Interface(node), exported)
                    })
                };
                if let Some((name, definition, exported)) = definition {
                    checker.definitions.insert((index, name), definition);
                    if exported {
                        exports.insert((index, name));
                    }
                }
            }
        }
        for (index, module) in modules.iter().enumerate() {
            for import in &module.imports {
                let exported = (import.target_module, import.imported);
                if exports.contains(&exported) {
                    checker
                        .imported_types
                        .insert((index, import.local), exported);
                }
            }
        }
        checker
    }

    pub(super) fn flow_snapshot(&self) -> FlowEnv {
        self.flow.clone()
    }

    pub(super) fn restore_flow(&mut self, flow: FlowEnv) {
        self.flow = flow;
    }

    pub(super) fn replace_flow(&mut self, flow: FlowEnv) -> FlowEnv {
        std::mem::replace(&mut self.flow, flow)
    }

    pub(super) fn into_diagnostics(mut self) -> Vec<Diagnostic> {
        self.diagnostics.append(&mut self.inferred_diagnostics);
        self.diagnostics
    }

    pub(super) fn is_collecting_writes(&self) -> bool {
        self.writes.is_some()
    }

    pub(super) fn pause_branch_effects(&mut self) -> BranchEffects {
        BranchEffects {
            exceptions: self.exceptions.take(),
            finally_writes: self.finally_writes.take(),
        }
    }

    pub(super) fn resume_branch_effects(&mut self, effects: BranchEffects) {
        self.exceptions = effects.exceptions;
        self.finally_writes = effects.finally_writes;
    }

    pub(super) fn write_checkpoint(&self) -> Option<usize> {
        self.writes.as_ref().map(Vec::len)
    }

    pub(super) fn rewind_writes(&mut self, checkpoint: Option<usize>) {
        if let (Some(writes), Some(count)) = (&mut self.writes, checkpoint) {
            writes.truncate(count);
        }
    }

    pub(super) fn watch_exceptions(&mut self, flow: FlowEnv) -> ExceptionPath {
        ExceptionPath(self.exceptions.replace(flow))
    }

    pub(super) fn collected_exceptions(&mut self) -> FlowEnv {
        self.exceptions.take().unwrap_or_default()
    }

    pub(super) fn resume_exceptions(&mut self, path: ExceptionPath) {
        self.exceptions = path.0;
    }

    pub(super) fn start_finally(&mut self) -> Option<Vec<Option<PathKey>>> {
        self.finally_writes.replace(Vec::new())
    }

    pub(super) fn finish_finally(
        &mut self,
        outer: Option<Vec<Option<PathKey>>>,
    ) -> Vec<Option<PathKey>> {
        let changes = self.finally_writes.take().unwrap_or_default();
        self.finally_writes = outer;
        if let Some(outer) = &mut self.finally_writes {
            outer.extend_from_slice(&changes);
        }
        changes
    }

    pub(super) fn merge(&mut self, mut a: FlowEnv, b: &FlowEnv) -> FlowEnv {
        a.retain(|key, ty| {
            if let Some(other) = b.get(key) {
                *ty = self.types.union([*ty, *other]);
                true
            } else {
                false
            }
        });
        a
    }

    pub(super) fn write_path(&mut self, path: Option<PathKey>, ty: TyId) {
        if let Some(changes) = &mut self.finally_writes {
            changes.push(path.clone());
        }
        if let Some(path) = path {
            if let Some(writes) = &mut self.writes {
                writes.push((path.clone(), ty));
            }
            self.flow.retain(|key, _| !key.invalidated_by(&path));
            self.set_value(path, ty);
        } else {
            self.flow.retain(|key, _| key.fields.is_empty());
        }
        if let Some(before) = self.exceptions.take() {
            let now = self.flow_snapshot();
            self.exceptions = Some(self.merge(before, &now));
        }
    }

    pub(super) fn start_loop_pass(&mut self) -> (FlowEnv, usize) {
        self.writes = Some(Vec::new());
        (self.flow_snapshot(), self.diagnostics.len())
    }

    pub(super) fn finish_loop_pass(&mut self, (flow, diagnostics): (FlowEnv, usize)) {
        self.flow = flow;
        self.diagnostics.truncate(diagnostics);
        if let Some(writes) = self.writes.take() {
            self.widen_flow(&writes);
        }
    }

    pub(super) fn enter_module(&mut self, index: usize) {
        self.module = index;
        self.observed.clear();
    }

    pub(super) fn module_index(&self) -> usize {
        self.module
    }

    pub(super) fn reset_flow(&mut self) {
        self.flow.clear();
    }

    pub(super) fn take_flow(&mut self) -> FlowEnv {
        std::mem::take(&mut self.flow)
    }

    fn widen_flow(&mut self, writes: &[(PathKey, TyId)]) {
        let types = &mut self.types;
        self.flow.retain(|key, current| {
            for (write, value) in writes {
                if write == key {
                    *current = types.union([*current, *value]);
                } else if key.invalidated_by(write) || write.invalidated_by(key) {
                    return false;
                }
            }
            true
        });
    }

    pub(super) fn types(&mut self) -> &mut Types {
        &mut self.types
    }

    pub(super) fn error(&mut self, at: Span, code: u16, message: impl Into<String>) {
        let file = &self.modules[self.module];
        let (line, col) = line_col(file.source, at.start);
        self.diagnostics.push(Diagnostic {
            file: display_path_from(std::path::Path::new(&file.shown), None).replace('\\', "/"),
            line,
            col,
            code,
            message: message.into(),
        });
    }

    pub(super) fn expect(&mut self, actual: TyId, expected: TyId, at: Span, fresh: bool) {
        let Err(mismatch) = self.types.assign(actual, expected, fresh) else {
            return;
        };
        let (code, message) = match mismatch {
            Mismatch::Type => (2322, "Type is not assignable to the expected type."),
            Mismatch::Readonly => (
                4104,
                "The source type is readonly and cannot be assigned to a mutable type.",
            ),
            Mismatch::Optional => (
                2375,
                "Type is not assignable with exactOptionalPropertyTypes.",
            ),
            Mismatch::Excess => (2353, "Object literal may only specify known properties."),
        };
        if let Some(path) = self.types.mismatch_property(actual, expected, 16) {
            self.error(
                at,
                code,
                format!("{message}\n  The types of '{path}' are incompatible."),
            );
        } else {
            self.error(at, code, message);
        }
    }

    pub(super) fn push_scope(&mut self) {
        self.scopes.push(HashMap::new());
    }

    pub(super) fn pop_scope(&mut self) {
        if let Some(scope) = self.scopes.pop() {
            let ids = scope
                .values()
                .map(|binding| binding.id)
                .collect::<BTreeSet<_>>();
            self.flow.retain(|key, _| !ids.contains(&key.root));
        }
    }

    pub(super) fn fresh_binding(&mut self, declared: TyId, mutable: bool) -> Binding {
        self.next_id += 1;
        Binding {
            id: self.next_id,
            declared,
            mutable,
        }
    }

    pub(super) fn global(&mut self, module: usize, name: &'a str, ty: TyId) {
        let binding = self.fresh_binding(ty, false);
        self.globals[module].insert(name, binding);
    }

    pub(super) fn has_imported_type(&self, name: &str) -> bool {
        self.imported_types.contains_key(&(self.module, name))
    }

    pub(super) fn global_ty(&self, module: usize, name: &str) -> Option<TyId> {
        self.globals[module]
            .get(name)
            .map(|binding| binding.declared)
    }

    pub(super) fn define(&mut self, name: &str, declared: TyId, mutable: bool, current: TyId) {
        let binding = self.fresh_binding(declared, mutable);
        if let Some(scope) = self.scopes.last_mut() {
            scope.insert(name.to_owned(), binding);
        }
        self.set_value(
            PathKey {
                root: binding.id,
                fields: Vec::new(),
            },
            current,
        );
    }

    pub(super) fn lookup(&self, name: &str) -> Option<Binding> {
        self.scopes
            .iter()
            .rev()
            .find_map(|scope| scope.get(name))
            .or_else(|| self.globals[self.module].get(name))
            .copied()
    }

    pub(super) fn defer_function(&mut self, name: &'a str, f: &'a Function<'a>) {
        self.deferred
            .insert(self.globals[self.module][name].id, (name, f));
    }

    pub(super) fn infer_global(&mut self, name: &str) {
        let binding = self.globals[self.module][name];
        self.value(binding);
    }

    pub(super) fn value(&mut self, binding: Binding) -> TyId {
        if let Some((name, f)) = self.deferred.remove(&binding.id) {
            if self.infer_depth >= 64 {
                self.error(
                    f.span,
                    2589,
                    "Return inference is excessively deep; annotate a helper.",
                );
                return binding.declared;
            }
            // Infer in declaration scope, not in a caller's narrowed or speculative environment.
            let scopes = std::mem::take(&mut self.scopes);
            let flow = self.take_flow();
            let observed = std::mem::take(&mut self.observed);
            let writes = self.writes.take();
            let exceptions = self.exceptions.take();
            let finally_writes = self.finally_writes.take();
            let diagnostics = std::mem::take(&mut self.diagnostics);
            self.infer_depth += 1;
            let ty = (self.function)(self, f, f.body.as_ref().unwrap());
            self.infer_depth -= 1;
            self.inferred_diagnostics.append(&mut self.diagnostics);
            self.diagnostics = diagnostics;
            self.scopes = scopes;
            self.flow = flow;
            self.observed = observed;
            self.writes = writes;
            self.exceptions = exceptions;
            self.finally_writes = finally_writes;
            self.global(self.module, name, ty);
            return ty;
        }
        self.flow
            .get(&PathKey {
                root: binding.id,
                fields: Vec::new(),
            })
            .copied()
            .unwrap_or(binding.declared)
    }

    pub(super) fn set_value(&mut self, key: PathKey, ty: TyId) {
        self.flow
            .retain(|path, _| path.root != key.root || !path.fields.starts_with(&key.fields));
        self.flow.insert(key, ty);
    }

    pub(super) fn path(&self, expr: &Expression<'a>) -> Option<PathKey> {
        let expr = expr.without_parentheses();
        if let Expression::Identifier(id) = expr {
            let binding = self.lookup(id.name.as_str())?;
            return Some(PathKey {
                root: binding.id,
                fields: Vec::new(),
            });
        }
        self.member_path(Self::flow_member(expr)?)
    }

    pub(super) fn flow_member<'b>(expr: &'b Expression<'a>) -> Option<&'b MemberExpression<'a>> {
        match expr.without_parentheses() {
            Expression::ChainExpression(chain) => chain.expression.as_member_expression(),
            member => member.as_member_expression(),
        }
    }

    pub(super) fn member_path(&self, member: &MemberExpression<'a>) -> Option<PathKey> {
        let mut key = self.path(member.object())?;
        let field = if let Some(name) = member.static_property_name() {
            PathField::Named(name.as_str()?.to_owned())
        } else if let MemberExpression::ComputedMemberExpression(node) = member {
            match node.expression.without_parentheses() {
                Expression::NumericLiteral(n) => PathField::Named(n.value.to_string()),
                Expression::Identifier(id) => PathField::Index(self.lookup(id.name.as_str())?.id),
                _ => return None,
            }
        } else {
            return None;
        };
        key.fields.push(field);
        Some(key)
    }

    pub(super) fn annotation(&mut self, ann: &TSTypeAnnotation<'a>) -> TyId {
        self.resolve(self.module, &ann.type_annotation, &HashMap::new(), 0)
    }

    pub(super) fn annotation_type(&mut self, ty: &TSType<'a>) -> TyId {
        self.resolve(self.module, ty, &HashMap::new(), 0)
    }

    pub(super) fn type_args(
        &mut self,
        args: Option<&TSTypeParameterInstantiation<'a>>,
    ) -> Vec<TyId> {
        args.into_iter()
            .flat_map(|args| &args.params)
            .map(|ty| self.annotation_type(ty))
            .collect()
    }

    pub(super) fn declared_types(&mut self, module: usize) {
        let definitions = self
            .definitions
            .iter()
            .filter(|&(&(index, _), def)| index == module && def.params().is_none())
            .map(|(&(_, name), &def)| (name, def))
            .collect::<Vec<_>>();
        for (name, def) in definitions {
            let span = match def {
                Definition::Alias(node) => node.span,
                Definition::Interface(node) => node.span,
            };
            self.named(module, name, Vec::new(), span, 0);
        }
    }

    fn resolve(
        &mut self,
        module: usize,
        ty: &TSType<'a>,
        subst: &Substitution<'a>,
        guarded: usize,
    ) -> TyId {
        match ty {
            TSType::TSNumberKeyword(_) => NUMBER,
            TSType::TSStringKeyword(_) => STRING,
            TSType::TSBooleanKeyword(_) => BOOLEAN,
            TSType::TSNullKeyword(_) => NULL,
            TSType::TSUndefinedKeyword(_) => UNDEFINED,
            TSType::TSVoidKeyword(_) => VOID,
            TSType::TSUnknownKeyword(_) => UNKNOWN,
            TSType::TSNeverKeyword(_) => NEVER,
            TSType::TSObjectKeyword(_) => self.types.add(Ty::Object(Object::default())),
            TSType::TSAnyKeyword(_) => {
                self.error(
                    ty.span(),
                    7005,
                    "Explicit any is outside the strict subset.",
                );
                INVALID
            }
            TSType::TSParenthesizedType(node) => {
                self.resolve(module, &node.type_annotation, subst, guarded)
            }
            TSType::TSLiteralType(node) => self.literal_type(&node.literal),
            TSType::TSTemplateLiteralType(node) => self.types.add(Ty::Template(
                node.quasis
                    .iter()
                    .map(|part| part.value.raw.to_string())
                    .collect(),
            )),
            TSType::TSTypeReference(node) => self.reference(
                module,
                &node.type_name,
                node.type_arguments.as_deref(),
                subst,
                guarded,
            ),
            TSType::TSArrayType(node) => {
                let element = self.resolve(module, &node.element_type, subst, guarded + 1);
                self.types.add(Ty::Array(element, false))
            }
            TSType::TSTupleType(node) => {
                let fields = node
                    .element_types
                    .iter()
                    .map(|item| {
                        let (ty, optional) = match item {
                            TSTupleElement::TSOptionalType(item) => (&item.type_annotation, true),
                            TSTupleElement::TSNamedTupleMember(item) => {
                                (item.element_type.to_ts_type(), item.optional)
                            }
                            TSTupleElement::TSRestType(_) => return Field::required(INVALID),
                            plain => (plain.to_ts_type(), false),
                        };
                        Field {
                            ty: self.resolve(module, ty, subst, guarded + 1),
                            optional,
                            readonly: false,
                        }
                    })
                    .collect();
                self.types.add(Ty::Tuple(fields, false))
            }
            TSType::TSTypeOperatorType(node)
                if node.operator == TSTypeOperatorOperator::Readonly =>
            {
                let target = self.resolve(module, &node.type_annotation, subst, guarded);
                match self.types.get(target) {
                    Ty::Array(elem, _) => self.types.add(Ty::Array(*elem, true)),
                    Ty::Tuple(elems, _) => self.types.add(Ty::Tuple(elems.clone(), true)),
                    _ => target,
                }
            }
            TSType::TSUnionType(node) => {
                let types = node
                    .types
                    .iter()
                    .map(|ty| self.resolve(module, ty, subst, guarded))
                    .collect::<Vec<_>>();
                self.types.union(types)
            }
            TSType::TSIntersectionType(node) => {
                self.intersection(module, &node.types, subst, guarded)
            }
            TSType::TSTypeLiteral(node) => {
                let object = self.object(module, &node.members, subst, guarded + 1);
                self.types.add(Ty::Object(object))
            }
            TSType::TSFunctionType(node) => {
                let sig = self.signature(
                    module,
                    &node.params,
                    Some(&node.return_type),
                    subst,
                    guarded + 1,
                );
                self.types.add(Ty::Func(sig))
            }
            _ => {
                self.error(ty.span(), 2304, "Unsupported type in the strict subset.");
                INVALID
            }
        }
    }

    fn literal_type(&mut self, literal: &TSLiteral<'_>) -> TyId {
        let ty = match literal {
            TSLiteral::StringLiteral(node) => {
                Ty::StringLit(node.value.as_str().unwrap_or_default().to_owned())
            }
            TSLiteral::NumericLiteral(node) => Ty::NumberLit(node.value),
            TSLiteral::BooleanLiteral(node) => Ty::BoolLit(node.value),
            TSLiteral::TemplateLiteral(node) => Ty::Template(
                node.quasis
                    .iter()
                    .map(|part| part.value.raw.to_string())
                    .collect(),
            ),
            TSLiteral::UnaryExpression(node) if node.operator == UnaryOperator::UnaryNegation => {
                if let Expression::NumericLiteral(value) = &node.argument {
                    Ty::NumberLit(-value.value)
                } else {
                    return INVALID;
                }
            }
            _ => return INVALID,
        };
        self.types.add(ty)
    }

    fn reference(
        &mut self,
        module: usize,
        name: &TSTypeName<'a>,
        args: Option<&TSTypeParameterInstantiation<'a>>,
        subst: &Substitution<'a>,
        guarded: usize,
    ) -> TyId {
        let TSTypeName::IdentifierReference(id) = name else {
            return INVALID;
        };
        let name = id.name.as_str();
        if args.is_none()
            && let Some(&ty) = subst.get(name)
        {
            return ty;
        }
        let next = guarded
            + usize::from(matches!(
                name,
                "Array"
                    | "ReadonlyArray"
                    | "Map"
                    | "ReadonlyMap"
                    | "Set"
                    | "ReadonlySet"
                    | "Record"
            ));
        let args = args
            .into_iter()
            .flat_map(|args| &args.params)
            .map(|ty| self.resolve(module, ty, subst, next))
            .collect::<Vec<_>>();
        self.named(module, name, args, id.span, guarded)
    }

    fn named(
        &mut self,
        module: usize,
        name: &'a str,
        args: Vec<TyId>,
        span: Span,
        guarded: usize,
    ) -> TyId {
        let builtin = match (name, args.as_slice()) {
            ("Array" | "ReadonlyArray", [elem]) => Some(Ty::Array(*elem, name == "ReadonlyArray")),
            ("Map" | "ReadonlyMap", [key, value]) => {
                Some(Ty::Map(*key, *value, name == "ReadonlyMap"))
            }
            ("Set" | "ReadonlySet", [elem]) => Some(Ty::Set(*elem, name == "ReadonlySet")),
            ("Promise", [elem]) => Some(Ty::Promise(*elem)),
            ("IterableIterator" | "Iterable", [elem]) => Some(Ty::IterableIterator(*elem)),
            ("Record", [STRING, elem]) => Some(Ty::Object(Object {
                fields: Default::default(),
                rest: Some(Field::required(*elem)),
            })),
            ("RegExp", []) => return REGEXP,
            ("RegExpMatchArray", []) => return MATCH_ARRAY,
            (
                "Error" | "TypeError" | "RangeError" | "ReferenceError" | "SyntaxError"
                | "URIError" | "EvalError",
                [],
            ) => return ERROR,
            ("object", []) => Some(Ty::Object(Object::default())),
            _ => None,
        };
        if let Some(ty) = builtin {
            return self.types.add(ty);
        }
        let symbol = self
            .imported_types
            .get(&(module, name))
            .copied()
            .unwrap_or((module, name));
        let Some(&definition) = self.definitions.get(&symbol) else {
            self.error(span, 2304, format!("Cannot find type '{name}'."));
            return INVALID;
        };
        let key = (symbol, args);
        if let Some(&(id, depth)) = self.instances.get(&key) {
            if depth != usize::MAX && guarded <= depth {
                self.error(
                    span,
                    2456,
                    format!("Type alias '{name}' circularly references itself."),
                );
                return INVALID;
            }
            return id;
        }
        let params = definition.params().map_or(&[][..], |p| p.params.as_slice());
        if key.1.len() != params.len() {
            self.error(
                span,
                2314,
                format!("Type '{name}' requires {} type argument(s).", params.len()),
            );
            return INVALID;
        }
        if self.instance_depth >= 64 {
            self.error(span, 2589, "Type instantiation is excessively deep.");
            return INVALID;
        }
        let subst = params
            .iter()
            .zip(&key.1)
            .map(|(param, &arg)| (param.name.name.as_str(), arg))
            .collect();
        let id = self.types.add(Ty::Invalid);
        self.instances.insert(key.clone(), (id, guarded));
        self.instance_depth += 1;
        let mut canonical = id;
        let ty = match definition {
            Definition::Alias(node) => {
                canonical = self.resolve(symbol.0, &node.type_annotation, &subst, guarded);
                self.types.get(canonical).clone()
            }
            Definition::Interface(node) => {
                let mut object = Object::default();
                for parent in &node.extends {
                    let ty = self.reference(
                        symbol.0,
                        &parent.type_name,
                        parent.type_arguments.as_deref(),
                        &subst,
                        guarded,
                    );
                    if let Ty::Object(parent) = self.types.get(ty) {
                        object.fields.extend(parent.fields.clone());
                        object.rest = parent.rest.or(object.rest);
                    }
                }
                let own = self.object(symbol.0, &node.body.body, &subst, guarded + 1);
                for (name, field) in own.fields {
                    if let Some(base) = object.fields.get(&name)
                        && ((field.optional && !base.optional)
                            || !self.types.is_assignable(field.ty, base.ty))
                    {
                        self.error(
                            node.span,
                            2430,
                            "Interface incorrectly extends its base interface.",
                        );
                    }
                    object.fields.insert(name, field);
                }
                object.rest = own.rest.or(object.rest);
                Ty::Object(object)
            }
        };
        self.types.set(id, ty);
        self.instances.insert(key, (canonical, usize::MAX));
        self.instance_depth -= 1;
        canonical
    }

    fn intersection(
        &mut self,
        module: usize,
        types: &[TSType<'a>],
        subst: &Substitution<'a>,
        guarded: usize,
    ) -> TyId {
        let mut labels = BTreeSet::new();
        let mut base = None;
        for node in types {
            let ty = self.resolve(module, node, subst, guarded);
            match self.types.get(ty) {
                Ty::Object(object) if object.fields.len() == 1 && object.rest.is_none() => {
                    if let Some(field) = object.fields.get("__label")
                        && field.optional
                        && field.readonly
                        && let Ty::StringLit(tag) = self.types.get(field.ty)
                    {
                        labels.insert(tag.clone());
                        continue;
                    }
                }
                Ty::Brand {
                    base: inner,
                    labels: tags,
                } => {
                    labels.extend(tags.iter().cloned());
                    base = Some(*inner);
                    continue;
                }
                _ => {}
            }
            base = Some(ty);
        }
        let base = base.unwrap_or(UNKNOWN);
        if labels.is_empty() {
            base
        } else {
            self.types.add(Ty::Brand { base, labels })
        }
    }

    fn object(
        &mut self,
        module: usize,
        members: &[TSSignature<'a>],
        subst: &Substitution<'a>,
        guarded: usize,
    ) -> Object {
        let mut object = Object::default();
        for member in members {
            let (key, field) = match member {
                TSSignature::TSPropertySignature(node) => (
                    &node.key,
                    Field {
                        ty: node.type_annotation.as_ref().map_or(UNKNOWN, |ann| {
                            self.resolve(module, &ann.type_annotation, subst, guarded)
                        }),
                        optional: node.optional,
                        readonly: node.readonly,
                    },
                ),
                TSSignature::TSMethodSignature(node) => {
                    let sig = self.signature(
                        module,
                        &node.params,
                        node.return_type.as_deref(),
                        subst,
                        guarded,
                    );
                    (
                        &node.key,
                        Field {
                            ty: self.types.add(Ty::Func(sig)),
                            optional: node.optional,
                            readonly: false,
                        },
                    )
                }
                TSSignature::TSIndexSignature(node) => {
                    object.rest = Some(Field {
                        ty: self.resolve(
                            module,
                            &node.type_annotation.type_annotation,
                            subst,
                            guarded,
                        ),
                        optional: false,
                        readonly: node.readonly,
                    });
                    continue;
                }
                _ => continue,
            };
            if let Some(name) = key.static_name().and_then(|name| name.into_cow_str()) {
                let mut field = field;
                if matches!(member, TSSignature::TSMethodSignature(_))
                    && let Some(previous) = object.fields.get(name.as_ref())
                {
                    let mut overloads = match self.types.get(previous.ty) {
                        Ty::Overloads(choices) => choices.clone(),
                        _ => vec![previous.ty],
                    };
                    overloads.push(field.ty);
                    field.ty = self.types.add(Ty::Overloads(overloads));
                }
                object.fields.insert(name.into_owned(), field);
            }
        }
        object
    }

    pub(super) fn signature(
        &mut self,
        module: usize,
        params: &FormalParameters<'a>,
        ret: Option<&TSTypeAnnotation<'a>>,
        subst: &Substitution<'a>,
        guarded: usize,
    ) -> FuncSig {
        let params = params
            .items
            .iter()
            .map(|param| Field {
                ty: param.type_annotation.as_ref().map_or(UNKNOWN, |ann| {
                    self.resolve(module, &ann.type_annotation, subst, guarded)
                }),
                optional: param.optional || param.initializer.is_some(),
                readonly: false,
            })
            .collect();
        let ret = ret.map_or(UNKNOWN, |ann| {
            self.resolve(module, &ann.type_annotation, subst, guarded)
        });
        FuncSig {
            params,
            ret,
            rest: None,
        }
    }
}
