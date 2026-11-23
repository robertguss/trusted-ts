//! Static type-shape and capability-crossing taint extraction for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    AssignmentTarget, BindingPattern, Declaration, Expression, ForStatementLeft, Function,
    ObjectPropertyKind, PropertyKey, Statement, TSLiteral, TSSignature, TSTupleElement, TSType,
    TSTypeName,
};
use oxc_syntax::operator::UnaryOperator;
use tts_kernel::message::Literal;
use tts_kernel::names::Names;

use super::allow;
use super::bundle::{Module, line_col};
use super::message::{AliasEntry, verify_brand_rhs};

#[derive(Clone, Debug)]
pub struct ShapeField {
    pub name: String,
    pub key: u32,
    pub optional: bool,
    pub ty: u32,
}

#[derive(Clone, Debug)]
pub enum ShapeKind {
    Any,
    Number,
    String,
    Boolean,
    Null,
    Undefined,
    Literal(Literal),
    Array(u32),
    Tuple(Vec<u32>),
    Object(Vec<ShapeField>),
    Map(u32),
    Union(Vec<u32>),
}

#[derive(Clone, Debug)]
pub struct ShapeNode {
    pub kind: ShapeKind,
    pub labels: BTreeSet<String>,
}

#[derive(Clone, Debug)]
pub struct ShapeSchema {
    pub root: u32,
    pub nodes: Vec<ShapeNode>,
}

impl Default for ShapeSchema {
    fn default() -> Self {
        ShapeSchema {
            root: 0,
            nodes: vec![ShapeNode {
                kind: ShapeKind::Any,
                labels: BTreeSet::new(),
            }],
        }
    }
}

impl ShapeSchema {
    pub fn reachable_labels(&self, id: u32, seen: &mut HashSet<u32>, out: &mut BTreeSet<String>) {
        if !seen.insert(id) {
            return;
        }
        let Some(node) = self.nodes.get(id as usize) else {
            return;
        };
        out.extend(node.labels.iter().cloned());
        match &node.kind {
            ShapeKind::Array(e) | ShapeKind::Map(e) => self.reachable_labels(*e, seen, out),
            ShapeKind::Tuple(items) | ShapeKind::Union(items) => {
                for &item in items {
                    self.reachable_labels(item, seen, out);
                }
            }
            ShapeKind::Object(fields) => {
                for f in fields {
                    self.reachable_labels(f.ty, seen, out);
                }
            }
            _ => {}
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaintVal {
    pub direct: BTreeSet<String>,
    pub fields: BTreeMap<String, TaintVal>,
    pub elem: Option<Box<TaintVal>>,
}

impl TaintVal {
    pub fn from_labels(labels: BTreeSet<String>) -> Self {
        TaintVal {
            direct: labels,
            fields: BTreeMap::new(),
            elem: None,
        }
    }

    pub fn join(&mut self, other: &TaintVal) {
        self.direct.extend(other.direct.iter().cloned());
        for (k, v) in &other.fields {
            self.fields.entry(k.clone()).or_default().join(v);
        }
        if let Some(other_elem) = &other.elem {
            match &mut self.elem {
                Some(cur) => cur.join(other_elem),
                None => self.elem = Some(other_elem.clone()),
            }
        }
    }

    pub fn joined(mut self, other: &TaintVal) -> Self {
        self.join(other);
        self
    }

    pub fn all_labels(&self) -> BTreeSet<String> {
        let mut out = self.direct.clone();
        for v in self.fields.values() {
            out.extend(v.all_labels());
        }
        if let Some(e) = &self.elem {
            out.extend(e.all_labels());
        }
        out
    }

    pub fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        let direct = self
            .direct
            .iter()
            .filter(|l| !stripped.contains(*l))
            .cloned()
            .collect();
        let fields = self
            .fields
            .iter()
            .map(|(k, v)| (k.clone(), v.strip_labels(stripped)))
            .collect();
        let elem = self
            .elem
            .as_ref()
            .map(|e| Box::new(e.strip_labels(stripped)));
        TaintVal {
            direct,
            fields,
            elem,
        }
    }

    pub fn get_field(&self, name: &str) -> TaintVal {
        let mut out = TaintVal::from_labels(self.direct.clone());
        if let Some(f) = self.fields.get(name) {
            out.join(f);
        }
        if let Some(e) = &self.elem {
            out.join(e);
        }
        out
    }

    pub fn get_elem(&self) -> TaintVal {
        let mut out = TaintVal::from_labels(self.direct.clone());
        if let Some(e) = &self.elem {
            out.join(e);
        }
        for f in self.fields.values() {
            out.join(f);
        }
        out
    }
}

#[derive(Clone, Debug)]
pub struct SanitizerInfo {
    pub function: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub stripped_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct SanitizerCallSite {
    pub function: String,
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub stripped_labels: Vec<String>,
}

#[derive(Clone, Debug)]
pub enum CrossingEffect {
    StandaloneReply(TaintVal),
    HostReply {
        is_stop: bool,
        taint: TaintVal,
    },
    HostAsk {
        box_name: Option<String>,
        taint: TaintVal,
    },
    HostHttp {
        origin_name: Option<String>,
        taint: TaintVal,
    },
    HostPeer {
        to_name: Option<String>,
        taint: TaintVal,
    },
    HostTimer,
}

#[derive(Clone, Debug)]
pub struct HandleReturnSite {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub next_state_taint: TaintVal,
    pub effect: CrossingEffect,
}

#[derive(Clone, Debug)]
pub struct ProgramMeta {
    pub module_sources: Vec<(String, Vec<u8>)>,
    pub state_schema: ShapeSchema,
    pub msg_schema: ShapeSchema,
    pub declared_labels: BTreeSet<String>,
    pub sanitizers: Vec<SanitizerInfo>,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    pub handle_returns: Vec<HandleReturnSite>,
}

struct SchemaBuilder<'a, 's, 'n> {
    aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
    names: &'n mut Names,
    nodes: Vec<ShapeNode>,
    memo: HashMap<(usize, usize), u32>,
}

impl<'a> SchemaBuilder<'a, '_, '_> {
    fn new<'s, 'n>(
        aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
        names: &'n mut Names,
    ) -> SchemaBuilder<'a, 's, 'n> {
        SchemaBuilder {
            aliases,
            names,
            nodes: Vec::new(),
            memo: HashMap::new(),
        }
    }

    fn alloc(&mut self, kind: ShapeKind, labels: BTreeSet<String>) -> u32 {
        let id = self.nodes.len() as u32;
        self.nodes.push(ShapeNode { kind, labels });
        id
    }

    fn build(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> u32 {
        if depth > 96 {
            return self.alloc(ShapeKind::Any, BTreeSet::new());
        }
        let key = (mod_id, ty as *const TSType<'a> as usize);
        if let Some(&existing) = self.memo.get(&key) {
            return existing;
        }
        match ty {
            TSType::TSParenthesizedType(p) => self.build(mod_id, &p.type_annotation, depth + 1),
            TSType::TSIntersectionType(inter) => {
                let base_id = self.build(mod_id, &inter.types[0], depth + 1);
                let mut labels = self.nodes[base_id as usize].labels.clone();
                for rhs in &inter.types[1..] {
                    if let Ok(tag) = verify_brand_rhs(mod_id, rhs, self.aliases, &mut Vec::new(), 0)
                    {
                        labels.insert(tag.to_string());
                    }
                }
                let base_kind = self.nodes[base_id as usize].kind.clone();
                self.alloc(base_kind, labels)
            }
            TSType::TSTypeReference(r) => {
                if let TSTypeName::IdentifierReference(id_ref) = &r.type_name {
                    if id_ref.name == "Map"
                        && let Some(targs) = &r.type_arguments
                        && targs.params.len() == 2
                    {
                        let val_ty = self.build(mod_id, &targs.params[1], depth + 1);
                        return self.alloc(ShapeKind::Map(val_ty), BTreeSet::new());
                    }
                    if r.type_arguments.is_none()
                        && let Some(AliasEntry::Defined {
                            module: target_mod,
                            ty: target_ty,
                        }) = self.aliases[mod_id].get(id_ref.name.as_str())
                    {
                        let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
                        self.memo.insert(key, slot);
                        let built = self.build(*target_mod, target_ty, depth + 1);
                        self.nodes[slot as usize] = self.nodes[built as usize].clone();
                        return slot;
                    }
                }
                self.alloc(ShapeKind::Any, BTreeSet::new())
            }
            TSType::TSNumberKeyword(_) => self.alloc(ShapeKind::Number, BTreeSet::new()),
            TSType::TSStringKeyword(_) => self.alloc(ShapeKind::String, BTreeSet::new()),
            TSType::TSBooleanKeyword(_) => self.alloc(ShapeKind::Boolean, BTreeSet::new()),
            TSType::TSNullKeyword(_) => self.alloc(ShapeKind::Null, BTreeSet::new()),
            TSType::TSUndefinedKeyword(_) => self.alloc(ShapeKind::Undefined, BTreeSet::new()),
            TSType::TSLiteralType(lit) => {
                let parsed = match &lit.literal {
                    TSLiteral::BooleanLiteral(b) => Some(Literal::Bool(b.value)),
                    TSLiteral::StringLiteral(s) => s
                        .value
                        .as_str()
                        .map(|t| Literal::Text(t.encode_utf16().collect())),
                    TSLiteral::NumericLiteral(n) => allow::number(n).ok().map(Literal::Number),
                    TSLiteral::UnaryExpression(u) if u.operator == UnaryOperator::UnaryNegation => {
                        if let Expression::NumericLiteral(n) = &u.argument {
                            allow::number(n).ok().map(|v| Literal::Number(-v))
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                match parsed {
                    Some(l) => self.alloc(ShapeKind::Literal(l), BTreeSet::new()),
                    None => self.alloc(ShapeKind::Any, BTreeSet::new()),
                }
            }
            TSType::TSArrayType(arr) => {
                let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
                self.memo.insert(key, slot);
                let elem = self.build(mod_id, &arr.element_type, depth + 1);
                self.nodes[slot as usize].kind = ShapeKind::Array(elem);
                slot
            }
            TSType::TSTupleType(tup) => {
                let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
                self.memo.insert(key, slot);
                let items: Vec<u32> = tup
                    .element_types
                    .iter()
                    .map(|el| match el {
                        TSTupleElement::TSOptionalType(_)
                        | TSTupleElement::TSRestType(_)
                        | TSTupleElement::TSNamedTupleMember(_) => {
                            self.alloc(ShapeKind::Any, BTreeSet::new())
                        }
                        plain => self.build(mod_id, plain.to_ts_type(), depth + 1),
                    })
                    .collect();
                self.nodes[slot as usize].kind = ShapeKind::Tuple(items);
                slot
            }
            TSType::TSUnionType(u) => {
                let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
                self.memo.insert(key, slot);
                let mut members = Vec::new();
                for m in &u.types {
                    let mid = self.build(mod_id, m, depth + 1);
                    match &self.nodes[mid as usize].kind {
                        ShapeKind::Union(sub) if self.nodes[mid as usize].labels.is_empty() => {
                            members.extend_from_slice(sub);
                        }
                        _ => members.push(mid),
                    }
                }
                self.nodes[slot as usize].kind = ShapeKind::Union(members);
                slot
            }
            TSType::TSTypeLiteral(lit) => {
                let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
                self.memo.insert(key, slot);
                let mut fields = Vec::new();
                for member in &lit.members {
                    if let TSSignature::TSPropertySignature(prop) = member
                        && let PropertyKey::StaticIdentifier(id_key) = &prop.key
                        && let Some(ann) = &prop.type_annotation
                    {
                        let name = id_key.name.to_string();
                        let interned = self.names.intern_str(&name);
                        let fty = self.build(mod_id, &ann.type_annotation, depth + 1);
                        fields.push(ShapeField {
                            name,
                            key: interned,
                            optional: prop.optional,
                            ty: fty,
                        });
                    }
                }
                self.nodes[slot as usize].kind = ShapeKind::Object(fields);
                slot
            }
            _ => self.alloc(ShapeKind::Any, BTreeSet::new()),
        }
    }
}

pub fn schema_to_taint(schema: &ShapeSchema, id: u32, depth: usize) -> TaintVal {
    if depth > 16 {
        return TaintVal::default();
    }
    let Some(node) = schema.nodes.get(id as usize) else {
        return TaintVal::default();
    };
    let mut tv = TaintVal::from_labels(node.labels.clone());
    match &node.kind {
        ShapeKind::Array(elem) | ShapeKind::Map(elem) => {
            tv.elem = Some(Box::new(schema_to_taint(schema, *elem, depth + 1)));
        }
        ShapeKind::Tuple(items) => {
            let mut elem_join = TaintVal::default();
            for (idx, &item) in items.iter().enumerate() {
                let child = schema_to_taint(schema, item, depth + 1);
                elem_join.join(&child);
                tv.fields.insert(idx.to_string(), child);
            }
            tv.elem = Some(Box::new(elem_join));
        }
        ShapeKind::Object(fields) => {
            for f in fields {
                tv.fields
                    .insert(f.name.clone(), schema_to_taint(schema, f.ty, depth + 1));
            }
        }
        ShapeKind::Union(members) => {
            for &m in members {
                tv.join(&schema_to_taint(schema, m, depth + 1));
            }
        }
        _ => {}
    }
    tv
}

struct FnAst<'a> {
    mod_idx: usize,
    func: &'a Function<'a>,
    sanitizer: Option<SanitizerInfo>,
}

pub fn extract_meta<'a>(
    modules: &'a [Module<'a>],
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    local_fns: &[HashMap<&'a str, (u32, u32)>],
    handle_fn_id: u32,
    names: &mut Names,
) -> ProgramMeta {
    let entry_idx = modules.len() - 1;
    let module_sources: Vec<(String, Vec<u8>)> = modules
        .iter()
        .map(|m| (m.shown.clone(), m.source.as_bytes().to_vec()))
        .collect();

    let mut fn_asts: Vec<FnAst<'a>> = Vec::new();
    let mut start_type_ann: Option<&'a TSType<'a>> = None;
    let mut handle_ast: Option<&'a Function<'a>> = None;
    let mut invariant_ast: Option<&'a Function<'a>> = None;

    for (m_idx, module) in modules.iter().enumerate() {
        for stmt in &module.program.body {
            match stmt {
                Statement::FunctionDeclaration(f) => {
                    fn_asts.push(FnAst {
                        mod_idx: m_idx,
                        func: f,
                        sanitizer: None,
                    });
                }
                Statement::ExportDeclaration(exp) => match &exp.declaration {
                    Declaration::FunctionDeclaration(f) => {
                        if module.is_entry {
                            let fname = f.id.as_ref().map_or("", |id| id.name.as_str());
                            if fname == "handle" {
                                handle_ast = Some(f);
                            } else if fname == "invariant" {
                                invariant_ast = Some(f);
                            }
                        }
                        fn_asts.push(FnAst {
                            mod_idx: m_idx,
                            func: f,
                            sanitizer: None,
                        });
                    }
                    Declaration::VariableDeclaration(v) if module.is_entry => {
                        if let [decl] = v.declarations.as_slice()
                            && let BindingPattern::BindingIdentifier(id) = &decl.id
                            && id.name == "start"
                            && let Some(ann) = &decl.type_annotation
                        {
                            start_type_ann = Some(&ann.type_annotation);
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

    // Build State schema and Msg schema:
    let state_ty_ast = handle_ast
        .and_then(|h| h.params.items.first())
        .and_then(|p| p.type_annotation.as_ref().map(|a| &a.type_annotation))
        .or_else(|| {
            invariant_ast
                .and_then(|inv| inv.params.items.first())
                .and_then(|p| p.type_annotation.as_ref().map(|a| &a.type_annotation))
        })
        .or(start_type_ann);

    let state_schema = match state_ty_ast {
        Some(ty) => {
            let mut sb = SchemaBuilder::new(alias_maps, names);
            let root = sb.build(entry_idx, ty, 0);
            ShapeSchema {
                root,
                nodes: sb.nodes,
            }
        }
        None => ShapeSchema::default(),
    };

    let msg_schema = match handle_ast
        .and_then(|h| h.params.items.get(1))
        .and_then(|p| p.type_annotation.as_ref().map(|a| &a.type_annotation))
    {
        Some(ty) => {
            let mut sb = SchemaBuilder::new(alias_maps, names);
            let root = sb.build(entry_idx, ty, 0);
            ShapeSchema {
                root,
                nodes: sb.nodes,
            }
        }
        None => ShapeSchema::default(),
    };

    let mut declared_labels = BTreeSet::new();
    state_schema.reachable_labels(state_schema.root, &mut HashSet::new(), &mut declared_labels);
    msg_schema.reachable_labels(msg_schema.root, &mut HashSet::new(), &mut declared_labels);

    // Identify explicit sanitizer functions across all modules:
    let mut sanitizers = Vec::new();
    for (fn_id, entry) in fn_asts.iter_mut().enumerate() {
        let f = entry.func;
        let fname = f.id.as_ref().map_or("", |id| id.name.as_str());
        if fn_id as u32 == handle_fn_id || (entry.mod_idx == entry_idx && fname == "invariant") {
            continue;
        }
        let mut param_labels = BTreeSet::new();
        for p in &f.params.items {
            if let Some(ann) = &p.type_annotation {
                let mut sb = SchemaBuilder::new(alias_maps, names);
                let pid = sb.build(entry.mod_idx, &ann.type_annotation, 0);
                let schema = ShapeSchema {
                    root: pid,
                    nodes: sb.nodes,
                };
                schema.reachable_labels(pid, &mut HashSet::new(), &mut param_labels);
            }
        }
        declared_labels.extend(param_labels.iter().cloned());
        if !param_labels.is_empty()
            && let Some(ret_ann) = &f.return_type
        {
            let mut sb = SchemaBuilder::new(alias_maps, names);
            let rid = sb.build(entry.mod_idx, &ret_ann.type_annotation, 0);
            let schema = ShapeSchema {
                root: rid,
                nodes: sb.nodes,
            };
            let mut ret_labels = BTreeSet::new();
            schema.reachable_labels(rid, &mut HashSet::new(), &mut ret_labels);
            declared_labels.extend(ret_labels.iter().cloned());
            let stripped: Vec<String> = param_labels.difference(&ret_labels).cloned().collect();
            if !stripped.is_empty() {
                let (line, col) = line_col(modules[entry.mod_idx].source, f.span.start);
                let info = SanitizerInfo {
                    function: fname.to_string(),
                    file: modules[entry.mod_idx].shown.clone(),
                    line,
                    col,
                    stripped_labels: stripped,
                };
                sanitizers.push(info.clone());
                entry.sanitizer = Some(info);
            }
        }
    }

    // Run interprocedural taint analysis starting at `handle(state, msg)`:
    let state_seed = schema_to_taint(&state_schema, state_schema.root, 0);
    let msg_seed = schema_to_taint(&msg_schema, msg_schema.root, 0);
    let mut analyzer = TaintAnalyzer {
        modules,
        fn_asts: &fn_asts,
        local_fns,
        sanitizer_calls: Vec::new(),
        seen_call_sites: HashSet::new(),
        handle_returns: Vec::new(),
    };
    if let Some(h_entry) = fn_asts.get(handle_fn_id as usize) {
        analyzer.eval_function(
            handle_fn_id as usize,
            &[state_seed, msg_seed],
            true,
            &mut HashSet::new(),
        );
        let _ = h_entry;
    }

    ProgramMeta {
        module_sources,
        state_schema,
        msg_schema,
        declared_labels,
        sanitizers,
        sanitizer_calls: analyzer.sanitizer_calls,
        handle_returns: analyzer.handle_returns,
    }
}

struct TaintAnalyzer<'a, 'm> {
    modules: &'m [Module<'a>],
    fn_asts: &'m [FnAst<'a>],
    local_fns: &'m [HashMap<&'a str, (u32, u32)>],
    sanitizer_calls: Vec<SanitizerCallSite>,
    seen_call_sites: HashSet<(usize, u32)>,
    handle_returns: Vec<HandleReturnSite>,
}

impl<'a> TaintAnalyzer<'a, '_> {
    fn eval_function(
        &mut self,
        fn_id: usize,
        args: &[TaintVal],
        is_handle: bool,
        call_stack: &mut HashSet<usize>,
    ) -> TaintVal {
        let Some(entry) = self.fn_asts.get(fn_id) else {
            return TaintVal::default();
        };
        if !call_stack.insert(fn_id) {
            let mut fallback = TaintVal::default();
            for a in args {
                fallback.join(a);
            }
            return fallback;
        }
        let mut env: HashMap<String, TaintVal> = HashMap::new();
        for (idx, param) in entry.func.params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &param.pattern {
                env.insert(
                    id.name.to_string(),
                    args.get(idx).cloned().unwrap_or_default(),
                );
            }
        }
        let mut ret_acc = TaintVal::default();
        if let Some(body) = &entry.func.body {
            for stmt in &body.statements {
                self.eval_stmt(
                    entry.mod_idx,
                    stmt,
                    &mut env,
                    &mut ret_acc,
                    is_handle,
                    call_stack,
                );
            }
        }
        call_stack.remove(&fn_id);
        ret_acc
    }

    fn bind_pattern(
        &self,
        pat: &BindingPattern<'a>,
        val: &TaintVal,
        env: &mut HashMap<String, TaintVal>,
    ) {
        match pat {
            BindingPattern::BindingIdentifier(id) => {
                env.insert(id.name.to_string(), val.clone());
            }
            BindingPattern::ObjectPattern(obj) => {
                for prop in &obj.properties {
                    if let PropertyKey::StaticIdentifier(k) = &prop.key {
                        let sub = val.get_field(k.name.as_str());
                        self.bind_pattern(&prop.value, &sub, env);
                    }
                }
            }
            BindingPattern::ArrayPattern(arr) => {
                for (i, el) in arr.elements.iter().enumerate() {
                    if let Some(p) = el {
                        let sub = val
                            .fields
                            .get(&i.to_string())
                            .cloned()
                            .unwrap_or_else(|| val.get_elem());
                        self.bind_pattern(p, &sub, env);
                    }
                }
            }
            BindingPattern::AssignmentPattern(a) => self.bind_pattern(&a.left, val, env),
        }
    }

    fn eval_stmt(
        &mut self,
        mod_idx: usize,
        stmt: &Statement<'a>,
        env: &mut HashMap<String, TaintVal>,
        ret_acc: &mut TaintVal,
        is_handle: bool,
        call_stack: &mut HashSet<usize>,
    ) {
        match stmt {
            Statement::BlockStatement(block) => {
                let mut inner = env.clone();
                for s in &block.body {
                    self.eval_stmt(mod_idx, s, &mut inner, ret_acc, is_handle, call_stack);
                }
                for (k, v) in env.iter_mut() {
                    if let Some(iv) = inner.get(k) {
                        v.join(iv);
                    }
                }
            }
            Statement::VariableDeclaration(decl) => {
                for d in &decl.declarations {
                    let tv = d.init.as_ref().map_or_else(TaintVal::default, |e| {
                        self.eval_expr(mod_idx, e, env, call_stack)
                    });
                    self.bind_pattern(&d.id, &tv, env);
                }
            }
            Statement::ExpressionStatement(es) => {
                if let Expression::AssignmentExpression(assign) = &es.expression {
                    let rhs = self.eval_expr(mod_idx, &assign.right, env, call_stack);
                    match &assign.left {
                        AssignmentTarget::AssignmentTargetIdentifier(id) => {
                            let entry = env.entry(id.name.to_string()).or_default();
                            if assign.operator.is_assign() {
                                *entry = rhs;
                            } else {
                                entry.join(&rhs);
                            }
                        }
                        AssignmentTarget::StaticMemberExpression(mem) => {
                            if let Expression::Identifier(obj_id) = &mem.object {
                                let entry = env.entry(obj_id.name.to_string()).or_default();
                                let prop = mem.property.name.to_string();
                                if assign.operator.is_assign() {
                                    entry.fields.insert(prop, rhs);
                                } else {
                                    entry.fields.entry(prop).or_default().join(&rhs);
                                }
                            }
                        }
                        AssignmentTarget::ComputedMemberExpression(comp) => {
                            if let Expression::Identifier(arr_id) = &comp.object {
                                let entry = env.entry(arr_id.name.to_string()).or_default();
                                match &mut entry.elem {
                                    Some(el) => el.join(&rhs),
                                    None => entry.elem = Some(Box::new(rhs)),
                                }
                            }
                        }
                        _ => {}
                    }
                } else {
                    let _ = self.eval_expr(mod_idx, &es.expression, env, call_stack);
                }
            }
            Statement::IfStatement(ifs) => {
                let _ = self.eval_expr(mod_idx, &ifs.test, env, call_stack);
                let mut then_env = env.clone();
                self.eval_stmt(
                    mod_idx,
                    &ifs.consequent,
                    &mut then_env,
                    ret_acc,
                    is_handle,
                    call_stack,
                );
                let mut else_env = env.clone();
                if let Some(alt) = &ifs.alternate {
                    self.eval_stmt(mod_idx, alt, &mut else_env, ret_acc, is_handle, call_stack);
                }
                for (k, v) in env.iter_mut() {
                    if let Some(tv) = then_env.get(k) {
                        v.clone_from(tv);
                    }
                    if let Some(ev) = else_env.get(k) {
                        v.join(ev);
                    }
                }
            }
            Statement::WhileStatement(ws) => {
                for _ in 0..2 {
                    let _ = self.eval_expr(mod_idx, &ws.test, env, call_stack);
                    let mut body_env = env.clone();
                    self.eval_stmt(
                        mod_idx,
                        &ws.body,
                        &mut body_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    for (k, v) in env.iter_mut() {
                        if let Some(bv) = body_env.get(k) {
                            v.join(bv);
                        }
                    }
                }
            }
            Statement::ForOfStatement(fos) => {
                let iter_tv = self.eval_expr(mod_idx, &fos.right, env, call_stack);
                let elem_tv = iter_tv.get_elem();
                for _ in 0..2 {
                    let mut body_env = env.clone();
                    if let ForStatementLeft::VariableDeclaration(vd) = &fos.left {
                        for d in &vd.declarations {
                            self.bind_pattern(&d.id, &elem_tv, &mut body_env);
                        }
                    }
                    self.eval_stmt(
                        mod_idx,
                        &fos.body,
                        &mut body_env,
                        ret_acc,
                        is_handle,
                        call_stack,
                    );
                    for (k, v) in env.iter_mut() {
                        if let Some(bv) = body_env.get(k) {
                            v.join(bv);
                        }
                    }
                }
            }
            Statement::SwitchStatement(sw) => {
                let _ = self.eval_expr(mod_idx, &sw.discriminant, env, call_stack);
                let orig = env.clone();
                for case in &sw.cases {
                    let mut c_env = orig.clone();
                    for s in &case.consequent {
                        self.eval_stmt(mod_idx, s, &mut c_env, ret_acc, is_handle, call_stack);
                    }
                    for (k, v) in env.iter_mut() {
                        if let Some(cv) = c_env.get(k) {
                            v.join(cv);
                        }
                    }
                }
            }
            Statement::ReturnStatement(ret) => {
                let tv = ret.argument.as_ref().map_or_else(TaintVal::default, |e| {
                    self.eval_expr(mod_idx, e, env, call_stack)
                });
                if is_handle && let Some(arg_expr) = &ret.argument {
                    self.record_handle_return(
                        mod_idx,
                        ret.span.start,
                        arg_expr,
                        &tv,
                        env,
                        call_stack,
                    );
                }
                ret_acc.join(&tv);
            }
            _ => {}
        }
    }

    fn record_handle_return(
        &mut self,
        mod_idx: usize,
        offset: u32,
        expr: &Expression<'a>,
        whole_tv: &TaintVal,
        env: &mut HashMap<String, TaintVal>,
        call_stack: &mut HashSet<usize>,
    ) {
        let (line, col) = line_col(self.modules[mod_idx].source, offset);
        let file = self.modules[mod_idx].shown.clone();
        if let Expression::ArrayExpression(arr) = expr {
            let s_tv = arr
                .elements
                .first()
                .and_then(|e| e.as_expression())
                .map_or_else(TaintVal::default, |e| {
                    self.eval_expr(mod_idx, e, env, call_stack)
                });
            let eff_expr = arr.elements.get(1).and_then(|e| e.as_expression());
            let effect = match eff_expr {
                Some(e) => self.classify_effect(mod_idx, e, env, call_stack),
                None => CrossingEffect::StandaloneReply(TaintVal::default()),
            };
            self.handle_returns.push(HandleReturnSite {
                file,
                line,
                col,
                next_state_taint: s_tv,
                effect,
            });
        } else {
            self.handle_returns.push(HandleReturnSite {
                file,
                line,
                col,
                next_state_taint: whole_tv.get_field("0"),
                effect: CrossingEffect::StandaloneReply(whole_tv.get_field("1")),
            });
        }
    }

    fn classify_effect(
        &mut self,
        mod_idx: usize,
        expr: &Expression<'a>,
        env: &mut HashMap<String, TaintVal>,
        call_stack: &mut HashSet<usize>,
    ) -> CrossingEffect {
        let tv = self.eval_expr(mod_idx, expr, env, call_stack);
        if let Expression::ObjectExpression(obj) = expr
            && obj.properties.len() == 1
            && let ObjectPropertyKind::ObjectProperty(prop) = &obj.properties[0]
            && let PropertyKey::StaticIdentifier(key_id) = &prop.key
        {
            match key_id.name.as_str() {
                "reply" => {
                    let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack);
                    return CrossingEffect::HostReply {
                        is_stop: false,
                        taint: inner,
                    };
                }
                "stop" => {
                    let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack);
                    return CrossingEffect::HostReply {
                        is_stop: true,
                        taint: inner,
                    };
                }
                "ask" => {
                    let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack);
                    let box_name = extract_string_prop(&prop.value, "box");
                    return CrossingEffect::HostAsk {
                        box_name,
                        taint: inner,
                    };
                }
                "http" => {
                    let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack);
                    let origin_name = extract_string_prop(&prop.value, "origin");
                    return CrossingEffect::HostHttp {
                        origin_name,
                        taint: inner,
                    };
                }
                "peer" => {
                    let inner = self.eval_expr(mod_idx, &prop.value, env, call_stack);
                    let to_name = extract_string_prop(&prop.value, "to");
                    return CrossingEffect::HostPeer {
                        to_name,
                        taint: inner.get_field("msg"),
                    };
                }
                "timer" => return CrossingEffect::HostTimer,
                _ => {}
            }
        }
        CrossingEffect::StandaloneReply(tv)
    }

    fn eval_expr(
        &mut self,
        mod_idx: usize,
        expr: &Expression<'a>,
        env: &mut HashMap<String, TaintVal>,
        call_stack: &mut HashSet<usize>,
    ) -> TaintVal {
        match expr {
            Expression::ParenthesizedExpression(p) => {
                self.eval_expr(mod_idx, &p.expression, env, call_stack)
            }
            Expression::Identifier(id) => env.get(id.name.as_str()).cloned().unwrap_or_default(),
            Expression::TemplateLiteral(tpl) => {
                let mut direct = BTreeSet::new();
                for sub in &tpl.expressions {
                    direct.extend(self.eval_expr(mod_idx, sub, env, call_stack).all_labels());
                }
                TaintVal::from_labels(direct)
            }
            Expression::ObjectExpression(obj) => {
                let mut tv = TaintVal::default();
                for prop in &obj.properties {
                    if let ObjectPropertyKind::ObjectProperty(p) = prop
                        && let PropertyKey::StaticIdentifier(k) = &p.key
                    {
                        let v_tv = self.eval_expr(mod_idx, &p.value, env, call_stack);
                        tv.fields.insert(k.name.to_string(), v_tv);
                    }
                }
                tv
            }
            Expression::ArrayExpression(arr) => {
                let mut tv = TaintVal::default();
                let mut elem_join = TaintVal::default();
                for (i, el) in arr.elements.iter().enumerate() {
                    if let Some(e) = el.as_expression() {
                        let sub = self.eval_expr(mod_idx, e, env, call_stack);
                        elem_join.join(&sub);
                        tv.fields.insert(i.to_string(), sub);
                    }
                }
                tv.elem = Some(Box::new(elem_join));
                tv
            }
            Expression::NewExpression(ne) => {
                let mut tv = TaintVal::default();
                for arg in &ne.arguments {
                    if let Some(e) = arg.as_expression() {
                        let sub = self.eval_expr(mod_idx, e, env, call_stack);
                        tv.elem = Some(Box::new(sub.get_elem()));
                    }
                }
                tv
            }
            Expression::StaticMemberExpression(mem) => {
                let prop = mem.property.name.as_str();
                if matches!(prop, "length" | "size") {
                    let _ = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                    return TaintVal::default();
                }
                self.eval_expr(mod_idx, &mem.object, env, call_stack)
                    .get_field(prop)
            }
            Expression::ComputedMemberExpression(comp) => {
                let _ = self.eval_expr(mod_idx, &comp.expression, env, call_stack);
                self.eval_expr(mod_idx, &comp.object, env, call_stack)
                    .get_elem()
            }
            Expression::UnaryExpression(u) => {
                if u.operator == UnaryOperator::LogicalNot {
                    let _ = self.eval_expr(mod_idx, &u.argument, env, call_stack);
                    TaintVal::default()
                } else {
                    TaintVal::from_labels(
                        self.eval_expr(mod_idx, &u.argument, env, call_stack)
                            .all_labels(),
                    )
                }
            }
            Expression::BinaryExpression(b) => {
                let l = self.eval_expr(mod_idx, &b.left, env, call_stack);
                let r = self.eval_expr(mod_idx, &b.right, env, call_stack);
                if b.operator.is_equality() || b.operator.is_compare() {
                    TaintVal::default()
                } else {
                    let mut direct = l.all_labels();
                    direct.extend(r.all_labels());
                    TaintVal::from_labels(direct)
                }
            }
            Expression::LogicalExpression(log) => {
                let l = self.eval_expr(mod_idx, &log.left, env, call_stack);
                let r = self.eval_expr(mod_idx, &log.right, env, call_stack);
                l.joined(&r)
            }
            Expression::ConditionalExpression(cond) => {
                let _ = self.eval_expr(mod_idx, &cond.test, env, call_stack);
                let c = self.eval_expr(mod_idx, &cond.consequent, env, call_stack);
                let a = self.eval_expr(mod_idx, &cond.alternate, env, call_stack);
                c.joined(&a)
            }
            Expression::CallExpression(call) => {
                let arg_tvs: Vec<TaintVal> = call
                    .arguments
                    .iter()
                    .filter_map(|a| a.as_expression())
                    .map(|e| self.eval_expr(mod_idx, e, env, call_stack))
                    .collect();
                match &call.callee {
                    Expression::Identifier(id) => {
                        if let Some(&(callee_id, _)) = self.local_fns[mod_idx].get(id.name.as_str())
                        {
                            let callee_idx = callee_id as usize;
                            let mut raw =
                                self.eval_function(callee_idx, &arg_tvs, false, call_stack);
                            if let Some(san) = &self.fn_asts[callee_idx].sanitizer {
                                let strip_set: BTreeSet<String> =
                                    san.stripped_labels.iter().cloned().collect();
                                let mut input_labels = BTreeSet::new();
                                for a in &arg_tvs {
                                    input_labels.extend(a.all_labels());
                                }
                                raw.join(&TaintVal::from_labels(input_labels));
                                raw = raw.strip_labels(&strip_set);
                                if self.seen_call_sites.insert((mod_idx, call.span.start)) {
                                    let (line, col) =
                                        line_col(self.modules[mod_idx].source, call.span.start);
                                    self.sanitizer_calls.push(SanitizerCallSite {
                                        function: san.function.clone(),
                                        file: self.modules[mod_idx].shown.clone(),
                                        line,
                                        col,
                                        stripped_labels: san.stripped_labels.clone(),
                                    });
                                }
                            }
                            return raw;
                        }
                        TaintVal::default()
                    }
                    Expression::StaticMemberExpression(mem) => {
                        let method = mem.property.name.as_str();
                        let mut recv_tv = self.eval_expr(mod_idx, &mem.object, env, call_stack);
                        if let Expression::Identifier(obj_id) = &mem.object {
                            match method {
                                "push" | "set" => {
                                    let val_tv = arg_tvs
                                        .get(if method == "set" { 1 } else { 0 })
                                        .cloned()
                                        .unwrap_or_default();
                                    let entry = env.entry(obj_id.name.to_string()).or_default();
                                    match &mut entry.elem {
                                        Some(el) => el.join(&val_tv),
                                        None => entry.elem = Some(Box::new(val_tv.clone())),
                                    }
                                    recv_tv.join(entry);
                                }
                                _ => {}
                            }
                        }
                        match method {
                            "has" | "delete" | "startsWith" | "endsWith" | "indexOf" => {
                                TaintVal::default()
                            }
                            "pop" | "get" => recv_tv.get_elem(),
                            "slice" => recv_tv,
                            "charCodeAt" => TaintVal::from_labels(recv_tv.all_labels()),
                            _ => recv_tv,
                        }
                    }
                    _ => TaintVal::default(),
                }
            }
            _ => TaintVal::default(),
        }
    }
}

fn extract_string_prop<'a>(expr: &'a Expression<'a>, key_name: &str) -> Option<String> {
    if let Expression::ObjectExpression(obj) = expr {
        for prop in &obj.properties {
            if let ObjectPropertyKind::ObjectProperty(p) = prop
                && let PropertyKey::StaticIdentifier(k) = &p.key
                && k.name == key_name
                && let Expression::StringLiteral(s) = &p.value
            {
                return s.value.as_str().map(str::to_string);
            }
        }
    }
    None
}
