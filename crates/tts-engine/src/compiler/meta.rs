//! Static type-shape and capability-crossing taint extraction for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{
    BindingPattern, Declaration, Expression, Function, PropertyKey, Statement, TSLiteral,
    TSSignature, TSTupleElement, TSType, TSTypeName,
};
use oxc_syntax::operator::UnaryOperator;
use tts_kernel::message::Literal;
use tts_kernel::names::Names;

use super::allow;
use super::bundle::{Module, line_col};
use super::message::{AliasEntry, AliasTarget, verify_brand_rhs};
use super::meta_taint::TaintAnalyzer;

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

impl CrossingEffect {
    pub fn strip_labels(&self, stripped: &BTreeSet<String>) -> Self {
        match self {
            CrossingEffect::StandaloneReply(tv) => {
                CrossingEffect::StandaloneReply(tv.strip_labels(stripped))
            }
            CrossingEffect::HostReply { is_stop, taint } => CrossingEffect::HostReply {
                is_stop: *is_stop,
                taint: taint.strip_labels(stripped),
            },
            CrossingEffect::HostAsk { box_name, taint } => CrossingEffect::HostAsk {
                box_name: box_name.clone(),
                taint: taint.strip_labels(stripped),
            },
            CrossingEffect::HostHttp { origin_name, taint } => CrossingEffect::HostHttp {
                origin_name: origin_name.clone(),
                taint: taint.strip_labels(stripped),
            },
            CrossingEffect::HostPeer { to_name, taint } => CrossingEffect::HostPeer {
                to_name: to_name.clone(),
                taint: taint.strip_labels(stripped),
            },
            CrossingEffect::HostTimer => CrossingEffect::HostTimer,
        }
    }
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
    pub loops: Vec<super::loop_meta::LoopMeta>,
    pub await_sites: Vec<super::loop_meta::AwaitSiteMeta>,
    pub caps_ans_schemas: HashMap<String, ShapeSchema>,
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

    fn build_object_signatures(
        &mut self,
        mod_id: usize,
        members: &'a [TSSignature<'a>],
        key: (usize, usize),
        depth: usize,
    ) -> u32 {
        let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
        self.memo.insert(key, slot);
        let mut fields = Vec::new();
        for member in members {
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
                            target,
                        }) = self.aliases[mod_id].get(id_ref.name.as_str())
                    {
                        let slot = self.alloc(ShapeKind::Any, BTreeSet::new());
                        self.memo.insert(key, slot);
                        let built = match *target {
                            AliasTarget::Type(target_ty) => {
                                self.build(*target_mod, target_ty, depth + 1)
                            }
                            AliasTarget::Interface(body) => {
                                let ikey = (*target_mod, body as *const _ as usize);
                                if let Some(&existing) = self.memo.get(&ikey) {
                                    existing
                                } else {
                                    self.build_object_signatures(
                                        *target_mod,
                                        &body.body,
                                        ikey,
                                        depth + 1,
                                    )
                                }
                            }
                        };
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
            TSType::TSUndefinedKeyword(_) | TSType::TSVoidKeyword(_) => {
                self.alloc(ShapeKind::Undefined, BTreeSet::new())
            }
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
                self.build_object_signatures(mod_id, &lit.members, key, depth)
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

pub(super) struct FnAst<'a> {
    pub mod_idx: usize,
    pub func: &'a Function<'a>,
    pub sanitizer: Option<SanitizerInfo>,
}

pub(crate) fn extract_meta<'a>(
    modules: &'a [Module<'a>],
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    local_fns: &[HashMap<&'a str, (u32, u32)>],
    handle_fn_id: u32,
    loops: Vec<super::loop_meta::LoopMeta>,
    await_sites: Vec<super::loop_meta::AwaitSiteMeta>,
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
    let mut exported_const_taints: Vec<HashMap<&'a str, TaintVal>> =
        vec![HashMap::new(); modules.len()];
    let mut module_const_taints: Vec<HashMap<String, TaintVal>> =
        vec![HashMap::new(); modules.len()];
    let mut const_labels = BTreeSet::new();

    for (m_idx, module) in modules.iter().enumerate() {
        for imp in &module.imports {
            if !imp.type_only
                && let Some(tv) = exported_const_taints[imp.target_module].get(imp.imported)
            {
                module_const_taints[m_idx].insert(imp.local.to_string(), tv.clone());
            }
        }
        for stmt in &module.program.body {
            match stmt {
                Statement::FunctionDeclaration(f) => {
                    fn_asts.push(FnAst {
                        mod_idx: m_idx,
                        func: f,
                        sanitizer: None,
                    });
                }
                Statement::VariableDeclaration(v) => {
                    if let [decl] = v.declarations.as_slice()
                        && let BindingPattern::BindingIdentifier(id) = &decl.id
                        && id.name != "start"
                    {
                        let tv = match &decl.type_annotation {
                            Some(ann) => {
                                let mut sb = SchemaBuilder::new(alias_maps, names);
                                let cid = sb.build(m_idx, &ann.type_annotation, 0);
                                let schema = ShapeSchema {
                                    root: cid,
                                    nodes: sb.nodes,
                                };
                                schema.reachable_labels(
                                    cid,
                                    &mut HashSet::new(),
                                    &mut const_labels,
                                );
                                schema_to_taint(&schema, cid, 0)
                            }
                            None => TaintVal::default(),
                        };
                        module_const_taints[m_idx].insert(id.name.to_string(), tv);
                    }
                }
                Statement::ExportDeclaration(exp) => match &exp.declaration {
                    Declaration::FunctionDeclaration(f) => {
                        let fname = f.id.as_ref().map_or("", |id| id.name.as_str());
                        if !module.is_entry && fname == "handle" && f.r#async {
                            continue;
                        }
                        if module.is_entry {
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
                    Declaration::VariableDeclaration(v) => {
                        if let [decl] = v.declarations.as_slice()
                            && let BindingPattern::BindingIdentifier(id) = &decl.id
                        {
                            if id.name == "start" {
                                if module.is_entry
                                    && let Some(ann) = &decl.type_annotation
                                {
                                    start_type_ann = Some(&ann.type_annotation);
                                }
                            } else {
                                let tv = match &decl.type_annotation {
                                    Some(ann) => {
                                        let mut sb = SchemaBuilder::new(alias_maps, names);
                                        let cid = sb.build(m_idx, &ann.type_annotation, 0);
                                        let schema = ShapeSchema {
                                            root: cid,
                                            nodes: sb.nodes,
                                        };
                                        schema.reachable_labels(
                                            cid,
                                            &mut HashSet::new(),
                                            &mut const_labels,
                                        );
                                        schema_to_taint(&schema, cid, 0)
                                    }
                                    None => TaintVal::default(),
                                };
                                module_const_taints[m_idx].insert(id.name.to_string(), tv.clone());
                                if !module.is_entry {
                                    exported_const_taints[m_idx].insert(id.name.as_str(), tv);
                                }
                            }
                        }
                    }
                    _ => {}
                },
                _ => {}
            }
        }
    }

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

    let mut declared_labels = const_labels;
    state_schema.reachable_labels(state_schema.root, &mut HashSet::new(), &mut declared_labels);
    msg_schema.reachable_labels(msg_schema.root, &mut HashSet::new(), &mut declared_labels);

    let mut caps_name: Option<String> = None;
    let mut caps_ans_taint: HashMap<String, TaintVal> = HashMap::new();
    let mut caps_ans_schemas: HashMap<String, ShapeSchema> = HashMap::new();
    if let Some(h) = handle_ast
        && h.r#async
        && let Some(cp) = h.params.items.get(2)
    {
        if let BindingPattern::BindingIdentifier(cid) = &cp.pattern {
            caps_name = Some(cid.name.to_string());
        }
        if let Some(cann) = &cp.type_annotation {
            extract_caps_taint(
                entry_idx,
                &cann.type_annotation,
                alias_maps,
                names,
                &mut declared_labels,
                &mut caps_ans_taint,
                &mut caps_ans_schemas,
            );
        }
    }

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

    let state_seed = schema_to_taint(&state_schema, state_schema.root, 0);
    let msg_seed = schema_to_taint(&msg_schema, msg_schema.root, 0);
    let mut analyzer = TaintAnalyzer::new(
        modules,
        &fn_asts,
        local_fns,
        &module_const_taints,
        caps_name,
        caps_ans_taint,
    );
    if fn_asts.get(handle_fn_id as usize).is_some() {
        analyzer.run_handle(handle_fn_id as usize, state_seed, msg_seed);
    }

    ProgramMeta {
        module_sources,
        state_schema,
        msg_schema,
        declared_labels,
        sanitizers,
        sanitizer_calls: analyzer.sanitizer_calls,
        handle_returns: analyzer.handle_returns,
        loops,
        await_sites,
        caps_ans_schemas,
    }
}

fn extract_caps_taint<'a>(
    mut mod_id: usize,
    mut ty: &'a TSType<'a>,
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
    declared_labels: &mut BTreeSet<String>,
    out: &mut HashMap<String, TaintVal>,
    schemas_out: &mut HashMap<String, ShapeSchema>,
) {
    let mut seen = HashSet::new();
    let sigs: &'a [TSSignature<'a>] = loop {
        match ty {
            TSType::TSParenthesizedType(p) => ty = &p.type_annotation,
            TSType::TSTypeLiteral(lit) => break &lit.members,
            TSType::TSTypeReference(r) if r.type_arguments.is_none() => {
                let TSTypeName::IdentifierReference(id) = &r.type_name else {
                    return;
                };
                if !seen.insert((mod_id, id.name.as_str())) {
                    return;
                }
                match alias_maps[mod_id].get(id.name.as_str()) {
                    Some(AliasEntry::Defined {
                        module: nm,
                        target: AliasTarget::Type(nt),
                    }) => {
                        mod_id = *nm;
                        ty = *nt;
                    }
                    Some(AliasEntry::Defined {
                        module: nm,
                        target: AliasTarget::Interface(body),
                    }) => {
                        mod_id = *nm;
                        break &body.body;
                    }
                    _ => return,
                }
            }
            _ => return,
        }
    };
    for sig in sigs {
        let (op_name, ret_ty) = match sig {
            TSSignature::TSMethodSignature(m) => {
                let PropertyKey::StaticIdentifier(id) = &m.key else {
                    continue;
                };
                let Some(ra) = &m.return_type else {
                    continue;
                };
                (id.name.as_str(), &ra.type_annotation)
            }
            TSSignature::TSPropertySignature(p) => {
                let PropertyKey::StaticIdentifier(id) = &p.key else {
                    continue;
                };
                let Some(pa) = &p.type_annotation else {
                    continue;
                };
                let mut fty = &pa.type_annotation;
                while let TSType::TSParenthesizedType(par) = fty {
                    fty = &par.type_annotation;
                }
                let TSType::TSFunctionType(f) = fty else {
                    continue;
                };
                (id.name.as_str(), &f.return_type.type_annotation)
            }
            _ => continue,
        };
        let mut rty = ret_ty;
        while let TSType::TSParenthesizedType(par) = rty {
            rty = &par.type_annotation;
        }
        if let TSType::TSTypeReference(pr) = rty
            && matches!(&pr.type_name, TSTypeName::IdentifierReference(id) if id.name == "Promise")
            && let Some(targs) = &pr.type_arguments
            && let Some(ans_ty) = targs.params.first()
        {
            let mut sb = SchemaBuilder::new(alias_maps, names);
            let aid = sb.build(mod_id, ans_ty, 0);
            let schema = ShapeSchema {
                root: aid,
                nodes: sb.nodes,
            };
            schema.reachable_labels(aid, &mut HashSet::new(), declared_labels);
            out.insert(op_name.to_string(), schema_to_taint(&schema, aid, 0));
            schemas_out.insert(op_name.to_string(), schema);
        }
    }
}
