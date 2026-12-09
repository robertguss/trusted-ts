//! Static type-shape and capability-crossing taint extraction for `tts prove` (`contract.md` §10.2).

use std::collections::{BTreeSet, HashMap, HashSet};

use oxc_ast::ast::{BindingPattern, Function, TSSignature, TSType, TSTypeName};
use tts_kernel::message::Literal;
use tts_kernel::names::Names;

use super::bundle::Module;
use super::check::async_helpers::{AsyncHelper, HelperMap};
use super::check::cps_caps::promise_inner;
use super::check::message::{
    flatten_interface_props, flatten_interface_sigs, literal_of, unwrap_alias_node,
    verify_brand_rhs,
};
use super::check::meta_taint::TaintAnalyzer;
use super::check::taint_types::FnAst;
pub use super::check::taint_types::{
    CrossingEffect, HandleReturnSite, SanitizerCallSite, SanitizerInfo, TaintVal,
};
use super::diag::{
    AliasEntry, AliasTarget, Refused, ResolvedNode, line_col, plain_tuple_elem, top_function,
    top_var_decl,
};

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
    Object {
        fields: Vec<ShapeField>,
        rest: Option<u32>,
    },
    Map(u32),
    Set(u32),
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

fn reachable_labels_in(
    nodes: &[ShapeNode],
    id: u32,
    seen: &mut HashSet<u32>,
    out: &mut BTreeSet<String>,
) {
    if !seen.insert(id) {
        return;
    }
    let Some(node) = nodes.get(id as usize) else {
        return;
    };
    out.extend(node.labels.iter().cloned());
    match &node.kind {
        ShapeKind::Array(e) | ShapeKind::Map(e) | ShapeKind::Set(e) => {
            reachable_labels_in(nodes, *e, seen, out)
        }
        ShapeKind::Tuple(items) | ShapeKind::Union(items) => {
            for &item in items {
                reachable_labels_in(nodes, item, seen, out);
            }
        }
        ShapeKind::Object { fields, rest } => {
            for f in fields {
                reachable_labels_in(nodes, f.ty, seen, out);
            }
            if let Some(rest) = rest {
                reachable_labels_in(nodes, *rest, seen, out);
            }
        }
        _ => {}
    }
}

impl ShapeSchema {
    pub fn reachable_labels(&self, id: u32, seen: &mut HashSet<u32>, out: &mut BTreeSet<String>) {
        reachable_labels_in(&self.nodes, id, seen, out);
    }
}

#[derive(Clone, Debug)]
pub struct ProgramMeta {
    pub module_sources: Vec<(String, Vec<u8>)>,
    pub state_schema: ShapeSchema,
    pub prev_state_schema: Option<ShapeSchema>,
    pub state_schema_hash: String,
    pub msg_schema: ShapeSchema,
    pub out_schema: ShapeSchema,
    pub async_handle: bool,
    pub declared_labels: BTreeSet<String>,
    pub sanitizers: Vec<SanitizerInfo>,
    pub sanitizer_calls: Vec<SanitizerCallSite>,
    pub handle_returns: Vec<HandleReturnSite>,
    pub loops: Vec<super::loop_meta::LoopMeta>,
    pub await_sites: Vec<super::loop_meta::AwaitSiteMeta>,
    pub caps_ans_schemas: HashMap<String, ShapeSchema>,
}

fn encode_schema_node(
    schema: &ShapeSchema,
    id: u32,
    seen: &mut HashMap<u32, usize>,
    out: &mut String,
) {
    use std::fmt::Write as _;
    if let Some(&idx) = seen.get(&id) {
        let _ = write!(out, "@{idx};");
        return;
    }
    let idx = seen.len();
    seen.insert(id, idx);
    let Some(node) = schema.nodes.get(id as usize) else {
        out.push_str("any;");
        return;
    };
    match &node.kind {
        ShapeKind::Any => out.push_str("any"),
        ShapeKind::Number => out.push_str("num"),
        ShapeKind::String => out.push_str("str"),
        ShapeKind::Boolean => out.push_str("bool"),
        ShapeKind::Null => out.push_str("null"),
        ShapeKind::Undefined => out.push_str("undef"),
        ShapeKind::Literal(lit) => match lit {
            Literal::Null => out.push_str("L:null"),
            Literal::Bool(b) => {
                let _ = write!(out, "L:b:{b}");
            }
            Literal::Number(n) => {
                let _ = write!(out, "L:n:{}", n.to_bits());
            }
            Literal::Text(u) => {
                let s = String::from_utf16_lossy(u);
                let _ = write!(out, "L:s:{}:{s}", s.len());
            }
        },
        ShapeKind::Array(el) => {
            out.push_str("arr[");
            encode_schema_node(schema, *el, seen, out);
            out.push(']');
        }
        ShapeKind::Map(v) => {
            out.push_str("map[");
            encode_schema_node(schema, *v, seen, out);
            out.push(']');
        }
        ShapeKind::Set(v) => {
            out.push_str("set[");
            encode_schema_node(schema, *v, seen, out);
            out.push(']');
        }
        ShapeKind::Tuple(els) => {
            out.push_str("tup[");
            for &e in els {
                encode_schema_node(schema, e, seen, out);
                out.push(',');
            }
            out.push(']');
        }
        ShapeKind::Union(ms) => {
            out.push_str("uni[");
            for &m in ms {
                encode_schema_node(schema, m, seen, out);
                out.push('|');
            }
            out.push(']');
        }
        ShapeKind::Object { fields, rest } => {
            out.push_str("obj{");
            let mut sorted: Vec<&ShapeField> = fields.iter().collect();
            sorted.sort_by(|a, b| a.name.cmp(&b.name));
            for f in sorted {
                let _ = write!(out, "{}:{}{}:", f.name.len(), f.name, u8::from(f.optional));
                encode_schema_node(schema, f.ty, seen, out);
                out.push(';');
            }
            if let Some(rest) = rest {
                out.push_str("*:");
                encode_schema_node(schema, *rest, seen, out);
            }
            out.push('}');
        }
    }
    if !node.labels.is_empty() {
        out.push('#');
        for l in &node.labels {
            let _ = write!(out, "{}:{l},", l.len());
        }
    }
    out.push(';');
}

pub fn hash_shape_schema(schema: &ShapeSchema) -> String {
    let mut buf = String::from("tts-state-schema-v1:");
    let mut seen = HashMap::new();
    encode_schema_node(schema, schema.root, &mut seen, &mut buf);
    tts_kernel::crypto::sha256_hex(buf.as_bytes())
}

struct SchemaBuilder<'a, 's, 'n> {
    aliases: &'s [HashMap<&'a str, AliasEntry<'a>>],
    names: &'n mut Names,
    nodes: Vec<ShapeNode>,
    memo: HashMap<(usize, usize), u32>,
}

impl<'a> SchemaBuilder<'a, '_, '_> {
    fn alloc(&mut self, kind: ShapeKind, labels: BTreeSet<String>) -> u32 {
        let id = self.nodes.len() as u32;
        self.nodes.push(ShapeNode { kind, labels });
        id
    }

    fn leaf(&mut self, kind: ShapeKind) -> u32 {
        self.alloc(kind, BTreeSet::new())
    }

    fn alloc_memo(&mut self, key: (usize, usize)) -> u32 {
        let slot = self.leaf(ShapeKind::Any);
        self.memo.insert(key, slot);
        slot
    }

    fn build_fields(
        &mut self,
        props: impl IntoIterator<Item = (usize, &'a str, bool, &'a TSType<'a>)>,
        rest: Option<(usize, &'a TSType<'a>)>,
        key: (usize, usize),
        depth: usize,
    ) -> u32 {
        let slot = self.alloc_memo(key);
        let fields = props
            .into_iter()
            .map(|(pmod, raw_name, optional, fty_ast)| ShapeField {
                name: raw_name.to_string(),
                key: self.names.intern_str(raw_name),
                optional,
                ty: self.build(pmod, fty_ast, depth + 1),
            })
            .collect();
        let rest = rest.map(|(module, ty)| self.build(module, ty, depth + 1));
        self.nodes[slot as usize].kind = ShapeKind::Object { fields, rest };
        slot
    }

    fn build(&mut self, mod_id: usize, ty: &'a TSType<'a>, depth: usize) -> u32 {
        if depth > 96 {
            return self.leaf(ShapeKind::Any);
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
                if let Some(rest) = super::message::record_value(ty) {
                    return self.build_fields([], Some((mod_id, rest)), key, depth);
                }
                if let TSTypeName::IdentifierReference(id_ref) = &r.type_name {
                    if let Some(targs) = &r.type_arguments
                        && let [element] = targs.params.as_slice()
                        && matches!(id_ref.name.as_str(), "Array" | "ReadonlyArray")
                    {
                        let element = self.build(mod_id, element, depth + 1);
                        return self.leaf(ShapeKind::Array(element));
                    }
                    if let Some(targs) = &r.type_arguments
                        && matches!(
                            (id_ref.name.as_str(), targs.params.len()),
                            ("Map", 2) | ("Set", 1)
                        )
                    {
                        let first_ty = self.build(mod_id, &targs.params[0], depth + 1);
                        let mut labels = BTreeSet::new();
                        reachable_labels_in(
                            &self.nodes,
                            first_ty,
                            &mut HashSet::new(),
                            &mut labels,
                        );
                        let kind = if id_ref.name == "Map" {
                            ShapeKind::Map(self.build(mod_id, &targs.params[1], depth + 1))
                        } else {
                            ShapeKind::Set(first_ty)
                        };
                        return self.alloc(kind, labels);
                    }
                    if r.type_arguments.is_none()
                        && let Some(AliasEntry::Defined {
                            module: target_mod,
                            target,
                            specialized,
                        }) = self.aliases[mod_id].get(id_ref.name.as_str())
                    {
                        let slot = if *specialized {
                            self.leaf(ShapeKind::Any)
                        } else {
                            self.alloc_memo(key)
                        };
                        let built = match *target {
                            AliasTarget::Type(target_ty) => {
                                self.build(*target_mod, target_ty, depth + 1)
                            }
                            AliasTarget::Interface(iface) => {
                                let ikey = (*target_mod, iface as *const _ as usize);
                                self.memo.get(&ikey).copied().unwrap_or_else(|| {
                                    let props = flatten_interface_props(
                                        *target_mod,
                                        iface,
                                        self.aliases,
                                        0,
                                    )
                                    .unwrap_or_default();
                                    let rest = super::message::node_rest(
                                        *target_mod,
                                        ResolvedNode::Interface(iface),
                                        self.aliases,
                                        0,
                                    )
                                    .ok()
                                    .flatten();
                                    self.build_fields(props, rest, ikey, depth + 1)
                                })
                            }
                        };
                        self.nodes[slot as usize] = self.nodes[built as usize].clone();
                        return slot;
                    }
                }
                self.leaf(ShapeKind::Any)
            }
            TSType::TSNumberKeyword(_) => self.leaf(ShapeKind::Number),
            TSType::TSStringKeyword(_) => self.leaf(ShapeKind::String),
            TSType::TSBooleanKeyword(_) => self.leaf(ShapeKind::Boolean),
            TSType::TSNullKeyword(_) => self.leaf(ShapeKind::Null),
            TSType::TSUndefinedKeyword(_) | TSType::TSVoidKeyword(_) => {
                self.leaf(ShapeKind::Undefined)
            }
            TSType::TSLiteralType(lit) => {
                self.leaf(literal_of(&lit.literal).map_or(ShapeKind::Any, ShapeKind::Literal))
            }
            TSType::TSArrayType(arr) => {
                let slot = self.alloc_memo(key);
                let elem = self.build(mod_id, &arr.element_type, depth + 1);
                self.nodes[slot as usize].kind = ShapeKind::Array(elem);
                slot
            }
            TSType::TSTupleType(tup) => {
                let slot = self.alloc_memo(key);
                let items = tup
                    .element_types
                    .iter()
                    .map(|el| match plain_tuple_elem(el) {
                        Ok(t) => self.build(mod_id, t, depth + 1),
                        Err(_) => self.leaf(ShapeKind::Any),
                    })
                    .collect();
                self.nodes[slot as usize].kind = ShapeKind::Tuple(items);
                slot
            }
            TSType::TSUnionType(u) => {
                let slot = self.alloc_memo(key);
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
                let props = lit.members.iter().filter_map(|m| {
                    if let TSSignature::TSPropertySignature(p) = m
                        && let Some((name, _)) = super::check::allow::static_key(&p.key)
                        && let Some(a) = &p.type_annotation
                    {
                        Some((mod_id, name, p.optional, &a.type_annotation))
                    } else {
                        None
                    }
                });
                let rest =
                    super::message::node_rest(mod_id, ResolvedNode::Type(ty), self.aliases, 0)
                        .ok()
                        .flatten();
                self.build_fields(props, rest, key, depth)
            }
            _ => self.leaf(ShapeKind::Any),
        }
    }
}

pub fn schema_to_taint(schema: &ShapeSchema, id: u32, depth: usize) -> TaintVal {
    if depth > 16 {
        let mut labels = BTreeSet::new();
        schema.reachable_labels(id, &mut HashSet::new(), &mut labels);
        return TaintVal::from_labels(labels);
    }
    let Some(node) = schema.nodes.get(id as usize) else {
        return TaintVal::default();
    };
    let mut tv = TaintVal::from_labels(node.labels.clone());
    match &node.kind {
        ShapeKind::Array(elem) | ShapeKind::Map(elem) | ShapeKind::Set(elem) => {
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
        ShapeKind::Object { fields, rest } => {
            for f in fields {
                tv.fields
                    .insert(f.name.clone(), schema_to_taint(schema, f.ty, depth + 1));
            }
            if let Some(rest) = rest {
                let extra = schema_to_taint(schema, *rest, depth + 1);
                for name in ["length", "size"] {
                    tv.fields
                        .entry(name.to_string())
                        .or_insert_with(|| extra.clone());
                }
                tv.elem = Some(Box::new(extra));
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

fn build_schema<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
    labels_out: &mut BTreeSet<String>,
) -> ShapeSchema {
    build_schema_choices([(mod_id, ty)], aliases, names, labels_out)
}

fn build_schema_choices<'a>(
    choices: impl IntoIterator<Item = (usize, &'a TSType<'a>)>,
    aliases: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
    labels_out: &mut BTreeSet<String>,
) -> ShapeSchema {
    let mut sb = SchemaBuilder {
        aliases,
        names,
        nodes: Vec::new(),
        memo: HashMap::new(),
    };
    let roots: Vec<_> = choices
        .into_iter()
        .map(|(module, ty)| sb.build(module, ty, 0))
        .collect();
    let root = match roots.as_slice() {
        [root] => *root,
        _ => sb.leaf(ShapeKind::Union(roots)),
    };
    let schema = ShapeSchema {
        root,
        nodes: sb.nodes,
    };
    schema.reachable_labels(root, &mut HashSet::new(), labels_out);
    schema
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_sanitizers<'a>(
    modules: &'a [Module<'a>],
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
) -> Result<HashMap<(usize, u32), SanitizerInfo>, (usize, Refused)> {
    let mut sanitizers = HashMap::new();
    for (mod_idx, module) in modules.iter().enumerate() {
        let annotations =
            super::loop_meta::sanitizer_annotations(module).map_err(|r| (mod_idx, r))?;
        for (f, at) in annotations {
            let mut param_labels = BTreeSet::new();
            let mut ret_labels = BTreeSet::new();
            for ann in f
                .params
                .items
                .iter()
                .filter_map(|p| p.type_annotation.as_deref())
            {
                build_schema(
                    mod_idx,
                    &ann.type_annotation,
                    alias_maps,
                    names,
                    &mut param_labels,
                );
            }
            if let Some(ann) = &f.return_type {
                let ty = promise_inner(&ann.type_annotation).unwrap_or(&ann.type_annotation);
                build_schema(mod_idx, ty, alias_maps, names, &mut ret_labels);
            }
            let stripped_labels: Vec<_> = param_labels.difference(&ret_labels).cloned().collect();
            if stripped_labels.is_empty() || f.return_type.is_none() {
                return Err((
                    mod_idx,
                    Refused {
                        at,
                        what:
                            "@sanitizer needs a declared return type that omits a parameter label"
                                .to_string(),
                    },
                ));
            }
            let (line, col) = line_col(module.source, f.span.start);
            sanitizers.insert(
                (mod_idx, f.span.start),
                SanitizerInfo {
                    function: f.id.as_ref().map_or("", |id| id.name.as_str()).to_string(),
                    file: module.shown.clone(),
                    line,
                    col,
                    stripped_labels,
                },
            );
        }
    }
    Ok(sanitizers)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn extract_meta<'a>(
    modules: &'a [Module<'a>],
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    local_fns: &[HashMap<&'a str, (u32, u32)>],
    async_helpers: &[HelperMap<'a>],
    (handle_fn_id, annotations): (u32, HashMap<(usize, u32), SanitizerInfo>),
    (loops, await_sites): (
        Vec<super::loop_meta::LoopMeta>,
        Vec<super::loop_meta::AwaitSiteMeta>,
    ),
    eval_mode: bool,
    names: &mut Names,
) -> ProgramMeta {
    let entry_idx = modules.len() - 1;
    let module_sources: Vec<(String, Vec<u8>)> = modules
        .iter()
        .map(|m| (m.shown.clone(), m.source.as_bytes().to_vec()))
        .collect();

    let mut fn_asts: Vec<FnAst<'a>> = Vec::new();
    let mut async_fn_ids = vec![HashMap::<&'a str, usize>::new(); modules.len()];
    let mut canonical_async = HashMap::<(usize, &'a str), (usize, &AsyncHelper<'a>)>::new();
    let sync_fn_count = local_fns
        .iter()
        .flat_map(|m| m.values())
        .map(|e| e.0 as usize)
        .max()
        .map_or(0, |m| m + 1);
    for (m_idx, helpers) in async_helpers.iter().enumerate() {
        for (&local, helper) in helpers {
            let key = (helper.module, helper.name);
            let next = sync_fn_count + canonical_async.len();
            let idx = canonical_async.entry(key).or_insert((next, helper)).0;
            async_fn_ids[m_idx].insert(local, idx);
        }
    }
    let mut start_type_ann: Option<&'a TSType<'a>> = None;
    let mut handle_ast: Option<&'a Function<'a>> = None;
    let mut invariant_ast: Option<&'a Function<'a>> = None;
    let mut migrate_ast: Option<&'a Function<'a>> = None;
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
            if let Some((f, exported)) = top_function(stmt) {
                let fname = f.id.as_ref().map_or("", |id| id.name.as_str());
                let entry_name = if eval_mode { "main" } else { "handle" };
                let entry_handle = module.is_entry && exported && fname == entry_name && f.r#async;
                if f.r#async && !entry_handle {
                    continue;
                }
                if exported {
                    if !eval_mode && !module.is_entry && fname == "handle" && f.r#async {
                        continue;
                    }
                    if module.is_entry {
                        if fname == entry_name {
                            handle_ast = Some(f);
                        } else if !eval_mode && fname == "invariant" {
                            invariant_ast = Some(f);
                        } else if !eval_mode && fname == "migrate" {
                            migrate_ast = Some(f);
                        }
                    }
                }
                fn_asts.push(FnAst {
                    mod_idx: m_idx,
                    func: f,
                    sanitizer: None,
                    caps_param: None,
                });
            } else if let Some((v, exported)) = top_var_decl(stmt)
                && let [decl] = v.declarations.as_slice()
                && let BindingPattern::BindingIdentifier(id) = &decl.id
            {
                if id.name == "start" {
                    if exported
                        && module.is_entry
                        && let Some(ann) = &decl.type_annotation
                    {
                        start_type_ann = Some(&ann.type_annotation);
                    }
                } else {
                    let tv = decl
                        .type_annotation
                        .as_deref()
                        .map_or_else(TaintVal::default, |a| {
                            let sc = build_schema(
                                m_idx,
                                &a.type_annotation,
                                alias_maps,
                                names,
                                &mut const_labels,
                            );
                            schema_to_taint(&sc, sc.root, 0)
                        });
                    module_const_taints[m_idx].insert(id.name.to_string(), tv.clone());
                    if exported && !module.is_entry {
                        exported_const_taints[m_idx].insert(id.name.as_str(), tv);
                    }
                }
            }
        }
    }

    let mut ordered_defs = canonical_async.values().collect::<Vec<_>>();
    ordered_defs.sort_by_key(|(idx, _)| *idx);
    for (_, helper) in ordered_defs {
        fn_asts.push(FnAst {
            mod_idx: helper.module,
            func: helper.function,
            sanitizer: None,
            caps_param: helper.caps_param,
        });
    }

    let param_ty = |f: Option<&'a Function<'a>>, i: usize| {
        f?.params
            .items
            .get(i)?
            .type_annotation
            .as_ref()
            .map(|a| &a.type_annotation)
    };
    let mut declared_labels = const_labels;
    let state_schema = if eval_mode {
        ShapeSchema::default()
    } else {
        param_ty(handle_ast, 0)
            .or_else(|| param_ty(invariant_ast, 0))
            .or(start_type_ann)
            .map_or_else(ShapeSchema::default, |ty| {
                build_schema(entry_idx, ty, alias_maps, names, &mut declared_labels)
            })
    };
    let prev_state_schema = if eval_mode {
        None
    } else {
        param_ty(migrate_ast, 0)
            .map(|ty| build_schema(entry_idx, ty, alias_maps, names, &mut declared_labels))
    };
    let state_schema_hash = hash_shape_schema(&state_schema);
    let msg_param_idx = if eval_mode { 0 } else { 1 };
    let msg_schema = param_ty(handle_ast, msg_param_idx).map_or_else(ShapeSchema::default, |ty| {
        build_schema(entry_idx, ty, alias_maps, names, &mut declared_labels)
    });

    let out_schema = handle_ast
        .and_then(|handle| {
            let annotation = &handle.return_type.as_ref()?.type_annotation;
            if handle.r#async {
                promise_inner(annotation)
            } else {
                Some(annotation)
            }
        })
        .map_or_else(ShapeSchema::default, |ty| {
            build_schema(entry_idx, ty, alias_maps, names, &mut declared_labels)
        });

    let (mut caps_name, mut caps_ans_taint, mut caps_ans_schemas) =
        (None, HashMap::new(), HashMap::new());
    let caps_param_idx = if eval_mode { 1 } else { 2 };
    if let Some(h) = handle_ast
        && h.r#async
        && let Some(cp) = h.params.items.get(caps_param_idx)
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
        if fn_id as u32 == handle_fn_id
            || (entry.mod_idx == entry_idx
                && matches!(fname, "invariant" | "migrate" | "prevInvariant"))
        {
            continue;
        }
        let mut param_labels = BTreeSet::new();
        for ann in f
            .params
            .items
            .iter()
            .filter_map(|p| p.type_annotation.as_deref())
        {
            build_schema(
                entry.mod_idx,
                &ann.type_annotation,
                alias_maps,
                names,
                &mut param_labels,
            );
        }
        declared_labels.extend(param_labels.iter().cloned());
        if !param_labels.is_empty()
            && let Some(ret_ann) = &f.return_type
        {
            let mut ret_labels = BTreeSet::new();
            let ret_ty =
                promise_inner(&ret_ann.type_annotation).unwrap_or(&ret_ann.type_annotation);
            build_schema(entry.mod_idx, ret_ty, alias_maps, names, &mut ret_labels);
            declared_labels.extend(ret_labels.iter().cloned());
        }
        if let Some(info) = annotations.get(&(entry.mod_idx, f.span.start)) {
            sanitizers.push(info.clone());
            entry.sanitizer = Some(info.clone());
        }
    }

    let state_seed = schema_to_taint(&state_schema, state_schema.root, 0);
    let migrate_seed = prev_state_schema.as_ref().and_then(|prev| {
        let fn_id = fn_asts.iter().position(|entry| {
            entry.mod_idx == entry_idx
                && entry
                    .func
                    .id
                    .as_ref()
                    .is_some_and(|id| id.name == "migrate")
        })?;
        Some((fn_id, schema_to_taint(prev, prev.root, 0)))
    });
    let msg_seed = schema_to_taint(&msg_schema, msg_schema.root, 0);
    let (sanitizer_calls, handle_returns) = TaintAnalyzer::analyze(
        modules,
        &fn_asts,
        local_fns,
        &async_fn_ids,
        &module_const_taints,
        (caps_name, caps_ans_taint, &declared_labels, eval_mode),
        ((handle_fn_id as usize, state_seed, msg_seed), migrate_seed),
    );

    ProgramMeta {
        module_sources,
        state_schema,
        prev_state_schema,
        state_schema_hash,
        msg_schema,
        out_schema,
        async_handle: handle_ast.is_some_and(|handle| handle.r#async),
        declared_labels,
        sanitizers,
        sanitizer_calls,
        handle_returns,
        loops,
        await_sites,
        caps_ans_schemas,
    }
}

fn extract_caps_taint<'a>(
    mod_id: usize,
    ty: &'a TSType<'a>,
    alias_maps: &[HashMap<&'a str, AliasEntry<'a>>],
    names: &mut Names,
    declared_labels: &mut BTreeSet<String>,
    out: &mut HashMap<String, TaintVal>,
    schemas_out: &mut HashMap<String, ShapeSchema>,
) {
    let sigs: Vec<(usize, &'a TSSignature<'a>)> =
        match unwrap_alias_node(mod_id, ty, alias_maps, false) {
            (m, ResolvedNode::Type(TSType::TSTypeLiteral(lit))) => {
                lit.members.iter().map(|s| (m, s)).collect()
            }
            (m, ResolvedNode::Interface(iface)) => {
                flatten_interface_sigs(m, iface, alias_maps, 0).unwrap_or_default()
            }
            _ => return,
        };
    let mut answers = std::collections::BTreeMap::<_, Vec<_>>::new();
    for (smod, sig) in sigs {
        let (key, ret_ty) = match sig {
            TSSignature::TSMethodSignature(m) => {
                let Some(ra) = &m.return_type else {
                    continue;
                };
                (&m.key, &ra.type_annotation)
            }
            TSSignature::TSPropertySignature(p) => {
                let Some(pa) = &p.type_annotation else {
                    continue;
                };
                let (_, ResolvedNode::Type(TSType::TSFunctionType(f))) =
                    unwrap_alias_node(smod, &pa.type_annotation, alias_maps, false)
                else {
                    continue;
                };
                (&p.key, &f.return_type.type_annotation)
            }
            _ => continue,
        };
        if let Some((op_name, _)) = super::check::allow::static_key(key)
            && let Some(ans_ty) = promise_inner(ret_ty)
        {
            answers.entry(op_name).or_default().push((smod, ans_ty));
        }
    }
    for (op_name, choices) in answers {
        let schema = build_schema_choices(choices, alias_maps, names, declared_labels);
        out.insert(
            op_name.to_string(),
            schema_to_taint(&schema, schema.root, 0),
        );
        schemas_out.insert(op_name.to_string(), schema);
    }
}
