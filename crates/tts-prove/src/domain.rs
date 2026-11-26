//! Symbolic value domain, heap model, schema instantiation, and JSON counterexample materializer.

use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;

use tts_kernel::bytecode::Program;
use tts_kernel::image::Image;
use tts_kernel::message::{Literal, MessageType, Type};
use tts_kernel::names::Names;
use tts_kernel::value::{Tag, Value};

use super::smt::{SmtVal, smt_real_literal, smt_string_literal};
use tts_engine::compiler::meta::{ProgramMeta, ShapeKind, ShapeSchema};
use tts_engine::sim::synth::quote_utf16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SymVal {
    Num(String),
    Str(String),
    Bool(String),
    Null,
    Undefined,
    Obj(usize),
    Arr(usize),
    Map(usize),
    Choice {
        cond: String,
        then_val: Box<SymVal>,
        else_val: Box<SymVal>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum ElemOrigin {
    StateSchema(u32),
    MsgType(u32),
    FreshString,
    FreshNumber,
    Filled(Box<SymVal>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SymField {
    pub present: String,
    pub val: SymVal,
}

impl SymField {
    pub fn definite(val: SymVal) -> Self {
        SymField {
            present: "true".to_string(),
            val,
        }
    }

    pub fn get_val(&self) -> SymVal {
        if self.present == "true" {
            self.val.clone()
        } else {
            SymVal::Choice {
                cond: self.present.clone(),
                then_val: Box::new(self.val.clone()),
                else_val: Box::new(SymVal::Undefined),
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum SymArr {
    Exact(Vec<SymVal>),
    Symbolic {
        len_var: String,
        origin: ElemOrigin,
        writes: Vec<(String, SymVal)>,
        pushed: Vec<SymVal>,
    },
}

impl SymArr {
    pub fn sym_len_smt(&self) -> String {
        match self {
            SymArr::Exact(items) => items.len().to_string(),
            SymArr::Symbolic {
                len_var, pushed, ..
            } if pushed.is_empty() => len_var.clone(),
            SymArr::Symbolic {
                len_var, pushed, ..
            } => format!("(+ {len_var} {})", pushed.len()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SymMap {
    pub entries: Vec<(String, SymVal)>,
    pub deleted: Vec<String>,
    pub val_schema: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct SymHeap {
    pub objs: Vec<BTreeMap<u32, SymField>>,
    pub arrays: Vec<SymArr>,
    pub maps: Vec<SymMap>,
}

impl SymHeap {
    pub fn alloc_obj(&mut self, fields: BTreeMap<u32, SymField>) -> usize {
        let id = self.objs.len();
        self.objs.push(fields);
        id
    }

    pub fn alloc_arr(&mut self, arr: SymArr) -> usize {
        let id = self.arrays.len();
        self.arrays.push(arr);
        id
    }

    pub fn alloc_map(&mut self, map: SymMap) -> usize {
        let id = self.maps.len();
        self.maps.push(map);
        id
    }
}

#[derive(Clone, Debug)]
pub(super) enum JsonTpl {
    Const(String),
    Num {
        kind_var: String,
        val_var: String,
    },
    Str(String),
    Bool(String),
    ArrayExact(Vec<JsonTpl>),
    ArraySym {
        arr_id: usize,
        len_var: String,
    },
    Object(Vec<(String, Option<String>, JsonTpl)>),
    Choice {
        cond_var: String,
        then_tpl: Box<JsonTpl>,
        else_tpl: Box<JsonTpl>,
    },
    Unserializable,
}

#[derive(Clone, Debug)]
pub(super) struct FracInfo {
    pub kind_ok: String,
    pub frac_smt: String,
    pub min_i: i64,
    pub max_excl: i64,
}

impl FracInfo {
    pub fn is_int_smt(&self) -> String {
        if self.frac_smt == "0.0" {
            return self.kind_ok.clone();
        }
        let mut eqs = Vec::with_capacity((self.max_excl - self.min_i).max(0) as usize);
        for m in self.min_i..self.max_excl {
            let m_lit = if m < 0 {
                format!("(- {}.0)", -m)
            } else {
                format!("{m}.0")
            };
            eqs.push(format!("(= {} {m_lit})", self.frac_smt));
        }
        smt_and_all(&[self.kind_ok.clone(), smt_or_all(&eqs)])
    }
}

pub(super) struct SymCtx<'p> {
    pub program: &'p Program,
    pub names: &'p Names,
    pub meta: &'p ProgramMeta,
    pub z3_bin: Option<&'p std::path::Path>,
    pub(super) session: Option<&'p mut super::z3_session::Z3Session>,
    pub timeout_ms: u64,
    pub decls: String,
    pub model_vars: Vec<String>,
    next_id: usize,
    arr_elem_cache: HashMap<(usize, String), (SymVal, SymHeap)>,
    pub arr_elem_tpls: HashMap<(usize, usize), JsonTpl>,
    pub max_int_bounds: HashMap<String, i64>,
    pub num_frac_vars: HashMap<String, FracInfo>,
    pub(super) loop_certs: Vec<super::loop_inv::LoopCertEntry>,
    pub(super) loop_failures: Vec<super::loop_inv::LoopFailure>,
}

impl<'p> SymCtx<'p> {
    pub fn new(program: &'p Program, names: &'p Names, meta: &'p ProgramMeta) -> Self {
        SymCtx {
            program,
            names,
            meta,
            z3_bin: None,
            session: None,
            timeout_ms: 10_000,
            decls: String::new(),
            model_vars: Vec::new(),
            next_id: 0,
            arr_elem_cache: HashMap::new(),
            arr_elem_tpls: HashMap::new(),
            max_int_bounds: HashMap::new(),
            num_frac_vars: HashMap::new(),
            loop_certs: Vec::new(),
            loop_failures: Vec::new(),
        }
    }

    pub(super) fn with_session(
        mut self,
        session: &'p mut super::z3_session::Z3Session,
        timeout_ms: u64,
    ) -> Self {
        self.session = Some(session);
        self.timeout_ms = timeout_ms;
        self
    }

    pub fn fresh(&mut self, prefix: &str) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("{prefix}_{id}")
    }

    pub fn decl_const(&mut self, name: &str, sort: &str, record_model: bool) {
        let _ = writeln!(self.decls, "(declare-const {name} {sort})");
        if record_model {
            self.model_vars.push(name.to_string());
        }
    }

    pub fn assert_global(&mut self, expr: &str) {
        let _ = writeln!(self.decls, "(assert {expr})");
    }

    pub fn fresh_int_eq(&mut self, prefix: &str, expr: &str) -> String {
        let lv = self.fresh(prefix);
        self.decl_const(&lv, "Int", false);
        self.assert_global(&format!("(= {lv} {expr})"));
        lv
    }

    fn insert_frac(
        &mut self,
        expr: &str,
        kind_ok: String,
        frac_smt: String,
        min_i: i64,
        max_excl: i64,
    ) {
        if max_excl - min_i <= 32 {
            self.num_frac_vars.insert(
                expr.to_string(),
                FracInfo {
                    kind_ok,
                    frac_smt,
                    min_i,
                    max_excl,
                },
            );
        }
    }

    fn alloc_inst_sym_arr(
        &mut self,
        prefix: &str,
        origin: ElemOrigin,
        heap: &mut SymHeap,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let lv = self.fresh(prefix);
        self.decl_const(&lv, "Int", record_model);
        self.assert_global(&format!("(and (>= {lv} 0) (<= {lv} 4294967295))"));
        let arr_id = heap.alloc_arr(SymArr::Symbolic {
            len_var: lv.clone(),
            origin,
            writes: Vec::new(),
            pushed: Vec::new(),
        });
        (
            SymVal::Arr(arr_id),
            JsonTpl::ArraySym {
                arr_id,
                len_var: lv,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_inst_field(
        &mut self,
        prefix: &str,
        key: u32,
        name: String,
        optional: bool,
        vt: (SymVal, JsonTpl),
        record_model: bool,
        map: &mut BTreeMap<u32, SymField>,
        tpl_fields: &mut Vec<(String, Option<String>, JsonTpl)>,
    ) {
        let (v, t) = vt;
        if optional {
            let pv = self.fresh(prefix);
            self.decl_const(&pv, "Bool", record_model);
            map.insert(
                key,
                SymField {
                    present: pv.clone(),
                    val: v,
                },
            );
            tpl_fields.push((name, Some(pv), t));
        } else {
            map.insert(key, SymField::definite(v));
            tpl_fields.push((name, None, t));
        }
    }

    fn fold_union_choices(
        &mut self,
        prefix: &str,
        mut built: Vec<(SymVal, JsonTpl)>,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let Some((mut cur_v, mut cur_t)) = built.pop() else {
            return (SymVal::Undefined, JsonTpl::Unserializable);
        };
        while let Some((v, t)) = built.pop() {
            let cv = self.fresh(prefix);
            self.decl_const(&cv, "Bool", record_model);
            cur_v = SymVal::Choice {
                cond: cv.clone(),
                then_val: Box::new(v),
                else_val: Box::new(cur_v),
            };
            cur_t = JsonTpl::Choice {
                cond_var: cv,
                then_tpl: Box::new(t),
                else_tpl: Box::new(cur_t),
            };
        }
        (cur_v, cur_t)
    }

    pub fn fresh_num(
        &mut self,
        prefix: &str,
        allow_nan: bool,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let kv = self.fresh(&format!("{prefix}_nk"));
        let rv = self.fresh(&format!("{prefix}_nv"));
        self.decl_const(&kv, "Int", record_model);
        self.decl_const(&rv, "Real", record_model);
        let expr = format!("(mk-num {kv} {rv})");
        let has_hof = self
            .meta
            .loops
            .iter()
            .any(|l| l.kind == tts_engine::compiler::loop_meta::LoopKindMeta::Hof);
        if has_hof {
            let iv = self.fresh(&format!("{prefix}_ni"));
            let fv = self.fresh(&format!("{prefix}_nf"));
            self.decl_const(&iv, "Int", false);
            self.decl_const(&fv, "Real", false);
            self.assert_global(&format!(
                "(and (>= {fv} 0.0) (< {fv} 1.0) (= {rv} (+ (to_real {iv}) {fv})))"
            ));
            self.num_frac_vars.insert(
                expr.clone(),
                FracInfo {
                    kind_ok: format!("(= {kv} 0)"),
                    frac_smt: fv,
                    min_i: 0,
                    max_excl: 1,
                },
            );
        } else if !self.meta.loops.is_empty() {
            let iv = self.fresh(&format!("{prefix}_ni"));
            self.decl_const(&iv, "Int", false);
            self.assert_global(&format!("(=> (is_int {rv}) (= {rv} (to_real {iv})))"));
        }
        if allow_nan {
            self.assert_global(&format!(
                "(or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)) (= {kv} 2))"
            ));
        } else {
            self.assert_global(&format!("(or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)))"));
        }
        self.assert_global(&format!("(=> (not (= {kv} 0)) (= {rv} 0.0))"));
        (
            SymVal::Num(expr),
            JsonTpl::Num {
                kind_var: kv,
                val_var: rv,
            },
        )
    }

    pub fn lookup_frac(&self, expr: &str) -> Option<FracInfo> {
        if self.num_frac_vars.is_empty() {
            return None;
        }
        if let Some(fi) = self.num_frac_vars.get(expr) {
            return Some(fi.clone());
        }
        let c = super::interp_sym::parse_const_finite(expr)?;
        if c.fract() == 0.0 {
            Some(FracInfo {
                kind_ok: "true".to_string(),
                frac_smt: "0.0".to_string(),
                min_i: 0,
                max_excl: 1,
            })
        } else {
            None
        }
    }

    pub fn fresh_str(&mut self, prefix: &str, record_model: bool) -> (SymVal, JsonTpl) {
        let sv = self.fresh(&format!("{prefix}_s"));
        self.decl_const(&sv, "String", record_model);
        (SymVal::Str(sv.clone()), JsonTpl::Str(sv))
    }

    pub fn fresh_bool(&mut self, prefix: &str, record_model: bool) -> (SymVal, JsonTpl) {
        let bv = self.fresh(&format!("{prefix}_b"));
        self.decl_const(&bv, "Bool", record_model);
        (SymVal::Bool(bv.clone()), JsonTpl::Bool(bv))
    }

    pub fn load_image(&self, image: &Image, val: Value, heap: &mut SymHeap) -> SymVal {
        match val.tag() {
            Tag::Number => SymVal::Num(smt_real_literal(val.as_number().unwrap_or(0.0))),
            Tag::Undefined => SymVal::Undefined,
            Tag::Null => SymVal::Null,
            Tag::False => SymVal::Bool("false".to_string()),
            Tag::True => SymVal::Bool("true".to_string()),
            Tag::Str => SymVal::Str(smt_string_literal(image.units(val))),
            Tag::Arr => {
                let len = image.array_len(val);
                let items = (0..len)
                    .map(|i| self.load_image(image, image.array_item(val, i), heap))
                    .collect();
                SymVal::Arr(heap.alloc_arr(SymArr::Exact(items)))
            }
            Tag::Obj => {
                let len = image.object_len(val);
                let mut fields = BTreeMap::new();
                for i in 0..len {
                    let (k, v) = image.object_entry(val, i);
                    fields.insert(
                        k as u32,
                        SymField::definite(self.load_image(image, v, heap)),
                    );
                }
                SymVal::Obj(heap.alloc_obj(fields))
            }
            Tag::Map => {
                let pairs = image.map_entries(val);
                let entries = pairs
                    .into_iter()
                    .map(|(k, v)| {
                        let ks = smt_string_literal(image.units(k));
                        let sv = self.load_image(image, v, heap);
                        (ks, sv)
                    })
                    .collect();
                SymVal::Map(heap.alloc_map(SymMap {
                    entries,
                    deleted: Vec::new(),
                    val_schema: None,
                }))
            }
        }
    }

    pub fn instantiate_state_node(
        &mut self,
        schema: &ShapeSchema,
        node_id: u32,
        heap: &mut SymHeap,
        record_model: bool,
        depth: usize,
    ) -> (SymVal, JsonTpl) {
        self.instantiate_schema_node(schema, node_id, heap, true, record_model, depth)
    }

    pub fn instantiate_schema_node(
        &mut self,
        schema: &ShapeSchema,
        node_id: u32,
        heap: &mut SymHeap,
        allow_nan: bool,
        record_model: bool,
        depth: usize,
    ) -> (SymVal, JsonTpl) {
        if depth > 6 {
            return (SymVal::Null, JsonTpl::Const("null".to_string()));
        }
        let Some(node) = schema.nodes.get(node_id as usize) else {
            return self.fresh_num("st_any", allow_nan, record_model);
        };
        match &node.kind {
            ShapeKind::Any | ShapeKind::Number => self.fresh_num("st", allow_nan, record_model),
            ShapeKind::String => self.fresh_str("st", record_model),
            ShapeKind::Boolean => self.fresh_bool("st", record_model),
            ShapeKind::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            ShapeKind::Undefined => (SymVal::Undefined, JsonTpl::Unserializable),
            ShapeKind::Literal(lit) => literal_val_and_tpl(lit),
            ShapeKind::Tuple(items) => {
                let (vals, tpls): (Vec<_>, Vec<_>) = items
                    .iter()
                    .map(|&it| {
                        self.instantiate_schema_node(
                            schema,
                            it,
                            heap,
                            allow_nan,
                            record_model,
                            depth + 1,
                        )
                    })
                    .unzip();
                (
                    SymVal::Arr(heap.alloc_arr(SymArr::Exact(vals))),
                    JsonTpl::ArrayExact(tpls),
                )
            }
            ShapeKind::Array(elem_ty) => self.alloc_inst_sym_arr(
                "st_alen",
                ElemOrigin::StateSchema(*elem_ty),
                heap,
                record_model,
            ),
            ShapeKind::Map(val_ty) => {
                let map_id = heap.alloc_map(SymMap {
                    entries: Vec::new(),
                    deleted: Vec::new(),
                    val_schema: Some(*val_ty),
                });
                (SymVal::Map(map_id), JsonTpl::Unserializable)
            }
            ShapeKind::Object(fields) => {
                let mut map = BTreeMap::new();
                let mut tpl_fields = Vec::with_capacity(fields.len());
                for f in fields {
                    let vt = self.instantiate_schema_node(
                        schema,
                        f.ty,
                        heap,
                        allow_nan,
                        record_model,
                        depth + 1,
                    );
                    self.insert_inst_field(
                        "st_opt",
                        f.key,
                        f.name.clone(),
                        f.optional,
                        vt,
                        record_model,
                        &mut map,
                        &mut tpl_fields,
                    );
                }
                (
                    SymVal::Obj(heap.alloc_obj(map)),
                    JsonTpl::Object(tpl_fields),
                )
            }
            ShapeKind::Union(members) => {
                let built = members
                    .iter()
                    .map(|&m| {
                        self.instantiate_schema_node(
                            schema,
                            m,
                            heap,
                            allow_nan,
                            record_model,
                            depth + 1,
                        )
                    })
                    .collect();
                self.fold_union_choices("st_u", built, record_model)
            }
        }
    }

    pub fn instantiate_msg_type(
        &mut self,
        mt: &MessageType,
        ty_id: u32,
        heap: &mut SymHeap,
        record_model: bool,
        depth: usize,
    ) -> (SymVal, JsonTpl) {
        if depth > 6 {
            return (SymVal::Null, JsonTpl::Const("null".to_string()));
        }
        match &mt.types[ty_id as usize] {
            Type::Number => self.fresh_num("msg", false, record_model),
            Type::String => self.fresh_str("msg", record_model),
            Type::Boolean => self.fresh_bool("msg", record_model),
            Type::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            Type::Undefined => (SymVal::Undefined, JsonTpl::Unserializable),
            Type::Literal(lit) => literal_val_and_tpl(lit),
            Type::Tuple(elems) => {
                let (vals, tpls): (Vec<_>, Vec<_>) = elems
                    .iter()
                    .map(|&el| self.instantiate_msg_type(mt, el, heap, record_model, depth + 1))
                    .unzip();
                (
                    SymVal::Arr(heap.alloc_arr(SymArr::Exact(vals))),
                    JsonTpl::ArrayExact(tpls),
                )
            }
            Type::Array(elem_ty) => self.alloc_inst_sym_arr(
                "msg_alen",
                ElemOrigin::MsgType(*elem_ty),
                heap,
                record_model,
            ),
            Type::Object(obj) => {
                let mut map = BTreeMap::new();
                let mut tpl_fields = Vec::with_capacity(obj.fields.len());
                for f in obj.fields.iter() {
                    let key_name = String::from_utf16_lossy(self.names.units(f.key));
                    let vt = self.instantiate_msg_type(mt, f.ty, heap, record_model, depth + 1);
                    self.insert_inst_field(
                        "msg_opt",
                        f.key,
                        key_name,
                        f.optional,
                        vt,
                        record_model,
                        &mut map,
                        &mut tpl_fields,
                    );
                }
                (
                    SymVal::Obj(heap.alloc_obj(map)),
                    JsonTpl::Object(tpl_fields),
                )
            }
            Type::Union(members) => {
                let built = members
                    .iter()
                    .map(|m| self.instantiate_msg_type(mt, m.ty, heap, record_model, depth + 1))
                    .collect();
                self.fold_union_choices("msg_u", built, record_model)
            }
        }
    }

    pub fn symbolic_array_elem(
        &mut self,
        arr_id: usize,
        origin: &ElemOrigin,
        idx_int_expr: &str,
        heap: &mut SymHeap,
    ) -> SymVal {
        if let ElemOrigin::Filled(v) = origin {
            return (**v).clone();
        }
        let key = (arr_id, idx_int_expr.to_string());
        if let Some((existing, elem_heap)) = self.arr_elem_cache.get(&key) {
            return import_elem_heap(existing, elem_heap, heap);
        }
        let concrete_idx = idx_int_expr.parse::<usize>().ok();
        let mut elem_heap = SymHeap::default();
        let (val, tpl) = match origin {
            ElemOrigin::StateSchema(ty) => {
                let schema = self.meta.state_schema.clone();
                self.instantiate_state_node(&schema, *ty, &mut elem_heap, concrete_idx.is_some(), 2)
            }
            ElemOrigin::MsgType(ty) => self.instantiate_msg_type(
                &self.program.message,
                *ty,
                &mut elem_heap,
                concrete_idx.is_some(),
                2,
            ),
            ElemOrigin::FreshString => self.fresh_str("arr_s", false),
            ElemOrigin::FreshNumber => self.fresh_num("arr_n", true, false),
            ElemOrigin::Filled(_) => unreachable!(),
        };
        if let Some(ci) = concrete_idx {
            self.arr_elem_tpls.insert((arr_id, ci), tpl);
        }
        let imported = import_elem_heap(&val, &elem_heap, heap);
        self.arr_elem_cache.insert(key, (val, elem_heap));
        imported
    }

    pub fn alias_slice_elems(
        &mut self,
        src_aid: usize,
        dst_aid: usize,
        origin: &ElemOrigin,
        count: usize,
    ) {
        let mut scratch = SymHeap::default();
        for i in 0..count {
            let idx_s = i.to_string();
            let _ = self.symbolic_array_elem(src_aid, origin, &idx_s, &mut scratch);
            if let Some(entry) = self.arr_elem_cache.get(&(src_aid, idx_s.clone())).cloned() {
                self.arr_elem_cache.insert((dst_aid, idx_s), entry);
            }
        }
    }
}

fn rebase_elem_val(val: &SymVal, bo: usize, ba: usize, bm: usize) -> SymVal {
    match val {
        SymVal::Obj(o) => SymVal::Obj(o + bo),
        SymVal::Arr(a) => SymVal::Arr(a + ba),
        SymVal::Map(m) => SymVal::Map(m + bm),
        SymVal::Choice {
            cond,
            then_val,
            else_val,
        } => SymVal::Choice {
            cond: cond.clone(),
            then_val: Box::new(rebase_elem_val(then_val, bo, ba, bm)),
            else_val: Box::new(rebase_elem_val(else_val, bo, ba, bm)),
        },
        other => other.clone(),
    }
}

fn import_elem_heap(val: &SymVal, elem_heap: &SymHeap, dst: &mut SymHeap) -> SymVal {
    if elem_heap.objs.is_empty() && elem_heap.arrays.is_empty() && elem_heap.maps.is_empty() {
        return val.clone();
    }
    let (bo, ba, bm) = (dst.objs.len(), dst.arrays.len(), dst.maps.len());
    for obj in &elem_heap.objs {
        let rebased = obj
            .iter()
            .map(|(&k, f)| {
                (
                    k,
                    SymField {
                        present: f.present.clone(),
                        val: rebase_elem_val(&f.val, bo, ba, bm),
                    },
                )
            })
            .collect();
        dst.objs.push(rebased);
    }
    for arr in &elem_heap.arrays {
        let rebased = match arr {
            SymArr::Exact(items) => SymArr::Exact(
                items
                    .iter()
                    .map(|it| rebase_elem_val(it, bo, ba, bm))
                    .collect(),
            ),
            SymArr::Symbolic {
                len_var,
                origin,
                writes,
                pushed,
            } => SymArr::Symbolic {
                len_var: len_var.clone(),
                origin: origin.clone(),
                writes: writes
                    .iter()
                    .map(|(k, v)| (k.clone(), rebase_elem_val(v, bo, ba, bm)))
                    .collect(),
                pushed: pushed
                    .iter()
                    .map(|v| rebase_elem_val(v, bo, ba, bm))
                    .collect(),
            },
        };
        dst.arrays.push(rebased);
    }
    for map in &elem_heap.maps {
        dst.maps.push(SymMap {
            entries: map
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), rebase_elem_val(v, bo, ba, bm)))
                .collect(),
            deleted: map.deleted.clone(),
            val_schema: map.val_schema,
        });
    }
    rebase_elem_val(val, bo, ba, bm)
}

fn literal_val_and_tpl(lit: &Literal) -> (SymVal, JsonTpl) {
    match lit {
        Literal::Number(n) => {
            let json = if n.is_infinite() {
                if n.is_sign_positive() {
                    "1e400".to_string()
                } else {
                    "-1e400".to_string()
                }
            } else {
                tts_engine::engine::number::format_f64(*n)
            };
            (SymVal::Num(smt_real_literal(*n)), JsonTpl::Const(json))
        }
        Literal::Text(units) => (
            SymVal::Str(smt_string_literal(units)),
            JsonTpl::Const(quote_utf16(units)),
        ),
        Literal::Bool(b) => {
            let s = if *b { "true" } else { "false" };
            (SymVal::Bool(s.to_string()), JsonTpl::Const(s.to_string()))
        }
        Literal::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
    }
}

pub(super) fn materialize_tpl(
    tpl: &JsonTpl,
    model: &HashMap<String, SmtVal>,
    arr_elems: &HashMap<(usize, usize), JsonTpl>,
) -> Option<String> {
    match tpl {
        JsonTpl::Unserializable => None,
        JsonTpl::Const(s) => Some(s.clone()),
        JsonTpl::Bool(v) => Some(
            if matches!(model.get(v), Some(SmtVal::Bool(true))) {
                "true"
            } else {
                "false"
            }
            .to_string(),
        ),
        JsonTpl::Str(v) => {
            let raw = match model.get(v) {
                Some(SmtVal::Str(s)) => s.as_str(),
                _ => "",
            };
            Some(quote_utf16(&raw.encode_utf16().collect::<Vec<u16>>()))
        }
        JsonTpl::Num { kind_var, val_var } => {
            match model.get(kind_var) {
                Some(SmtVal::Int(2)) => return None,
                Some(SmtVal::Int(1)) => return Some("1e400".to_string()),
                Some(SmtVal::Int(-1)) => return Some("-1e400".to_string()),
                _ => {}
            }
            let r = match model.get(val_var) {
                Some(SmtVal::Real(f)) => *f,
                Some(SmtVal::Int(i)) => *i as f64,
                _ => 0.0,
            };
            r.is_finite()
                .then(|| tts_engine::engine::number::format_f64(r))
        }
        JsonTpl::ArrayExact(items) => {
            let mut parts = Vec::with_capacity(items.len());
            for item in items {
                parts.push(materialize_tpl(item, model, arr_elems)?);
            }
            Some(format!("[{}]", parts.join(",")))
        }
        JsonTpl::ArraySym { arr_id, len_var } => {
            let len = match model.get(len_var) {
                Some(SmtVal::Int(i)) if *i >= 0 => (*i as usize).min(24),
                _ => 0,
            };
            let mut parts = Vec::with_capacity(len);
            for i in 0..len {
                if let Some(et) = arr_elems.get(&(*arr_id, i)) {
                    parts.push(materialize_tpl(et, model, arr_elems)?);
                } else {
                    parts.push("0".to_string());
                }
            }
            Some(format!("[{}]", parts.join(",")))
        }
        JsonTpl::Object(fields) => {
            let mut kvs = Vec::new();
            for (k, opt_var, ft) in fields {
                if let Some(pv) = opt_var
                    && !matches!(model.get(pv), Some(SmtVal::Bool(true)))
                {
                    continue;
                }
                let fv = materialize_tpl(ft, model, arr_elems)?;
                let key_units: Vec<u16> = k.encode_utf16().collect();
                kvs.push(format!("{}:{fv}", quote_utf16(&key_units)));
            }
            Some(format!("{{{}}}", kvs.join(",")))
        }
        JsonTpl::Choice {
            cond_var,
            then_tpl,
            else_tpl,
        } => {
            if matches!(model.get(cond_var), Some(SmtVal::Bool(true))) {
                materialize_tpl(then_tpl, model, arr_elems)
            } else {
                materialize_tpl(else_tpl, model, arr_elems)
            }
        }
    }
}

pub(super) fn flatten_choices(val: &SymVal) -> Vec<(Vec<String>, SymVal)> {
    match val {
        SymVal::Choice {
            cond,
            then_val,
            else_val,
        } => {
            let mut out = Vec::new();
            let neg = smt_not(cond);
            for (c, branch) in [(cond.as_str(), &**then_val), (neg.as_str(), &**else_val)] {
                if c != "false" {
                    for (mut cs, v) in flatten_choices(branch) {
                        if c != "true" {
                            cs.insert(0, c.to_string());
                        }
                        out.push((cs, v));
                    }
                }
            }
            out
        }
        leaf => vec![(Vec::new(), leaf.clone())],
    }
}

pub(super) fn branch_choices(
    base: &super::interp_sym::PathState,
    val: &SymVal,
) -> Vec<(super::interp_sym::PathState, SymVal)> {
    flatten_choices(val)
        .into_iter()
        .filter_map(|(cs, leaf)| {
            let mut st = base.clone();
            push_conds(&mut st.conds, &cs).then_some((st, leaf))
        })
        .collect()
}

pub(super) fn smt_not(b: &str) -> String {
    if b == "true" {
        "false".to_string()
    } else if b == "false" {
        "true".to_string()
    } else if let Some(inner) = b.strip_prefix("(not ").and_then(|s| s.strip_suffix(')')) {
        inner.to_string()
    } else {
        format!("(not {b})")
    }
}

fn smt_join_bool(op: &str, ident: &str, absorb: &str, items: &[String]) -> String {
    let mut kept = Vec::new();
    for item in items {
        if item == absorb {
            return absorb.to_string();
        }
        if item != ident && !kept.contains(item) {
            kept.push(item.clone());
        }
    }
    match kept.as_slice() {
        [] => ident.to_string(),
        [only] => only.clone(),
        many => format!("({op} {})", many.join(" ")),
    }
}

pub(super) fn smt_and_all(conds: &[String]) -> String {
    smt_join_bool("and", "true", "false", conds)
}

pub(super) fn smt_or_all(disjuncts: &[String]) -> String {
    smt_join_bool("or", "false", "true", disjuncts)
}

pub(super) fn push_conds(target: &mut Vec<String>, extra: &[String]) -> bool {
    for c in extra {
        if c == "false" {
            return false;
        }
        if c != "true" {
            if target.iter().any(|existing| existing == &smt_not(c)) {
                return false;
            }
            if !target.contains(c) {
                target.push(c.clone());
            }
        }
    }
    true
}

pub(super) fn sym_truthy(val: &SymVal) -> String {
    match val {
        SymVal::Undefined | SymVal::Null => "false".to_string(),
        SymVal::Bool(b) => b.clone(),
        SymVal::Obj(_) | SymVal::Arr(_) | SymVal::Map(_) => "true".to_string(),
        SymVal::Str(s) => {
            if s == "\"\"" {
                "false".to_string()
            } else if s.starts_with('"') && s.ends_with('"') && s.len() > 2 {
                "true".to_string()
            } else {
                format!("(not (= {s} \"\"))")
            }
        }
        SymVal::Num(n) => {
            if n == "num-nan" {
                "false".to_string()
            } else if let Some(f) = super::interp_sym::parse_const_finite(n) {
                (f != 0.0).to_string()
            } else {
                format!("(num-truthy {n})")
            }
        }
        SymVal::Choice { .. } => unreachable!("flattened before sym_truthy"),
    }
}

pub(super) fn sym_equal(a: &SymVal, b: &SymVal) -> String {
    let rem1_int = |z: &str, rem: &str| {
        (super::interp_sym::parse_const_finite(z) == Some(0.0))
            .then(|| rem.strip_prefix("(num-rem1 ")?.strip_suffix(')'))
            .flatten()
            .map(|inner| format!("(num-is-int {inner})"))
    };
    match (a, b) {
        (SymVal::Undefined, SymVal::Undefined) | (SymVal::Null, SymVal::Null) => "true".to_string(),
        (SymVal::Obj(x), SymVal::Obj(y))
        | (SymVal::Arr(x), SymVal::Arr(y))
        | (SymVal::Map(x), SymVal::Map(y)) => (x == y).to_string(),
        (SymVal::Bool(x), SymVal::Bool(y)) => {
            if x == y {
                "true".to_string()
            } else if (x == "true" && y == "false") || (x == "false" && y == "true") {
                "false".to_string()
            } else {
                format!("(= {x} {y})")
            }
        }
        (SymVal::Str(x), SymVal::Str(y)) => {
            if x == y {
                "true".to_string()
            } else if x.starts_with('"') && y.starts_with('"') {
                "false".to_string()
            } else {
                format!("(= {x} {y})")
            }
        }
        (SymVal::Num(x), SymVal::Num(y)) => {
            if x == "num-nan" || y == "num-nan" {
                "false".to_string()
            } else if let Some(s) = rem1_int(y, x).or_else(|| rem1_int(x, y)) {
                s
            } else if let (Some(fx), Some(fy)) = (
                super::interp_sym::parse_const_finite(x),
                super::interp_sym::parse_const_finite(y),
            ) {
                (fx == fy).to_string()
            } else {
                format!("(num-eq {x} {y})")
            }
        }
        _ => "false".to_string(),
    }
}

fn sym_add_sub(ctx: &mut SymCtx<'_>, x: &str, y: &str, is_sub: bool) -> String {
    match (
        super::interp_sym::parse_const_finite(x),
        super::interp_sym::parse_const_finite(y),
    ) {
        (Some(fx), Some(fy)) => return smt_real_literal(if is_sub { fx - fy } else { fx + fy }),
        (Some(0.0), None) if !is_sub => return y.to_string(),
        (_, Some(0.0)) => return x.to_string(),
        _ => {}
    }
    let op = if is_sub { "num-sub" } else { "num-add" };
    let out = format!("({op} {x} {y})");
    if let (Some(fa), Some(fb)) = (ctx.lookup_frac(x), ctx.lookup_frac(y)) {
        let (frac_smt, min_i, max_excl) = if fb.frac_smt == "0.0" {
            (fa.frac_smt, fa.min_i, fa.max_excl)
        } else if fa.frac_smt == "0.0" {
            if is_sub {
                (format!("(- {})", fb.frac_smt), -fb.max_excl, 1 - fb.min_i)
            } else {
                (fb.frac_smt, fb.min_i, fb.max_excl)
            }
        } else if is_sub {
            (
                format!("(- {} {})", fa.frac_smt, fb.frac_smt),
                fa.min_i - fb.max_excl,
                fa.max_excl - fb.min_i,
            )
        } else {
            (
                format!("(+ {} {})", fa.frac_smt, fb.frac_smt),
                fa.min_i + fb.min_i,
                fa.max_excl + fb.max_excl,
            )
        };
        ctx.insert_frac(
            &out,
            smt_and_all(&[fa.kind_ok, fb.kind_ok]),
            frac_smt,
            min_i,
            max_excl,
        );
    }
    out
}

pub(super) fn sym_add(ctx: &mut SymCtx<'_>, x: &str, y: &str) -> String {
    sym_add_sub(ctx, x, y, false)
}

pub(super) fn sym_sub(ctx: &mut SymCtx<'_>, x: &str, y: &str) -> String {
    sym_add_sub(ctx, x, y, true)
}

pub(super) fn sym_mul(ctx: &mut SymCtx<'_>, x: &str, y: &str) -> String {
    let fx = super::interp_sym::parse_const_finite(x);
    let fy = super::interp_sym::parse_const_finite(y);
    if let (Some(a), Some(b)) = (fx, fy) {
        return smt_real_literal(a * b);
    }
    let const_other = fx.map(|c| (c, y)).or_else(|| fy.map(|c| (c, x)));
    if let Some((c, other)) = const_other {
        if c == 0.0 {
            return format!("(ite (= (nkind {other}) 0) (num-finite 0.0) num-nan)");
        }
        if c == 1.0 {
            return other.to_string();
        }
        if c == -1.0 {
            return format!("(num-neg {other})");
        }
        let c_smt = smt_real_literal(c);
        if let Some(c_real) = c_smt
            .strip_prefix("(num-finite ")
            .and_then(|r| r.strip_suffix(')'))
        {
            let inf_arm = if c > 0.0 {
                other.to_string()
            } else {
                format!("(num-neg {other})")
            };
            let out = format!(
                "(ite (= (nkind {other}) 0) (mk-num 0 (* {c_real} (nval {other}))) {inf_arm})"
            );
            if c.fract() == 0.0
                && c.abs() <= 16.0
                && let Some(fo) = ctx.lookup_frac(other)
            {
                let ci = c as i64;
                let (frac_smt, min_i, max_excl) = if fo.frac_smt == "0.0" {
                    ("0.0".to_string(), 0, 1)
                } else if ci > 0 {
                    (
                        format!("(* {ci}.0 {})", fo.frac_smt),
                        ci * fo.min_i,
                        ci * fo.max_excl,
                    )
                } else {
                    (
                        format!("(* (- {}.0) {})", -ci, fo.frac_smt),
                        ci * fo.max_excl,
                        ci * fo.min_i + 1,
                    )
                };
                ctx.insert_frac(&out, fo.kind_ok, frac_smt, min_i, max_excl);
            }
            return out;
        }
    }
    format!("(num-mul {x} {y})")
}
