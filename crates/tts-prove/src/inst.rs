use std::collections::{BTreeMap, HashMap};

use tts_engine::compiler::meta::{ShapeKind, ShapeSchema};
use tts_kernel::message::{MessageType, Type};

use crate::domain::SymCtx;
use crate::smt::{SmtVal, smt_string_literal};
use crate::types::{
    ElemOrigin, InstSource, IntConstraint, JsonTpl, OpenObjKind, ShapeSource, SymArr, SymField,
    SymHeap, SymMap, SymObj, SymVal,
};

impl SymCtx<'_> {
    fn fresh_str_tpl(&mut self, prefix: &str, record_model: bool) -> (SymVal, JsonTpl) {
        let sv = self.fresh_const(&format!("{prefix}_s"), "String", record_model);
        (SymVal::Str(sv.clone()), JsonTpl::Str(sv))
    }

    fn fresh_bool_tpl(&mut self, prefix: &str, record_model: bool) -> (SymVal, JsonTpl) {
        let bv = self.fresh_const(&format!("{prefix}_b"), "Bool", record_model);
        (SymVal::Bool(bv.clone()), JsonTpl::Bool(bv))
    }

    fn alloc_inst_sym_arr(
        &mut self,
        prefix: &str,
        origin: ElemOrigin,
        heap: &mut SymHeap,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let lv = self.fresh_const(prefix, "Int", record_model);
        self.assert_global(&format!("(and (>= {lv} 0) (<= {lv} 4294967295))"));
        let arr_id = heap.alloc_arr(SymArr::symbolic(lv.clone(), origin));
        (
            SymVal::Arr(arr_id),
            JsonTpl::ArraySym {
                arr_id,
                len_var: lv,
            },
        )
    }

    fn inst_tuple(items: Vec<(SymVal, JsonTpl)>, heap: &mut SymHeap) -> (SymVal, JsonTpl) {
        let (vals, tpls): (Vec<_>, Vec<_>) = items.into_iter().unzip();
        (
            SymVal::Arr(heap.alloc_arr(SymArr::Exact(vals))),
            JsonTpl::ArrayExact(tpls),
        )
    }

    fn inst_object(
        &mut self,
        prefix: &str,
        fields: Vec<(u32, String, bool, (SymVal, JsonTpl))>,
        heap: &mut SymHeap,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let (mut map, mut tpl_fields) = (BTreeMap::new(), Vec::with_capacity(fields.len()));
        for (key, name, optional, (val, t)) in fields {
            let opt_var = optional.then(|| self.fresh_const(prefix, "Bool", record_model));
            let present = opt_var.clone().unwrap_or_else(|| "true".to_string());
            map.insert(key, SymField { present, val });
            tpl_fields.push((name, opt_var, t));
        }
        (
            SymVal::Obj(heap.alloc_obj(map)),
            JsonTpl::Object(tpl_fields),
        )
    }

    fn open_object(
        &mut self,
        (value, tpl): (SymVal, JsonTpl),
        origin: ElemOrigin,
        heap: &mut SymHeap,
        record_model: bool,
        conds: &[String],
    ) -> (SymVal, JsonTpl) {
        let (SymVal::Obj(oid), JsonTpl::Object(fields)) = (value, tpl) else {
            unreachable!()
        };
        let extra_count = self.fresh_const("open_count", "Int", false);
        self.assert_global(&format!(
            "(and (>= {extra_count} 0) (<= {extra_count} 4294967295))"
        ));
        let present = self.fresh_const("open_sample", "Bool", record_model);
        self.assert_global(&format!("(=> {present} (> {extra_count} 0))"));
        let (SymVal::Str(key), key_tpl) = self.fresh_str_tpl("open_key", record_model) else {
            unreachable!()
        };
        for (name, _, _) in &fields {
            let literal = smt_string_literal(&name.encode_utf16().collect::<Vec<_>>());
            self.assert_global(&format!("(distinct {key} {literal})"));
        }
        for name in [
            "__proto__",
            "constructor",
            "prototype",
            "__defineGetter__",
            "__defineSetter__",
            "__lookupGetter__",
            "__lookupSetter__",
            "__tts_map",
            "__tts_set",
            "__tts_state",
            "__tts_seq",
            "__tts_frames",
        ] {
            let literal = smt_string_literal(&name.encode_utf16().collect::<Vec<_>>());
            self.assert_global(&format!("(distinct {key} {literal})"));
        }
        let mut sample_conds = conds.to_vec();
        sample_conds.push(present.clone());
        let (val, extra_tpl) = self.instantiate_elem(&origin, heap, record_model, &sample_conds);
        let obj = heap.object_mut(oid);
        obj.open_kind = Some(OpenObjKind::FromEntries(origin, extra_count));
        obj.open_presence = Some(self.fresh_key_predicate());
        obj.dyn_entries.push((
            key,
            SymField {
                present: present.clone(),
                val,
            },
        ));
        let tpl = JsonTpl::OpenObject {
            fields,
            extra: Box::new((present, key_tpl, extra_tpl)),
        };
        (SymVal::Obj(oid), tpl)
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
            let cv = self.fresh_const(prefix, "Bool", record_model);
            cur_v = SymVal::choice(cv.clone(), v, cur_v);
            cur_t = JsonTpl::Choice {
                cond_var: cv,
                then_tpl: Box::new(t),
                else_tpl: Box::new(cur_t),
            };
        }
        (cur_v, cur_t)
    }

    pub(crate) fn instantiate(
        &mut self,
        src: InstSource,
        heap: &mut SymHeap,
        record_model: bool,
        scope: (usize, &[String]),
    ) -> (SymVal, JsonTpl) {
        let (source, node) = match src {
            InstSource::State(node) => (ShapeSource::State, Some(node)),
            InstSource::PrevState(node) => (ShapeSource::PrevState, Some(node)),
            InstSource::CapAns(op) => (ShapeSource::Cap(op), None),
            InstSource::Msg(ty) => {
                return self.instantiate_msg_type(
                    &self.env.program.message,
                    ty,
                    heap,
                    record_model,
                    scope,
                );
            }
        };
        let Some(schema) = source.schema(self.env.meta) else {
            return (SymVal::Undefined, JsonTpl::Unserializable);
        };
        self.instantiate_schema_node(
            (source, schema),
            node.unwrap_or(schema.root),
            heap,
            record_model,
            scope,
        )
    }

    fn instantiate_schema_node(
        &mut self,
        (source, schema): (ShapeSource, &ShapeSchema),
        node_id: u32,
        heap: &mut SymHeap,
        record_model: bool,
        scope: (usize, &[String]),
    ) -> (SymVal, JsonTpl) {
        let (depth, conds) = scope;
        if self.instantiation_bound(depth, conds) {
            return (SymVal::Null, JsonTpl::Unserializable);
        }
        let Some(node) = schema.nodes.get(node_id as usize) else {
            return (
                self.instantiate_elem(&ElemOrigin::JsonVal(depth), heap, false, conds)
                    .0,
                JsonTpl::Unserializable,
            );
        };
        let next = depth + 1;
        let mut child = |id: u32, h: &mut SymHeap| {
            self.instantiate_schema_node((source, schema), id, h, record_model, (next, conds))
        };
        match &node.kind {
            ShapeKind::Any => {
                let value = self
                    .instantiate_elem(&ElemOrigin::JsonVal(depth), heap, false, conds)
                    .0;
                let absent = self.fresh_decl("unknown_undef", "Bool");
                (
                    SymVal::choice(absent, SymVal::Undefined, value),
                    JsonTpl::Unserializable,
                )
            }
            ShapeKind::Number => {
                self.fresh_num_tpl("st", !matches!(source, ShapeSource::Cap(_)), record_model)
            }
            ShapeKind::String => self.fresh_str_tpl("st", record_model),
            ShapeKind::Boolean => self.fresh_bool_tpl("st", record_model),
            ShapeKind::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            ShapeKind::Undefined => (SymVal::Undefined, JsonTpl::Undefined),
            ShapeKind::Literal(lit) => crate::num_ieee::literal_val_and_tpl(lit),
            ShapeKind::Tuple(items) => {
                let built = items.iter().map(|&it| child(it, heap)).collect();
                Self::inst_tuple(built, heap)
            }
            ShapeKind::Array(elem_ty) => self.alloc_inst_sym_arr(
                "st_alen",
                ElemOrigin::Shape(source, *elem_ty, next),
                heap,
                record_model,
            ),
            ShapeKind::Map(ty) | ShapeKind::Set(ty) => {
                let is_map = matches!(node.kind, ShapeKind::Map(_));
                let origin = ElemOrigin::Shape(source, *ty, next);
                self.inst_collection(origin, is_map, heap, record_model, conds)
            }
            ShapeKind::Object { fields, rest } => {
                let built = fields
                    .iter()
                    .map(|f| (f.key, f.name.clone(), f.optional, child(f.ty, heap)))
                    .collect();
                let object = self.inst_object("st_opt", built, heap, record_model);
                if let Some(rest) = rest {
                    self.open_object(
                        object,
                        ElemOrigin::Shape(source, *rest, next),
                        heap,
                        record_model,
                        conds,
                    )
                } else {
                    object
                }
            }
            ShapeKind::Union(members) => {
                let built = members.iter().map(|&m| child(m, heap)).collect();
                self.fold_union_choices("st_u", built, record_model)
            }
        }
    }

    fn inst_collection(
        &mut self,
        origin: ElemOrigin,
        is_map: bool,
        heap: &mut SymHeap,
        record_model: bool,
        conds: &[String],
    ) -> (SymVal, JsonTpl) {
        let (SymVal::Str(key), key_tpl) = self.fresh_str_tpl("collection_key", record_model) else {
            unreachable!()
        };
        let present = self.fresh_const("collection_sample", "Bool", record_model);
        let mut when_present = conds.to_vec();
        when_present.push(present.clone());
        let (value, value_tpl) = if is_map {
            self.instantiate_elem(&origin, heap, record_model, &when_present)
        } else {
            (SymVal::Undefined, JsonTpl::Undefined)
        };
        let abstract_only = heap.alloc_map(SymMap {
            val_origin: Some(origin.clone()),
            ..SymMap::empty(Some(u32::MAX))
        });
        let sampled = heap.alloc_map(SymMap {
            val_origin: Some(origin),
            entries: vec![(key, value)],
            ..SymMap::empty(Some(u32::MAX))
        });
        let v = if is_map {
            SymVal::choice(
                present.clone(),
                SymVal::Map(sampled),
                SymVal::Map(abstract_only),
            )
        } else {
            SymVal::choice(
                present.clone(),
                SymVal::Set(sampled),
                SymVal::Set(abstract_only),
            )
        };
        let tpl = JsonTpl::Collection {
            is_map,
            row: Box::new((present, key_tpl, value_tpl)),
        };
        (v, tpl)
    }

    fn instantiate_msg_type(
        &mut self,
        mt: &MessageType,
        ty_id: u32,
        heap: &mut SymHeap,
        record_model: bool,
        scope: (usize, &[String]),
    ) -> (SymVal, JsonTpl) {
        let (depth, conds) = scope;
        if self.instantiation_bound(depth, conds) {
            return (SymVal::Null, JsonTpl::Unserializable);
        }
        let next = depth + 1;
        let names = self.env.names;
        let mut child = |id: u32, h: &mut SymHeap| {
            self.instantiate_msg_type(mt, id, h, record_model, (next, conds))
        };
        match &mt.types[ty_id as usize] {
            Type::Number => self.fresh_num_tpl("msg", false, record_model),
            Type::String => self.fresh_str_tpl("msg", record_model),
            Type::Boolean => self.fresh_bool_tpl("msg", record_model),
            Type::Null => (SymVal::Null, JsonTpl::Const("null".to_string())),
            Type::Undefined => (SymVal::Undefined, JsonTpl::Undefined),
            Type::Literal(lit) => crate::num_ieee::literal_val_and_tpl(lit),
            Type::Tuple(elems) => {
                let built = elems.iter().map(|&el| child(el, heap)).collect();
                Self::inst_tuple(built, heap)
            }
            Type::Array(elem_ty) => self.alloc_inst_sym_arr(
                "msg_alen",
                ElemOrigin::MsgType(*elem_ty, next),
                heap,
                record_model,
            ),
            Type::Object(obj) => {
                let built = obj
                    .fields
                    .iter()
                    .map(|f| {
                        let name = String::from_utf16_lossy(names.units(f.key));
                        (f.key, name, f.optional, child(f.ty, heap))
                    })
                    .collect();
                let object = self.inst_object("msg_opt", built, heap, record_model);
                if let Some(rest) = obj.rest {
                    self.open_object(
                        object,
                        ElemOrigin::MsgType(rest, next),
                        heap,
                        record_model,
                        conds,
                    )
                } else {
                    object
                }
            }
            Type::Map(value) => self.inst_collection(
                ElemOrigin::MsgType(*value, next),
                true,
                heap,
                record_model,
                conds,
            ),
            Type::Set => {
                self.inst_collection(ElemOrigin::FreshString, false, heap, record_model, conds)
            }
            Type::Union(members) => {
                let built = members.iter().map(|m| child(m.ty, heap)).collect();
                self.fold_union_choices("msg_u", built, record_model)
            }
        }
    }

    pub(crate) fn materialize(
        &self,
        tpl: &JsonTpl,
        model: &HashMap<String, SmtVal>,
    ) -> Option<String> {
        crate::num_ieee::materialize_tpl(tpl, model, &self.t.arr_elem_tpls)
    }

    pub(crate) fn fresh_num(&mut self, prefix: &str, allow_nan: bool) -> SymVal {
        self.fresh_num_tpl(prefix, allow_nan, false).0
    }

    fn fresh_num_tpl(
        &mut self,
        prefix: &str,
        allow_nan: bool,
        record_model: bool,
    ) -> (SymVal, JsonTpl) {
        let kv = self.fresh_const(&format!("{prefix}_nk"), "Int", record_model);
        let rv = self.fresh_const(&format!("{prefix}_nv"), "Real", record_model);
        let zv = self.fresh_const(&format!("{prefix}_nz"), "Bool", record_model);
        let expr = format!("(mk-num {kv} {rv} {zv})");
        self.assert_global(&crate::num_ieee::input_constraint(&kv, &rv, &zv));
        if record_model {
            self.t.integer_inputs.push(format!(
                "(and (= {kv} 0) (is_int {rv}) (<= (- 2147483648.0) {rv}) (<= {rv} 2147483647.0))"
            ));
        }
        if self.use_frac_decomp {
            let iv = self.fresh_decl(&format!("{prefix}_ni"), "Int");
            let fv = self.fresh_decl(&format!("{prefix}_nf"), "Real");
            self.assert_global(&format!(
                "(and (>= {fv} 0.0) (< {fv} 1.0) (= {rv} (+ (to_real {iv}) {fv})))"
            ));
            self.insert_frac(&expr, format!("(= {kv} 0)"), fv, 0, 1);
        } else if !self.env.meta.loops.is_empty() {
            let iv = self.fresh_decl(&format!("{prefix}_ni"), "Int");
            self.assert_global(&format!("(=> (is_int {rv}) (= {rv} (to_real {iv})))"));
        }
        let nan_arm = if allow_nan { " (= {kv} 2)" } else { "" };
        let kinds = format!(
            "(or (= {kv} 0) (= {kv} 1) (= {kv} (- 1)){})",
            nan_arm.replace("{kv}", &kv)
        );
        self.assert_global(&format!("(and {kinds} (=> (not (= {kv} 0)) (= {rv} 0.0)))"));
        (
            SymVal::Num(expr),
            JsonTpl::Num {
                kind_var: kv,
                val_var: rv,
                neg_zero_var: zv,
            },
        )
    }

    fn instantiation_bound(&mut self, depth: usize, conds: &[String]) -> bool {
        if depth <= 6 {
            return false;
        }
        self.t.inst_unwinds.push(conds.to_vec());
        true
    }

    pub(crate) fn take_inst_unwinds(&mut self) -> Vec<Vec<String>> {
        std::mem::take(&mut self.t.inst_unwinds)
    }

    pub(crate) fn symbolic_array_elem(
        &mut self,
        arr_id: usize,
        arr: &SymArr,
        idx_int_expr: Option<&str>,
        heap: &mut SymHeap,
        conds: &[String],
    ) -> SymVal {
        let SymArr::Symbolic {
            origin,
            epoch,
            len_var,
            ..
        } = arr
        else {
            return SymVal::Undefined;
        };
        if matches!(
            origin,
            ElemOrigin::Filled(_)
                | ElemOrigin::Values(_)
                | ElemOrigin::Union(_)
                | ElemOrigin::Entry(..)
        ) {
            return self.instantiate_elem(origin, heap, false, conds).0;
        }
        let idx_key = match idx_int_expr {
            Some(s) => s.to_string(),
            None => self.fresh("arr_i"),
        };
        let key = (arr_id, *epoch, len_var.clone(), idx_key);
        if let Some((existing, elem_heap)) = self.t.arr_elem_cache.get(&key) {
            return heap.import_elem(existing, elem_heap);
        }
        let concrete_idx = key.3.parse::<usize>().ok();
        let mut elem_heap = SymHeap::default();
        let prior_unwinds = self.t.inst_unwinds.len();
        let (val, tpl) =
            self.instantiate_elem(origin, &mut elem_heap, concrete_idx.is_some(), conds);
        if let Some(ci) = concrete_idx {
            self.t.arr_elem_tpls.insert((arr_id, ci), tpl);
        }
        let imported = heap.import_elem(&val, &elem_heap);
        if self.t.inst_unwinds.len() == prior_unwinds {
            self.t.arr_elem_cache.insert(key, (val, elem_heap));
        }
        imported
    }

    pub(crate) fn fold_choices(&mut self, prefix: &str, mut values: Vec<SymVal>) -> SymVal {
        let mut out = values.pop().unwrap_or(SymVal::Undefined);
        for value in values.into_iter().rev() {
            out = SymVal::choice(self.fresh_decl(prefix, "Bool"), value, out);
        }
        out
    }

    pub(crate) fn instantiate_elem(
        &mut self,
        origin: &ElemOrigin,
        heap: &mut SymHeap,
        record_model: bool,
        conds: &[String],
    ) -> (SymVal, JsonTpl) {
        match origin {
            ElemOrigin::Shape(source, ty, depth) => {
                let Some(schema) = source.schema(self.env.meta) else {
                    self.t.inst_unwinds.push(conds.to_vec());
                    return (SymVal::Undefined, JsonTpl::Unserializable);
                };
                self.instantiate_schema_node(
                    (*source, schema),
                    *ty,
                    heap,
                    record_model,
                    (*depth, conds),
                )
            }
            ElemOrigin::MsgType(ty, depth) => {
                self.instantiate(InstSource::Msg(*ty), heap, record_model, (*depth, conds))
            }
            ElemOrigin::FreshString => self.fresh_str_tpl("arr_s", false),
            ElemOrigin::FreshBool => self.fresh_bool_tpl("arr_b", false),
            ElemOrigin::FreshNumber => self.fresh_num_tpl("arr_n", true, false),
            ElemOrigin::OpaqueTuple => {
                self.t.inst_unwinds.push(conds.to_vec());
                (SymVal::Undefined, JsonTpl::Unserializable)
            }
            ElemOrigin::Filled(v) => ((**v).clone(), JsonTpl::Unserializable),
            ElemOrigin::Values(items) => (
                self.fold_choices("elem_value", items.clone()),
                JsonTpl::Unserializable,
            ),
            ElemOrigin::Union(origins) => {
                let values = origins
                    .iter()
                    .map(|o| self.instantiate_elem(o, heap, false, conds).0)
                    .collect();
                (
                    self.fold_choices("elem_union", values),
                    JsonTpl::Unserializable,
                )
            }
            ElemOrigin::Entry(value, numeric) => {
                let key = if *numeric {
                    self.fresh_num_tpl("entry_index", false, false)
                } else {
                    self.fresh_str_tpl("entry_key", false)
                };
                let val = self.instantiate_elem(value, heap, false, conds);
                Self::inst_tuple(vec![key, val], heap)
            }
            ElemOrigin::JsonVal(depth) if self.instantiation_bound(*depth, conds) => {
                (SymVal::Null, JsonTpl::Unserializable)
            }
            ElemOrigin::JsonVal(depth) => {
                let array = self
                    .alloc_inst_sym_arr("json_len", ElemOrigin::JsonVal(depth + 1), heap, false)
                    .0;
                let object = SymVal::Obj(heap.alloc_sym_obj(SymObj {
                    open_kind: Some(OpenObjKind::Json(depth + 1)),
                    open_presence: Some(self.fresh_key_predicate()),
                    ..SymObj::default()
                }));
                let variants = vec![
                    SymVal::Null,
                    self.fresh_bool_tpl("json_b", false).0,
                    self.fresh_num("json_n", false),
                    self.fresh_str_tpl("json_s", false).0,
                    array,
                    object,
                ];
                (
                    self.fold_choices("json_kind", variants),
                    JsonTpl::Unserializable,
                )
            }
        }
    }

    pub(crate) fn alias_slice_elems(
        &mut self,
        src_aid: usize,
        dst_aid: usize,
        heap: &SymHeap,
        count: usize,
        conds: &[String],
    ) {
        let src = heap.array(src_aid);
        let dst = heap.array(dst_aid);
        let (
            SymArr::Symbolic {
                len_var: source,
                epoch: source_epoch,
                ..
            },
            SymArr::Symbolic {
                len_var: target,
                epoch: target_epoch,
                ..
            },
        ) = (src, dst)
        else {
            return;
        };
        let mut scratch = SymHeap::default();
        for i in 0..count {
            let idx = i.to_string();
            let _ = self.symbolic_array_elem(src_aid, src, Some(&idx), &mut scratch, conds);
            if let Some(entry) = self
                .t
                .arr_elem_cache
                .get(&(src_aid, *source_epoch, source.clone(), idx.clone()))
                .cloned()
            {
                self.t
                    .arr_elem_cache
                    .insert((dst_aid, *target_epoch, target.clone(), idx), entry);
            }
        }
    }

    pub(crate) fn read_symbolic_elem(
        &mut self,
        arr_id: usize,
        arr: &SymArr,
        idx: &str,
        heap: &mut SymHeap,
        conds: &[String],
    ) -> SymVal {
        let SymArr::Symbolic {
            len_var,
            writes,
            pushed,
            ..
        } = arr
        else {
            return SymVal::Undefined;
        };
        let mut arms: Vec<_> = writes
            .iter()
            .map(|(key, val)| (crate::smt::index_eq(idx, key), val.clone()))
            .collect();
        arms.extend(pushed.iter().enumerate().map(|(i, val)| {
            let key = if i == 0 {
                len_var.clone()
            } else {
                format!("(+ {len_var} {i})")
            };
            (crate::smt::index_eq(idx, &key), val.clone())
        }));
        let excludes = arms
            .iter()
            .rev()
            .map(|(case, _)| crate::smt::smt_not(case))
            .collect::<Vec<_>>();
        let mut conds = conds.to_vec();
        conds.push(format!("(and (>= {idx} 0) (< {idx} {len_var}))"));
        let base = if crate::smt::push_conds(&mut conds, &excludes) {
            if let Some(known) = heap.sampled_elem(arr_id, len_var, idx) {
                known.clone()
            } else {
                let sampled = self.symbolic_array_elem(arr_id, arr, Some(idx), heap, &conds);
                let mut candidates: Vec<_> = heap.composite_samples(arr_id).cloned().collect();
                candidates.push(sampled.clone());
                let value = self.fold_choices("element_alias", candidates);
                if value.can_reference_heap() {
                    heap.save_elem(arr_id, len_var, idx, value.clone(), sampled);
                }
                value
            }
        } else {
            SymVal::Undefined
        };
        arms.into_iter()
            .fold(base, |acc, (case, v)| SymVal::choice(case, v, acc))
    }

    pub(crate) fn consolidate_pushed(&mut self, arr: &mut SymArr) {
        let SymArr::Symbolic {
            len_var,
            writes,
            pushed,
            epoch,
            ..
        } = arr
        else {
            return;
        };
        if pushed.is_empty() {
            return;
        }
        let new_len = format!("(+ {len_var} {})", pushed.len());
        writes.extend(pushed.drain(..).enumerate().map(|(i, val)| {
            (
                if i == 0 {
                    len_var.clone()
                } else {
                    format!("(+ {len_var} {i})")
                },
                val,
            )
        }));
        *len_var = self.fresh_int("arr_len", IntConstraint::Eq(&new_len, None));
        *epoch = epoch.wrapping_add(1);
    }
}
