mod taint_heap {
    use std::collections::{BTreeMap, BTreeSet};

    use super::TaintVal;

    type ObjId = usize;
    type AllocSite = (Vec<(usize, u32)>, usize, u32, Vec<usize>);

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(super) struct AbsTaintVal {
        pub(super) direct: BTreeSet<String>,
        refs: BTreeSet<ObjId>,
    }

    impl AbsTaintVal {
        pub(super) fn from_labels(direct: BTreeSet<String>) -> Self {
            Self {
                direct,
                refs: BTreeSet::new(),
            }
        }

        pub(super) fn join(&mut self, other: &Self) {
            self.direct.extend(other.direct.iter().cloned());
            self.refs.extend(other.refs.iter().copied());
        }

        pub(super) fn joined(mut self, other: &Self) -> Self {
            self.join(other);
            self
        }
    }

    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub(super) struct TaintCell {
        pub(super) direct: BTreeSet<String>,
        pub(super) fields: BTreeMap<String, AbsTaintVal>,
        pub(super) elem: AbsTaintVal,
    }

    impl TaintCell {
        pub(super) fn join(&mut self, other: &Self) {
            self.direct.extend(other.direct.iter().cloned());
            self.elem.join(&other.elem);
            for (key, val) in &other.fields {
                self.fields.entry(key.clone()).or_default().join(val);
            }
        }
    }

    #[derive(Clone, Default)]
    pub(super) struct TaintHeap {
        sites: BTreeMap<AllocSite, ObjId>,
        cells: Vec<TaintCell>,
        revision: usize,
        aliases: BTreeMap<ObjId, BTreeSet<ObjId>>,
        writes: BTreeMap<ObjId, BTreeSet<Option<String>>>,
    }

    impl TaintHeap {
        pub(super) fn revision(&self) -> usize {
            self.revision
        }

        fn join_cell(&mut self, id: ObjId, extra: &TaintCell) {
            let prior = self.cells[id].clone();
            self.cells[id].join(extra);
            self.revision += usize::from(self.cells[id] != prior);
        }

        fn alloc(&mut self, site: AllocSite, cell: TaintCell) -> AbsTaintVal {
            let id = *self.sites.entry(site).or_insert_with(|| {
                let id = self.cells.len();
                self.cells.push(TaintCell::default());
                self.revision += 1;
                id
            });
            self.join_cell(id, &cell);
            AbsTaintVal {
                direct: BTreeSet::new(),
                refs: BTreeSet::from([id]),
            }
        }

        pub(super) fn alloc_at(
            &mut self,
            calls: &[(usize, u32)],
            module: usize,
            at: u32,
            part: usize,
            cell: TaintCell,
        ) -> AbsTaintVal {
            self.alloc((calls.to_vec(), module, at, vec![part]), cell)
        }

        pub(super) fn seed_at(
            &mut self,
            calls: &[(usize, u32)],
            module: usize,
            at: u32,
            part: usize,
            val: TaintVal,
        ) -> AbsTaintVal {
            self.seed((calls.to_vec(), module, at, vec![part]), val)
        }

        fn seed(&mut self, mut site: AllocSite, val: TaintVal) -> AbsTaintVal {
            let mut cell = TaintCell {
                direct: val.direct,
                ..TaintCell::default()
            };
            if let Some(elem) = val.elem {
                site.3.push(0);
                cell.elem = self.seed(site.clone(), *elem);
                site.3.pop();
            }
            for (idx, (field, child)) in val.fields.into_iter().enumerate() {
                site.3.push(idx + 1);
                cell.fields.insert(field, self.seed(site.clone(), child));
                site.3.pop();
            }
            self.alloc(site, cell)
        }

        pub(super) fn link_aliases(&mut self, original: &AbsTaintVal, copy: &AbsTaintVal) {
            let mut pairs = Vec::new();
            let mut seen = BTreeSet::new();
            let append = |pairs: &mut Vec<_>, a: &AbsTaintVal, b: &AbsTaintVal| {
                pairs.extend(
                    a.refs
                        .iter()
                        .flat_map(|&a| b.refs.iter().map(move |&b| (a, b))),
                );
            };
            append(&mut pairs, original, copy);
            while let Some((a, b)) = pairs.pop() {
                if a == b || !seen.insert((a, b)) {
                    continue;
                }
                let added = self.aliases.entry(a).or_default().insert(b);
                self.aliases.entry(b).or_default().insert(a);
                self.revision += usize::from(added);
                if let Some(writes) = self.writes.get(&a).cloned() {
                    self.writes.entry(b).or_default().extend(writes);
                }
                let (left, right) = (&self.cells[a], &self.cells[b]);
                append(&mut pairs, &left.elem, &right.elem);
                for (key, field) in &left.fields {
                    if let Some(projected) = right.fields.get(key) {
                        append(&mut pairs, field, projected);
                    }
                }
            }
        }

        pub(super) fn write(&mut self, target: &AbsTaintVal, extra: &TaintCell) {
            let mut seen = BTreeSet::new();
            let mut work: Vec<_> = target.refs.iter().copied().collect();
            while let Some(id) = work.pop() {
                if seen.insert(id) {
                    let written = self.writes.entry(id).or_default();
                    written.extend(extra.fields.keys().cloned().map(Some));
                    if extra.fields.is_empty() || extra.elem != AbsTaintVal::default() {
                        written.insert(None);
                    }
                    self.join_cell(id, extra);
                    if let Some(aliases) = self.aliases.get(&id) {
                        work.extend(aliases.iter().copied());
                    }
                }
            }
        }

        pub(super) fn may_have_written(&self, target: &AbsTaintVal, field: &str) -> bool {
            target.refs.iter().any(|id| {
                self.writes
                    .get(id)
                    .is_some_and(|writes| writes.contains(&None) || writes.contains(&Some(field.into())))
            })
        }

        // Keep allocation identities stable in both branches, but isolate their contents.
        pub(super) fn restore(&mut self, prior: &Self) {
            let n = self.cells.len();
            self.cells.clone_from(&prior.cells);
            self.cells.resize_with(n, TaintCell::default);
            self.aliases.clone_from(&prior.aliases);
            self.writes.clone_from(&prior.writes);
        }

        pub(super) fn join_branch(&mut self, branch: &Self) {
            for (id, cell) in branch.cells.iter().enumerate() {
                self.join_cell(id, cell);
            }
            for (&id, aliases) in &branch.aliases {
                self.aliases.entry(id).or_default().extend(aliases);
            }
            for (&id, writes) in &branch.writes {
                self.writes.entry(id).or_default().extend(writes.iter().cloned());
            }
        }

        pub(super) fn contents(&self, val: &AbsTaintVal) -> TaintCell {
            let mut cell = TaintCell {
                direct: val.direct.clone(),
                ..TaintCell::default()
            };
            for &id in &val.refs {
                cell.join(&self.cells[id]);
            }
            cell
        }

        pub(super) fn field(&self, val: &AbsTaintVal, key: &str) -> AbsTaintVal {
            let mut out = AbsTaintVal::from_labels(val.direct.clone());
            for &id in &val.refs {
                let cell = &self.cells[id];
                out.direct.extend(cell.direct.iter().cloned());
                if let Some(field) = cell.fields.get(key) {
                    out.join(field);
                }
                out.join(&cell.elem);
            }
            out
        }

        pub(super) fn explicit_field_only(&self, val: &AbsTaintVal, key: &str) -> AbsTaintVal {
            let mut out = AbsTaintVal::default();
            for &id in &val.refs {
                if let Some(field) = self.cells[id].fields.get(key) {
                    out.join(field);
                }
            }
            out
        }

        pub(super) fn element(&self, val: &AbsTaintVal) -> AbsTaintVal {
            let cell = self.contents(val);
            cell.fields.values().fold(
                AbsTaintVal::from_labels(cell.direct).joined(&cell.elem),
                |acc, field| acc.joined(field),
            )
        }

        pub(super) fn labels(&self, val: &AbsTaintVal) -> BTreeSet<String> {
            let mut out = val.direct.clone();
            let mut visited = BTreeSet::new();
            let mut stack: Vec<_> = val.refs.iter().copied().collect();
            while let Some(id) = stack.pop() {
                if visited.insert(id) {
                    let cell = &self.cells[id];
                    out.extend(cell.direct.iter().cloned());
                    for value in cell.fields.values().chain(std::iter::once(&cell.elem)) {
                        out.extend(value.direct.iter().cloned());
                        stack.extend(value.refs.iter().copied());
                    }
                }
            }
            out
        }

        pub(super) fn materialize(&self, val: &AbsTaintVal) -> TaintVal {
            self.expand(val, &mut BTreeSet::new())
        }

        fn expand(&self, val: &AbsTaintVal, active: &mut BTreeSet<ObjId>) -> TaintVal {
            let mut out = TaintVal::from_labels(val.direct.clone());
            for &id in &val.refs {
                if !active.insert(id) {
                    out.direct.extend(self.labels(val));
                    continue;
                }
                let cell = &self.cells[id];
                out.direct.extend(cell.direct.iter().cloned());
                for (key, value) in &cell.fields {
                    out.fields
                        .entry(key.clone())
                        .or_default()
                        .join(&self.expand(value, active));
                }
                if cell.elem != AbsTaintVal::default() {
                    out.elem
                        .get_or_insert_with(Default::default)
                        .join(&self.expand(&cell.elem, active));
                }
                active.remove(&id);
            }
            out
        }
    }
}

#[derive(Clone, Debug)]
struct PendingEffect {
    kind: CrossingEffect,
    value: AbsTaintVal,
    path: &'static [&'static str],
    target: Option<&'static str>,
}

impl PendingEffect {
    fn new(kind: CrossingEffect, value: AbsTaintVal) -> Self {
        Self { kind, value, path: &[], target: None }
    }

    fn materialize(&self, heap: &TaintHeap) -> CrossingEffect {
        let mut value = self.value.clone();
        let top_written = self.path.first().is_some_and(|key| heap.may_have_written(&value, key));
        for key in self.path {
            value = heap.field(&value, key);
        }
        let mut kind = self.kind.clone();
        if let (Some(key), Some(target)) = (self.path.first(), self.target) {
            let request = heap.field(&self.value, key);
            if top_written || heap.may_have_written(&request, target) {
                kind.clear_target();
            }
        }
        kind.with_payload(heap.materialize(&value))
    }
}

#[derive(Clone, Debug)]
struct PendingTurn {
    location: (String, u32, u32),
    tuple: AbsTaintVal,
    effect: PendingEffect,
}

impl PendingTurn {
    fn materialize(&self, heap: &TaintHeap) -> HandleReturnSite {
        let state = heap.field(&self.tuple, "0");
        let effect = if heap.may_have_written(&self.tuple, "1") {
            CrossingEffect::Unclassified(heap.materialize(&heap.field(&self.tuple, "1")))
        } else {
            self.effect.materialize(heap)
        };
        HandleReturnSite {
            file: self.location.0.clone(),
            line: self.location.1,
            col: self.location.2,
            next_state_taint: heap.materialize(&state),
            effect,
        }
    }
}

impl<'a, 'm> TaintAnalyzer<'a, 'm> {
    fn declassify(
        &mut self,
        at: u32,
        part: usize,
        val: &AbsTaintVal,
        stripped: &BTreeSet<String>,
    ) -> AbsTaintVal {
        let materialized = self.heap.materialize(val).strip_labels(stripped);
        let copy = self.seed(at, part, materialized);
        self.heap.link_aliases(val, &copy);
        copy
    }

    fn eval_object_effect(
        &mut self,
        obj: &oxc_ast::ast::ObjectExpression<'a>,
        value: &AbsTaintVal,
    ) -> Option<PendingEffect> {
        let [ObjectPropertyKind::ObjectProperty(prop)] = obj.properties.as_slice() else {
            return None;
        };
        let (key, _) = super::allow::static_key(&prop.key)?;
        let clean = TaintVal::default();
        let kind = match key {
            "timer" => CrossingEffect::HostTimer,
            "reply" | "stop" => CrossingEffect::HostReply {
                is_stop: key == "stop",
                taint: clean,
            },
            "ask" => CrossingEffect::HostAsk {
                box_name: find_obj_prop(&prop.value, "box").and_then(str_lit),
                taint: clean,
            },
            "http" => CrossingEffect::HostHttp {
                origin_name: find_obj_prop(&prop.value, "origin").and_then(str_lit),
                taint: clean,
            },
            "peer" => {
                CrossingEffect::HostPeer {
                    to_name: find_obj_prop(&prop.value, "to").and_then(extract_direct_peer_target),
                    taint: clean,
                }
            }
            "kv" => CrossingEffect::HostKv {
                store_name: find_obj_prop(&prop.value, "store").and_then(str_lit),
                taint: clean,
            },
            "crypto" => CrossingEffect::HostCrypto {
                key_name: find_obj_prop(&prop.value, "key").and_then(str_lit),
                taint: clean,
            },
            _ => return None,
        };
        let (path, target): (&'static [&'static str], _) = match key {
            "ask" => (&["ask"], Some("box")),
            "http" => (&["http"], Some("origin")),
            "peer" => (&["peer", "msg"], Some("to")),
            "kv" => (&["kv"], Some("store")),
            "crypto" => (&["crypto"], Some("key")),
            "reply" => (&["reply"], None),
            "stop" => (&["stop"], None),
            _ => (&["timer"], None),
        };
        Some(PendingEffect { kind, value: value.clone(), path, target })
    }

    fn eval_ns_call(
        &mut self,
        ns: &str,
        method: &str,
        at: u32,
        arg_svs: &[ValSummary],
    ) -> Option<AbsTaintVal> {
        let default = AbsTaintVal::default();
        let a0 = arg_svs.first().map_or(&default, |a| &a.taint);
        Some(match (ns, method) {
            ("Number", _) | ("Array", "isArray") | ("Object", "hasOwn" | "is") => {
                AbsTaintVal::default()
            }
            ("Math" | "JSON", _) | ("String", "fromCharCode" | "fromCodePoint") => {
                AbsTaintVal::from_labels(self.args_labels(arg_svs))
            }
            ("Object", "keys") => {
                let keys = AbsTaintVal::from_labels(self.heap.contents(a0).direct);
                self.array(at, BTreeSet::new(), keys)
            }
            ("Array", "from") => {
                let element = self.heap.element(a0);
                let pairs = self.entries(at, a0);
                self.array(at, BTreeSet::new(), element).joined(&pairs)
            }
            ("Object", "values") => self.array(at, BTreeSet::new(), self.heap.element(a0)),
            ("Object", "entries") => self.entries(at, a0),
            ("Object", "fromEntries") => {
                let pairs = self.heap.element(a0);
                let elem = self.heap.field(&pairs, "1");
                // These names are ordinary data properties here, not collection metadata.
                let fields = ["length", "size"].map(|key| (key.to_owned(), elem.clone())).into();
                self.alloc(at, TaintCell { direct: self.heap.labels(a0), fields, elem })
            }
            ("Object", "assign") => {
                if let Some(src) = arg_svs.get(1) {
                    let extra = self.heap.contents(&src.taint);
                    self.heap.write(a0, &extra);
                }
                a0.clone()
            }
            _ => return None,
        })
    }

    fn eval_call(&mut self, call: &oxc_ast::ast::CallExpression<'a>, env: &mut Env) -> ValSummary {
        let arg_svs: Vec<ValSummary> = call
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .map(|e| self.eval_expr(e, env))
            .collect();
        match &call.callee {
            Expression::Identifier(id) => {
                if let Some(&(callee_id, _)) = self.local_fns[self.mod_idx].get(id.name.as_str()) {
                    return self.call_function(callee_id as usize, call.span.start, &arg_svs);
                }
                const GLOBAL_PURE: &str =
                    "parseInt parseFloat encodeURIComponent decodeURIComponent btoa atob";
                if !env.contains_key(id.name.as_str())
                    && GLOBAL_PURE.split(' ').any(|g| g == id.name.as_str())
                {
                    return sv(AbsTaintVal::from_labels(self.args_labels(&arg_svs)));
                }
                ValSummary::default()
            }
            Expression::StaticMemberExpression(mem) => {
                let method = mem.property.name.as_str();
                if let Expression::Identifier(ns_id) = &mem.object
                    && !env.contains_key(ns_id.name.as_str())
                    && !self.local_fns[self.mod_idx].contains_key(ns_id.name.as_str())
                    && let Some(tv) =
                        self.eval_ns_call(ns_id.name.as_str(), method, call.span.start, &arg_svs)
                {
                    return sv(tv);
                }
                let recv_tv = self.eval_expr(&mem.object, env).taint;
                if let Some(hof_tv) = self.eval_hof_call(method, &recv_tv, call, &arg_svs, env) {
                    return sv(hof_tv);
                }
                if matches!(method, "toSorted" | "sort")
                    && let Some(Expression::ArrowFunctionExpression(arrow)) =
                        call.arguments.first().and_then(|a| a.as_expression())
                {
                    let elem_sv = sv(self.heap.element(&recv_tv));
                    let _ = self.eval_arrow(arrow, &[elem_sv.clone(), elem_sv], env);
                }
                // Chained calls share a start offset, but have distinct closing delimiters.
                let at = call.span.end - 1;
                let before = self.heap.element(&recv_tv);
                let mut inserted = TaintCell::default();
                let insert_at = match method {
                    "push" | "add" | "unshift" | "fill" => Some(0),
                    "set" => Some(1),
                    "splice" => Some(2),
                    _ => None,
                };
                if let Some(arg) = insert_at.and_then(|i| arg_svs.get(i)) {
                    inserted.elem.join(&arg.taint);
                }
                if (method == "set" || method == "add")
                    && let Some(key) = arg_svs.first()
                {
                    inserted.direct.extend(self.heap.labels(&key.taint));
                }
                if matches!(method, "reverse" | "sort" | "shift" | "unshift" | "splice") {
                    inserted.elem.join(&before);
                }
                if insert_at.is_some()
                    || matches!(method, "reverse" | "sort" | "shift" | "pop" | "delete" | "clear")
                {
                    self.heap.write(&recv_tv, &inserted);
                }
                let out_tv = match method {
                    "has" | "delete" | "clear" | "startsWith" | "endsWith" | "indexOf"
                    | "lastIndexOf" | "includes" | "unshift" | "isWellFormed" | "test" => {
                        AbsTaintVal::default()
                    }
                    "pop" | "shift" | "get" | "at" => before,
                    "splice" => self.array(at, BTreeSet::new(), before),
                    "slice" | "toSpliced" | "with" | "toReversed" | "toSorted" | "concat" | "flat" => {
                        let mut elem = before;
                        match method {
                            "toSpliced" | "with" => {
                                let idx = if method == "toSpliced" { 2 } else { 1 };
                                if let Some(value) = arg_svs.get(idx) {
                                    elem.join(&value.taint);
                                }
                            }
                            "concat" => {
                                if let Some(arg) = arg_svs.first() {
                                    elem.join(&self.heap.element(&arg.taint));
                                }
                            }
                            "flat" => {
                                for _ in 0..4 {
                                    elem.join(&self.heap.element(&elem));
                                }
                            }
                            _ => {}
                        }
                        self.array(at, self.heap.contents(&recv_tv).direct, elem)
                    }
                    "keys" => {
                        let labels = self.heap.contents(&recv_tv).direct;
                        self.array(at, BTreeSet::new(), AbsTaintVal::from_labels(labels))
                    }
                    "values" => self.array(at, BTreeSet::new(), before),
                    "entries" => self.entries(at, &recv_tv),
                    "split" | "match" => {
                        let elem = AbsTaintVal::from_labels(self.heap.labels(&recv_tv));
                        self.array(at, BTreeSet::new(), elem)
                    }
                    "charAt" | "charCodeAt" | "codePointAt" | "substring" | "toWellFormed"
                    | "trim" | "trimStart" | "trimEnd" | "toLowerCase" | "toUpperCase"
                    | "repeat" | "replace" | "replaceAll" | "padStart" | "padEnd" | "join" => {
                        let mut all = self.heap.labels(&recv_tv);
                        all.extend(self.args_labels(&arg_svs));
                        AbsTaintVal::from_labels(all)
                    }
                    _ => recv_tv,
                };
                sv(out_tv)
            }
            _ => ValSummary::default(),
        }
    }

    fn eval_hof_call(
        &mut self,
        method: &str,
        recv_tv: &AbsTaintVal,
        call: &oxc_ast::ast::CallExpression<'a>,
        arg_svs: &[ValSummary],
        env: &mut Env,
    ) -> Option<AbsTaintVal> {
        const HOF_METHODS: &str = "map filter forEach flatMap reduce reduceRight find findIndex findLast findLastIndex some every";
        if !HOF_METHODS.split(' ').any(|m| m == method) {
            return None;
        }
        let Some(Expression::ArrowFunctionExpression(arrow)) =
            call.arguments.first().and_then(|a| a.as_expression())
        else {
            return Some(recv_tv.clone());
        };
        let elem_sv = sv(self.heap.element(recv_tv));
        if matches!(method, "reduce" | "reduceRight") {
            let mut acc_sv = arg_svs.get(1).cloned().unwrap_or_default();
            for _ in 0..2 {
                let step = self.eval_arrow(
                    arrow,
                    &[acc_sv.clone(), elem_sv.clone(), ValSummary::default()],
                    env,
                );
                acc_sv.join(&step);
            }
            acc_sv.taint.join(&AbsTaintVal::from_labels(
                self.heap.contents(recv_tv).direct,
            ));
            return Some(acc_sv.taint);
        }
        let cb_out = self.eval_arrow(arrow, &[elem_sv.clone(), ValSummary::default()], env);
        let at = call.span.end - 1;
        Some(match method {
            "map" => self.array(at, self.heap.contents(recv_tv).direct, cb_out.taint),
            "filter" => self.array(at, self.heap.contents(recv_tv).direct, elem_sv.taint),
            "flatMap" => {
                let mut flat_elem = cb_out.taint.clone();
                flat_elem.join(&self.heap.element(&cb_out.taint));
                self.array(at, self.heap.contents(recv_tv).direct, flat_elem)
            }
            "find" | "findLast" => elem_sv.taint,
            "forEach" | "findIndex" | "findLastIndex" | "some" | "every" => AbsTaintVal::default(),
            _ => recv_tv.clone(),
        })
    }

    fn eval_arrow(
        &mut self,
        arrow: &oxc_ast::ast::ArrowFunctionExpression<'a>,
        params: &[ValSummary],
        env: &mut Env,
    ) -> ValSummary {
        let mut cb_env = env.clone();
        let mut shadowed = HashSet::new();
        for (idx, p) in arrow.params.items.iter().enumerate() {
            if let BindingPattern::BindingIdentifier(id) = &p.pattern {
                shadowed.insert(id.name.as_str());
                cb_env.insert(
                    id.name.to_string(),
                    params.get(idx).cloned().unwrap_or_default(),
                );
            }
        }
        let cb_ret = if let Some(expr) = arrow.body.as_expression() {
            self.eval_expr(expr, &mut cb_env)
        } else {
            let saved_ctrl = std::mem::take(&mut self.ctrl_stack);
            let saved_try = std::mem::take(&mut self.try_escapes);
            let saved_label = self.pending_label.take();
            let mut acc = ValSummary::default();
            if let Some(fb) = arrow.body.as_function_body() {
                let _ = self.eval_stmts(&fb.statements, &mut cb_env, &mut acc, false);
            }
            self.ctrl_stack = saved_ctrl;
            self.try_escapes = saved_try;
            self.pending_label = saved_label;
            acc
        };
        for (k, v) in env.iter_mut() {
            if !shadowed.contains(k.as_str())
                && let Some(cv) = cb_env.get(k)
            {
                v.join(cv);
            }
        }
        cb_ret
    }

    fn eval_static_member(
        &mut self,
        mem: &oxc_ast::ast::StaticMemberExpression<'a>,
        env: &mut Env,
    ) -> ValSummary {
        let base = self.eval_expr(&mem.object, env);
        match mem.property.name.as_str() {
            prop @ ("length" | "size") => sv(self.heap.explicit_field_only(&base.taint, prop)),
            prop => sv(self.heap.field(&base.taint, prop)),
        }
    }

    fn eval_computed_member(
        &mut self,
        comp: &oxc_ast::ast::ComputedMemberExpression<'a>,
        env: &mut Env,
    ) -> ValSummary {
        let base = self.eval_expr(&comp.object, env).taint;
        let _ = self.eval_expr(&comp.expression, env);
        let key = match &comp.expression {
            Expression::NumericLiteral(n) => Some(n.value.to_string()),
            expr => str_lit(expr),
        };
        sv(key.as_deref().map_or_else(
            || self.heap.element(&base),
            |key| self.heap.field(&base, key),
        ))
    }

    fn eval_expr(&mut self, expr: &Expression<'a>, env: &mut Env) -> ValSummary {
        match expr {
            Expression::ParenthesizedExpression(p) => self.eval_expr(&p.expression, env),
            Expression::Identifier(id) => env.get(id.name.as_str()).cloned().unwrap_or_default(),
            Expression::TemplateLiteral(tpl) => {
                let direct = tpl
                    .expressions
                    .iter()
                    .flat_map(|sub| {
                        let val = self.eval_expr(sub, env);
                        self.heap.labels(&val.taint)
                    })
                    .collect();
                sv(AbsTaintVal::from_labels(direct))
            }
            Expression::ObjectExpression(obj) => {
                let mut tv = TaintCell::default();
                for prop in &obj.properties {
                    match prop {
                        ObjectPropertyKind::ObjectProperty(p) => {
                            if let Some((key, _)) = super::allow::static_key(&p.key) {
                                tv.fields.insert(
                                    key.to_string(),
                                    self.eval_expr(&p.value, env).taint,
                                );
                            }
                        }
                        ObjectPropertyKind::SpreadProperty(sp) => {
                            let source = self.eval_expr(&sp.argument, env).taint;
                            tv.join(&self.heap.contents(&source));
                        }
                    }
                }
                let taint = self.alloc(obj.span.start, tv);
                let effects = self.eval_object_effect(obj, &taint).into_iter().collect();
                ValSummary {
                    taint,
                    effects,
                    turn_sites: Vec::new(),
                }
            }
            Expression::ArrayExpression(arr) => {
                let mut tv = TaintCell::default();
                let mut saw_spread = false;
                let mut reply = ValSummary::default();
                for (i, el) in arr.elements.iter().enumerate() {
                    if let ArrayExpressionElement::SpreadElement(sp) = el {
                        saw_spread = true;
                        let spread = self.eval_expr(&sp.argument, env).taint;
                        tv.elem.join(&self.heap.element(&spread));
                    } else if let Some(e) = el.as_expression() {
                        let sub = self.eval_expr(e, env);
                        if !saw_spread && i == 1 {
                            reply = sub.clone();
                        }
                        if saw_spread {
                            tv.elem.join(&sub.taint);
                        } else {
                            tv.fields.insert(i.to_string(), sub.taint);
                        }
                    }
                }
                let taint = self.alloc(arr.span.start, tv);
                let turn_sites = if !saw_spread && arr.elements.len() == 2 {
                    self.tuple_turn_sites(arr.span.start, &taint, reply)
                } else {
                    Vec::new()
                };
                ValSummary {
                    taint,
                    effects: Vec::new(),
                    turn_sites,
                }
            }
            Expression::NewExpression(ne) => {
                let is_set = matches!(&ne.callee, Expression::Identifier(id) if id.name == "Set");
                let mut tv = TaintCell::default();
                for e in ne.arguments.iter().filter_map(|a| a.as_expression()) {
                    let value = self.eval_expr(e, env).taint;
                    let el = self.heap.element(&value);
                    if is_set {
                        tv.direct.extend(self.heap.labels(&el));
                        tv.elem.join(&el);
                    } else {
                        tv.direct.extend(self.heap.labels(&self.heap.field(&el, "0")));
                        tv.elem.join(&self.heap.field(&el, "1"));
                    }
                }
                sv(self.alloc(ne.span.start, tv))
            }
            Expression::ChainExpression(chain) => match &chain.expression {
                ChainElement::StaticMemberExpression(mem) => self.eval_static_member(mem, env),
                ChainElement::ComputedMemberExpression(comp) => {
                    self.eval_computed_member(comp, env)
                }
                ChainElement::CallExpression(call) => self.eval_call(call, env),
                _ => ValSummary::default(),
            },
            Expression::StaticMemberExpression(mem) => self.eval_static_member(mem, env),
            Expression::ComputedMemberExpression(comp) => self.eval_computed_member(comp, env),
            Expression::UnaryExpression(u) => {
                let inner = self.eval_expr(&u.argument, env).taint;
                if u.operator == UnaryOperator::LogicalNot {
                    ValSummary::default()
                } else {
                    sv(AbsTaintVal::from_labels(self.heap.labels(&inner)))
                }
            }
            Expression::BinaryExpression(b) => {
                let (l, r) = (
                    self.eval_expr(&b.left, env).taint,
                    self.eval_expr(&b.right, env).taint,
                );
                if b.operator.is_equality()
                    || b.operator.is_compare()
                    || b.operator == BinaryOperator::In
                {
                    ValSummary::default()
                } else {
                    sv(AbsTaintVal::from_labels(self.heap.labels(&l.joined(&r))))
                }
            }
            Expression::LogicalExpression(log) => {
                let l = self.eval_expr(&log.left, env);
                l.joined(&self.eval_expr(&log.right, env))
            }
            Expression::ConditionalExpression(cond) => {
                let _ = self.eval_expr(&cond.test, env);
                let c = self.eval_expr(&cond.consequent, env);
                c.joined(&self.eval_expr(&cond.alternate, env))
            }
            Expression::AssignmentExpression(assign) => self.eval_assignment(assign, env),
            Expression::CallExpression(call) => self.eval_call(call, env),
            Expression::AwaitExpression(aw) => self.eval_await(aw, env),
            _ => ValSummary::default(),
        }
    }

    fn eval_await(&mut self, aw: &oxc_ast::ast::AwaitExpression<'a>, env: &mut Env) -> ValSummary {
        let Expression::CallExpression(call) = &aw.argument else {
            return ValSummary::default();
        };
        if let Expression::Identifier(id) = &call.callee
            && let Some(&fn_id) = self.async_fns[self.mod_idx].get(id.name.as_str())
        {
            let arg_svs: Vec<ValSummary> = call
                .arguments
                .iter()
                .filter_map(|a| a.as_expression())
                .map(|e| self.eval_expr(e, env))
                .collect();
            let caps_param = self.fn_asts[fn_id].caps_param;
            let saved_caps = self.caps_name.clone();
            if let Some(pos) = caps_param
                && let Some(param) = self.fn_asts[fn_id].func.params.items.get(pos)
                && let BindingPattern::BindingIdentifier(pid) = &param.pattern
            {
                self.caps_name = Some(pid.name.to_string());
            }
            let out = self.call_function(fn_id, aw.span.start, &arg_svs);
            self.caps_name = saved_caps;
            return out;
        }
        let (Expression::StaticMemberExpression(mem), Some(cname)) =
            (&call.callee, self.caps_name.as_deref())
        else {
            return ValSummary::default();
        };
        if !matches!(&mem.object, Expression::Identifier(r) if r.name.as_str() == cname) {
            return ValSummary::default();
        }
        let op = mem.property.name.as_str();
        let arg_exprs: Vec<&Expression<'a>> = call
            .arguments
            .iter()
            .filter_map(|a| a.as_expression())
            .collect();
        let arg_taints: Vec<TaintVal> = arg_exprs
            .iter()
            .map(|e| {
                let v = self.eval_expr(e, env).taint;
                self.heap.materialize(&v)
            })
            .collect();
        let a0 = arg_exprs.first().copied();
        let all_args = || {
            arg_taints.iter().fold(TaintVal::default(), |mut a, t| {
                a.join(t);
                a
            })
        };
        let first_arg = || arg_taints.first().cloned().unwrap_or_default();
        let effect = if self.eval_mode {
            let taint = all_args();
            match op {
                "http"
                    if arg_exprs.len() == 1
                        && a0.and_then(|e| find_obj_prop(e, "origin")).is_some() =>
                {
                    Some(CrossingEffect::HostHttp {
                        origin_name: a0.and_then(|e| find_obj_prop(e, "origin").and_then(str_lit)),
                        taint,
                    })
                }
                "kv" if arg_exprs.len() == 1
                    && a0.and_then(|e| find_obj_prop(e, "store")).is_some() =>
                {
                    Some(CrossingEffect::HostKv {
                        store_name: a0.and_then(|e| find_obj_prop(e, "store").and_then(str_lit)),
                        taint,
                    })
                }
                "crypto"
                    if arg_exprs.len() == 1
                        && a0.and_then(|e| find_obj_prop(e, "op")).is_some() =>
                {
                    Some(CrossingEffect::HostCrypto {
                        key_name: a0.and_then(|e| find_obj_prop(e, "key").and_then(str_lit)),
                        taint,
                    })
                }
                "ask" if arg_exprs.len() == 3 && a0.and_then(str_lit).is_some() => {
                    Some(CrossingEffect::HostAsk {
                        box_name: a0.and_then(str_lit),
                        taint,
                    })
                }
                "peer"
                    if arg_exprs.len() == 2 && a0.and_then(extract_direct_peer_target).is_some() =>
                {
                    Some(CrossingEffect::HostPeer {
                        to_name: a0.and_then(extract_direct_peer_target),
                        taint,
                    })
                }
                "timer" if arg_exprs.len() == 1 && taint.all_labels().is_empty() => {
                    Some(CrossingEffect::HostTimer)
                }
                _ => Some(CrossingEffect::ToolCall {
                    tool_name: op.to_string(),
                    taint,
                }),
            }
        } else {
            match op {
                "ask" => Some(CrossingEffect::HostAsk {
                    box_name: a0.and_then(str_lit),
                    taint: all_args(),
                }),
                "peer" => Some(CrossingEffect::HostPeer {
                    to_name: a0.and_then(extract_direct_peer_target),
                    taint: arg_taints.get(1).cloned().unwrap_or_default(),
                }),
                "http" => {
                    let mut taint = first_arg();
                    taint.fields.retain(|key, _| {
                        matches!(
                            key.as_str(),
                            "origin" | "method" | "path" | "headers" | "body" | "json" | "parse"
                        ) || key == "bodyBase64"
                    });
                    Some(CrossingEffect::HostHttp {
                        origin_name: a0.and_then(|e| find_obj_prop(e, "origin").and_then(str_lit)),
                        taint,
                    })
                }
                "kv" => Some(CrossingEffect::HostKv {
                    store_name: a0.and_then(|e| find_obj_prop(e, "store").and_then(str_lit)),
                    taint: arg_taints.first().cloned().unwrap_or_default(),
                }),
                "crypto" => Some(CrossingEffect::HostCrypto {
                    key_name: a0.and_then(|e| find_obj_prop(e, "key").and_then(str_lit)),
                    taint: arg_taints.first().cloned().unwrap_or_default(),
                }),
                "timer" => Some(CrossingEffect::HostTimer),
                _ => None,
            }
        };
        if let Some(eff) = effect {
            let st_taint = self.heap.materialize(&self.state_root);
            let site = self.make_return_site(aw.span.start, st_taint, eff);
            self.handle_returns.push(site);
        }
        let mut ans = self.caps_ans_taint.get(op).cloned().unwrap_or_default();
        if op == "kv" && (!self.eval_mode || a0.and_then(|e| find_obj_prop(e, "store")).is_some())
        {
            let store = a0.and_then(|e| find_obj_prop(e, "store")).and_then(str_lit);
            let source = format!("\0kv:{}", store.as_deref().unwrap_or("*"));
            let ok = ans.fields.entry("ok".into()).or_default();
            for field in ["value", "current", "entries"] {
                ok.fields.entry(field.into()).or_default().direct.insert(source.clone());
            }
        }
        sv(self.seed(aw.span.start, 0, ans))
    }
}
