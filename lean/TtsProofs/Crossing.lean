import TtsProofs.Preemption

namespace TtsProofs.Crossing

/-!
# Crossing Validator Termination & Soundness (`MessageType` & `Check`)

Formalizes `crates/tts-kernel/src/message.rs` and `src/runtime/check.rs` (Contract v2 §2.8 & §3.7,
Box Contract v4 §6.3 & §6.4):
1. **Total Termination on Cyclic/Recursive Types (`check_terminates`)**:
   Proves that for every well-formed `MessageType` (including arbitrarily cyclic/self-referential
   `Object`, `Array`, `Tuple`, and `Union` graphs, where `Builder::flatten` guarantees no nested
   `Union` inside `Union`), every step of the explicit stack machine `Check` strictly decreases a
   closed-form `Nat` potential `stackPot`.
2. **Soundness (`check_fits_sound`)**:
   Proves via context-free stack decomposition that whenever `Check` accepts `(mt, rootVal)` with
   `Outcome.fits`, the declarative typing relation `Fits mt mt.root rootVal` holds.
3. **Fuel-Preemption Equivalence (`check_fuel_schedule_equiv`)**:
   Proves that splitting `Check.step` across arbitrary turn fuel slices produces the exact same
   `Fits` / `Misfit path` verdict as unpreempted validation.
-/

inductive Literal where
  | number (bits : UInt64)
  | text (units : List UInt16)
  | bool (b : Bool)
  | null
  deriving Repr, DecidableEq

structure Field where
  key : Nat
  optional : Bool
  ty : Nat
  deriving Repr, DecidableEq

structure ObjectSpec where
  fields : Array Field
  required : Nat
  deriving Repr, DecidableEq

structure TagKey where
  field : Nat
  values : Array Literal
  deriving Repr, DecidableEq

structure Member where
  ty : Nat
  tags : Array TagKey
  deriving Repr, DecidableEq

inductive Ty where
  | number
  | string
  | boolean
  | null
  | undefined
  | literal (lit : Literal)
  | array (elem : Nat)
  | tuple (elems : Array Nat)
  | object (obj : ObjectSpec)
  | union (members : Array Member)
  deriving Repr, DecidableEq

structure MessageType where
  root : Nat
  types : Array Ty
  deriving Repr, DecidableEq

mutual
  /-- Finite JSON/Image value tree inspected at untrusted crossings (`Image` in `image.rs`). -/
  inductive Val where
    | number (bits : UInt64)
    | undefined
    | null
    | bool (b : Bool)
    | str (units : List UInt16)
    | arr (items : ValList)
    | obj (entries : ObjEntries)
    deriving Repr, DecidableEq

  inductive ValList where
    | nil
    | cons (head : Val) (tail : ValList)
    deriving Repr, DecidableEq

  inductive ObjEntries where
    | nil
    | cons (key : Nat) (val : Val) (tail : ObjEntries)
    deriving Repr, DecidableEq
end

def ValList.len : ValList → Nat
  | .nil => 0
  | .cons _ t => 1 + t.len

def ValList.get? : ValList → Nat → Option Val
  | .nil, _ => none
  | .cons h _, 0 => some h
  | .cons _ t, n + 1 => t.get? n

def ObjEntries.len : ObjEntries → Nat
  | .nil => 0
  | .cons _ _ t => 1 + t.len

def ObjEntries.get? : ObjEntries → Nat → Option (Nat × Val)
  | .nil, _ => none
  | .cons k v _, 0 => some (k, v)
  | .cons _ _ t, n + 1 => t.get? n

def ObjEntries.findKey? : ObjEntries → Nat → Option Val
  | .nil, _ => none
  | .cons k v t, target => if k == target then some v else t.findKey? target

def normFloatBits (bits : UInt64) : UInt64 :=
  if bits == 0x8000000000000000 then 0 else bits

def fitsLiteral (v : Val) (lit : Literal) : Bool :=
  match lit, v with
  | .null, .null => true
  | .bool b₁, .bool b₂ => b₁ == b₂
  | .number n₁, .number n₂ => normFloatBits n₁ == normFloatBits n₂
  | .text u₁, .str u₂ => u₁ == u₂
  | _, _ => false

theorem fitsLiteral_neg_zero_iff_pos_zero (lit : Literal) :
    fitsLiteral (.number 0x8000000000000000) lit = fitsLiteral (.number 0) lit := by
  cases lit <;> simp [fitsLiteral, normFloatBits]

def literalExtraFuel : Literal → Nat
  | .text units => units.length / 64
  | _ => 0

def ObjectSpec.findFieldIdx? (obj : ObjectSpec) (key : Nat) : Option Nat :=
  let rec go (i : Nat) : Option Nat :=
    if h : i < obj.fields.size then
      if obj.fields[i].key == key then some i else go (i + 1)
    else
      none
  termination_by obj.fields.size - i
  go 0

def Member.tagFor? (m : Member) (fieldIdx : Nat) : Option (Array Literal) :=
  let rec go (i : Nat) : Option (Array Literal) :=
    if h : i < m.tags.size then
      if m.tags[i].field == fieldIdx then some m.tags[i].values else go (i + 1)
    else
      none
  termination_by m.tags.size - i
  go 0

def anyLiteralFits (v : Val) (lits : Array Literal) : Bool :=
  lits.any (fitsLiteral v)

/-!
## Well-Formed `MessageType` (`message.rs::is_well_formed`)
Allows arbitrary guarded cycles through `array`, `tuple`, `object`, and `union -> object/tuple/array`,
while forbidding out-of-bounds type indices and nested `union -> union`.
-/

def Ty.isUnion : Ty → Bool
  | .union _ => true
  | _ => false

def Ty.localWidth : Ty → Nat
  | .tuple elems => elems.size
  | .object obj => obj.fields.size
  | .union members => members.size
  | _ => 0

def MessageType.maxWidth (mt : MessageType) : Nat :=
  mt.types.foldl (fun acc ty => max acc ty.localWidth) 0

structure WfMessageType (mt : MessageType) : Prop where
  root_in_bounds : mt.root < mt.types.size
  array_in_bounds : ∀ (i : Nat) (elem : Nat), mt.types[i]? = some (Ty.array elem) → elem < mt.types.size
  tuple_in_bounds : ∀ (i : Nat) (elems : Array Nat) (j : Nat) (e : Nat),
    mt.types[i]? = some (Ty.tuple elems) → elems[j]? = some e → e < mt.types.size
  object_in_bounds : ∀ (i : Nat) (obj : ObjectSpec) (j : Nat) (f : Field),
    mt.types[i]? = some (Ty.object obj) → obj.fields[j]? = some f → f.ty < mt.types.size
  union_in_bounds : ∀ (i : Nat) (members : Array Member) (j : Nat) (m : Member),
    mt.types[i]? = some (Ty.union members) → members[j]? = some m → m.ty < mt.types.size
  no_nested_union : ∀ (i : Nat) (members : Array Member) (j : Nat) (m : Member),
    mt.types[i]? = some (Ty.union members) → members[j]? = some m →
    ∀ (target : Ty), mt.types[m.ty]? = some target → target.isUnion = false

theorem localWidth_le_maxWidth (mt : MessageType) {i : Nat} {ty : Ty}
    (h : mt.types[i]? = some ty) :
    ty.localWidth ≤ mt.maxWidth := by
  unfold MessageType.maxWidth
  have hmem : ty ∈ mt.types.toList := by
    rw [Array.getElem?_eq_some_iff] at h
    rcases h with ⟨hlt, rfl⟩
    exact Array.getElem_mem_toList hlt
  rw [← Array.foldl_toList]
  have aux : ∀ (l : List Ty) (init : Nat), ty ∈ l → ty.localWidth ≤ l.foldl (fun acc t => max acc t.localWidth) init := by
    intro l
    induction l with
    | nil => intro _ hm; cases hm
    | cons hd tl ih =>
        intro init hm
        simp only [List.foldl_cons]
        cases hm with
        | head =>
            have mono : ∀ (xs : List Ty) (a b : Nat), a ≤ b → a ≤ xs.foldl (fun acc t => max acc t.localWidth) b := by
              intro xs
              induction xs with
              | nil => intro a b hab; exact hab
              | cons x rest ihx =>
                  intro a b hab
                  simp only [List.foldl_cons]
                  exact ihx a (max b x.localWidth) (Nat.le_trans hab (Nat.le_max_left _ _))
            exact mono tl ty.localWidth (max init ty.localWidth) (Nat.le_max_right _ _)
        | tail _ htl => exact ih (max init hd.localWidth) htl
  exact aux mt.types.toList 0 hmem

/-!
## Declarative Typing Specification (`Contract v2 §3.7`)
-/

/-- Declarative inductively defined typing relation `Fits mt tyIdx v`.
Even when `mt` contains cycles, `Fits` is strictly inductive (least fixed point)! -/
inductive Fits (mt : MessageType) : Nat → Val → Prop where
  | number {tid n} :
      mt.types[tid]? = some Ty.number →
      Fits mt tid (.number n)
  | string {tid s} :
      mt.types[tid]? = some Ty.string →
      Fits mt tid (.str s)
  | boolean {tid b} :
      mt.types[tid]? = some Ty.boolean →
      Fits mt tid (.bool b)
  | null {tid} :
      mt.types[tid]? = some Ty.null →
      Fits mt tid .null
  | literal {tid lit v} :
      mt.types[tid]? = some (Ty.literal lit) →
      fitsLiteral v lit = true →
      Fits mt tid v
  | array {tid : Nat} {elemTy : Nat} {items : ValList} :
      mt.types[tid]? = some (Ty.array elemTy) →
      (∀ (idx : Nat) (child : Val), items.get? idx = some child → Fits mt elemTy child) →
      Fits mt tid (.arr items)
  | tuple {tid : Nat} {elems : Array Nat} {items : ValList} :
      mt.types[tid]? = some (Ty.tuple elems) →
      items.len = elems.size →
      (∀ (idx : Nat) (elemTy : Nat) (child : Val), elems[idx]? = some elemTy → items.get? idx = some child → Fits mt elemTy child) →
      Fits mt tid (.arr items)
  | object {tid : Nat} {obj : ObjectSpec} {entries : ObjEntries} :
      mt.types[tid]? = some (Ty.object obj) →
      entries.len ≤ obj.fields.size →
      (∀ (idx : Nat) (k : Nat) (v : Val), entries.get? idx = some (k, v) → (obj.findFieldIdx? k).isSome = true) →
      (∀ (fidx : Nat) (field : Field) (child : Val),
        obj.fields[fidx]? = some field →
        entries.findKey? field.key = some child →
        Fits mt field.ty child) →
      (∀ (fidx : Nat) (field : Field),
        obj.fields[fidx]? = some field →
        entries.findKey? field.key = none →
        field.optional = true) →
      Fits mt tid (.obj entries)
  | union {tid : Nat} {members : Array Member} {midx : Nat} {member : Member} {v : Val} :
      mt.types[tid]? = some (Ty.union members) →
      members[midx]? = some member →
      Fits mt member.ty v →
      Fits mt tid v

/-- `Undefined` never fits any `Type::Undefined` message slot (`src/runtime/check.rs:150`). -/
theorem undefined_never_fits_undefined_slot (mt : MessageType) (tid : Nat)
    (h : mt.types[tid]? = some Ty.undefined) (v : Val) :
    ¬ Fits mt tid v := by
  intro hfit
  cases hfit <;> simp_all

/-!
## Explicit Stack-Machine Validator (`src/runtime/check.rs`)
-/

inductive Segment where
  | key (k : Nat)
  | index (i : Nat)
  deriving Repr, DecidableEq

inductive Work where
  | enter
  | union (member : Nat) (entry : Nat) (required : Nat)
  | objectScan (entry : Nat)
  | objectWalk (field : Nat)
  | array (index : Nat)
  | tuple (index : Nat)
  deriving Repr, DecidableEq

structure Frame where
  ty : Nat
  value : Val
  step : Option Segment
  work : Work
  deriving Repr, DecidableEq

inductive Outcome where
  | pending
  | fits
  | misfit (path : List Segment)
  deriving Repr, DecidableEq

/-- Context-free single-frame transition (`src/runtime/check.rs:111-387`). -/
inductive FrameAct where
  | frames (replacement : List Frame) (extraFuel : Nat)
  | misfit (extraSeg : Option Segment) (extraFuel : Nat)
  deriving Repr, DecidableEq

def stepFrame (mt : MessageType) (f : Frame) : FrameAct :=
  match mt.types[f.ty]? with
  | none => .misfit none 0
  | some ty =>
      let v := f.value
      match f.work with
      | .enter =>
          match ty with
          | .union _ => .frames [{ f with work := .union 0 0 0 }] 0
          | .number =>
              match v with
              | .number _ => .frames [] 0
              | _ => .misfit none 0
          | .string =>
              match v with
              | .str _ => .frames [] 0
              | _ => .misfit none 0
          | .boolean =>
              match v with
              | .bool _ => .frames [] 0
              | _ => .misfit none 0
          | .null =>
              match v with
              | .null => .frames [] 0
              | _ => .misfit none 0
          | .undefined => .misfit none 0
          | .literal lit =>
              if fitsLiteral v lit then
                .frames [] (literalExtraFuel lit)
              else
                .misfit none (literalExtraFuel lit)
          | .array _ =>
              match v with
              | .arr _ => .frames [{ f with work := .array 0 }] 0
              | _ => .misfit none 0
          | .tuple elems =>
              match v with
              | .arr items =>
                  if items.len == elems.size then
                    .frames [{ f with work := .tuple 0 }] 0
                  else
                    .misfit none 0
              | _ => .misfit none 0
          | .object obj =>
              match v with
              | .obj entries =>
                  if entries.len ≤ obj.fields.size then
                    .frames [{ f with work := .objectScan 0 }] 0
                  else
                    .misfit none 0
              | _ => .misfit none 0
      | .union member entry req =>
          match ty with
          | .union members =>
              if hm : member < members.size then
                let cand := members[member]
                match mt.types[cand.ty]? with
                | some .number =>
                    match v with
                    | .number _ => .frames [] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some .string =>
                    match v with
                    | .str _ => .frames [] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some .boolean =>
                    match v with
                    | .bool _ => .frames [] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some .null =>
                    match v with
                    | .null => .frames [] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some .undefined =>
                    .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some (.literal lit) =>
                    if fitsLiteral v lit then
                      .frames [] (literalExtraFuel lit)
                    else
                      .frames [{ f with work := .union (member + 1) 0 0 }] (literalExtraFuel lit)
                | some (.array _) =>
                    match v with
                    | .arr _ => .frames [{ f with ty := cand.ty, work := .array 0 }] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some (.tuple elems) =>
                    match v with
                    | .arr items =>
                        if items.len == elems.size then
                          .frames [{ f with ty := cand.ty, work := .tuple 0 }] 0
                        else
                          .frames [{ f with work := .union (member + 1) 0 0 }] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | some (.object obj) =>
                    match v with
                    | .obj entries =>
                        let len := entries.len
                        if len < obj.required || len > obj.fields.size then
                          .frames [{ f with work := .union (member + 1) 0 0 }] 0
                        else if entry < len then
                          match entries.get? entry with
                          | none => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                          | some (k, val) =>
                              match obj.findFieldIdx? k with
                              | none => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                              | some fidx =>
                                  let req1 :=
                                    if hf : fidx < obj.fields.size then
                                      if !obj.fields[fidx].optional then req + 1 else req
                                    else req
                                  let tagOk :=
                                    match cand.tagFor? fidx with
                                    | none => true
                                    | some allowed => anyLiteralFits val allowed
                                  if !tagOk then
                                    .frames [{ f with work := .union (member + 1) 0 0 }] 0
                                  else if entry + 1 == len then
                                    if req1 == obj.required then
                                      .frames [{ f with ty := cand.ty, work := .objectScan 0 }] 0
                                    else
                                      .frames [{ f with work := .union (member + 1) 0 0 }] 0
                                  else
                                    .frames [{ f with work := .union member (entry + 1) req1 }] 0
                        else if req == obj.required then
                          .frames [{ f with ty := cand.ty, work := .objectScan 0 }] 0
                        else
                          .frames [{ f with work := .union (member + 1) 0 0 }] 0
                    | _ => .frames [{ f with work := .union (member + 1) 0 0 }] 0
                | _ => .misfit none 0
              else
                .misfit none 0
          | _ => .misfit none 0
      | .objectScan entry =>
          match ty, v with
          | .object obj, .obj entries =>
              if entry < entries.len then
                match entries.get? entry with
                | none => .misfit none 0
                | some (k, _) =>
                    if (obj.findFieldIdx? k).isSome then
                      .frames [{ f with work := .objectScan (entry + 1) }] 0
                    else
                      .misfit none 0
              else
                .frames [{ f with work := .objectWalk 0 }] 0
          | _, _ => .misfit none 0
      | .objectWalk field =>
          match ty, v with
          | .object obj, .obj entries =>
              if hf : field < obj.fields.size then
                let spec := obj.fields[field]
                let parent' := { f with work := .objectWalk (field + 1) }
                match entries.findKey? spec.key with
                | some child =>
                    let childFrame : Frame :=
                      { ty := spec.ty, value := child, step := some (.key spec.key), work := .enter }
                    .frames [childFrame, parent'] 0
                | none =>
                    if !spec.optional then
                      .misfit (some (.key spec.key)) 0
                    else
                      .frames [parent'] 0
              else
                .frames [] 0
          | _, _ => .misfit none 0
      | .array idx =>
          match ty, v with
          | .array elemTy, .arr items =>
              if idx < items.len then
                match items.get? idx with
                | some child =>
                    let parent' := { f with work := .array (idx + 1) }
                    let childFrame : Frame :=
                      { ty := elemTy, value := child, step := some (.index idx), work := .enter }
                    .frames [childFrame, parent'] 0
                | none => .frames [] 0
              else
                .frames [] 0
          | _, _ => .misfit none 0
      | .tuple idx =>
          match ty, v with
          | .tuple elems, .arr items =>
              if h : idx < elems.size then
                match items.get? idx with
                | some child =>
                    let parent' := { f with work := .tuple (idx + 1) }
                    let childFrame : Frame :=
                      { ty := elems[idx], value := child, step := some (.index idx), work := .enter }
                    .frames [childFrame, parent'] 0
                | none => .frames [] 0
              else
                .frames [] 0
          | _, _ => .misfit none 0

def placeOf (stack : List Frame) (extra : Option Segment) : List Segment :=
  let base := stack.reverse.filterMap Frame.step
  match extra with
  | none => base
  | some s => base ++ [s]

/-!
## Well-Founded Frame & Stack Invariant + Closed-Form Termination Potential
-/

/-- Structural well-formedness of an active `Frame` on `Check.stack`. -/
def WfFrame (mt : MessageType) (f : Frame) : Prop :=
  f.ty < mt.types.size ∧
  match f.work with
  | .enter => True
  | .union _ entry _ =>
      (∃ members, mt.types[f.ty]? = some (.union members)) ∧
      match f.value with
      | .obj entries => entry ≤ entries.len
      | _ => entry = 0
  | .objectScan entry =>
      (∃ obj, mt.types[f.ty]? = some (.object obj)) ∧
      ∃ entries, f.value = .obj entries ∧ entries.len ≤ (match mt.types[f.ty]? with | some (.object o) => o.fields.size | _ => 0) ∧ entry ≤ entries.len
  | .objectWalk field =>
      ∃ obj entries, mt.types[f.ty]? = some (.object obj) ∧
        f.value = .obj entries ∧ field ≤ obj.fields.size
  | .array idx =>
      ∃ elemTy items, mt.types[f.ty]? = some (.array elemTy) ∧
        f.value = .arr items ∧ idx ≤ items.len
  | .tuple idx =>
      ∃ elems items, mt.types[f.ty]? = some (.tuple elems) ∧
        f.value = .arr items ∧ items.len = elems.size ∧ idx ≤ elems.size

mutual
  /-- Closed-form termination potential of entering `(ty, v, .enter)` for branching bound `K`.
  Crucially defined by structural recursion on `v : Val` **alone** (independent of cycles in `mt`!). -/
  def enterPot (K : Nat) : Val → Nat
    | .arr items => 2 * K + 4 + arrPot K items
    | .obj entries =>
        K * (entries.len + 2) + (entries.len + 3) + K * (objPot K entries + 1) + 4
    | _ => 2 * K + 4

  def arrPot (K : Nat) : ValList → Nat
    | .nil => 0
    | .cons head tail => enterPot K head + 2 + arrPot K tail

  def objPot (K : Nat) : ObjEntries → Nat
    | .nil => 0
    | .cons _ val tail => enterPot K val + 2 + objPot K tail
end

def arrRemPot (K : Nat) : ValList → Nat → Nat
  | .nil, _ => 0
  | .cons h t, 0 => enterPot K h + 2 + arrPot K t
  | .cons _ t, idx + 1 => arrRemPot K t idx

theorem arrRemPot_zero (K : Nat) (items : ValList) :
    arrRemPot K items 0 = arrPot K items := by
  cases items <;> rfl

theorem arrRemPot_split (K : Nat) :
    ∀ (items : ValList) (idx : Nat) (child : Val),
      items.get? idx = some child →
      arrRemPot K items idx = enterPot K child + 2 + arrRemPot K items (idx + 1)
  | .nil, _, _, h => by simp [ValList.get?] at h
  | .cons hd tl, 0, child, h => by
      simp [ValList.get?] at h
      subst h
      simp [arrRemPot, arrRemPot_zero]
  | .cons hd tl, idx + 1, child, h => by
      simp [ValList.get?] at h
      simpa [arrRemPot] using arrRemPot_split K tl idx child h

theorem findKey_le_objPot (K : Nat) :
    ∀ (entries : ObjEntries) (key : Nat) (child : Val),
      entries.findKey? key = some child →
      enterPot K child + 2 ≤ objPot K entries
  | .nil, _, _, h => by simp [ObjEntries.findKey?] at h
  | .cons k v tl, key, child, h => by
      simp only [ObjEntries.findKey?] at h
      split at h
      · injection h with hv
        subst hv
        simp [objPot]
      · have ih := findKey_le_objPot K tl key child h
        simp [objPot]
        omega

def framePot (mt : MessageType) (f : Frame) : Nat :=
  let K := mt.maxWidth + 1
  match f.work with
  | .enter => enterPot K f.value
  | .union member entry _ =>
      let mLen := match mt.types[f.ty]? with
        | some (.union members) => members.size
        | _ => 0
      match f.value with
      | .obj entries =>
          (mLen - member) * (entries.len + 2) + (entries.len + 1 - entry) +
            (entries.len + 3) + K * (objPot K entries + 1)
      | .arr items =>
          (mLen - member) + 2 + arrPot K items
      | _ =>
          (mLen - member) + 2
  | .objectScan entry =>
      match f.value with
      | .obj entries => (entries.len - entry) + 1 + K * (objPot K entries + 1)
      | _ => 1
  | .objectWalk field =>
      let fLen := match mt.types[f.ty]? with
        | some (.object obj) => obj.fields.size
        | _ => 0
      match f.value with
      | .obj entries => (fLen - field) * (objPot K entries + 1) + 1
      | _ => 1
  | .array idx =>
      match f.value with
      | .arr items => arrRemPot K items idx + 1
      | _ => 1
  | .tuple idx =>
      match f.value with
      | .arr items => arrRemPot K items idx + 1
      | _ => 1

def stackPot (mt : MessageType) : List Frame → Nat
  | [] => 0
  | f :: rest => framePot mt f + stackPot mt rest

theorem framePot_pos (mt : MessageType) (f : Frame) : 0 < framePot mt f := by
  unfold framePot
  dsimp only
  cases f.work <;> dsimp only
  · unfold enterPot
    cases f.value <;> dsimp only <;> omega
  · cases f.value <;> dsimp only <;> omega
  · cases f.value <;> dsimp only <;> omega
  · cases f.value <;> dsimp only <;> omega
  · cases f.value <;> dsimp only <;> omega
  · cases f.value <;> dsimp only <;> omega

theorem stackPot_append (mt : MessageType) (a b : List Frame) :
    stackPot mt (a ++ b) = stackPot mt a + stackPot mt b := by
  induction a with
  | nil => simp [stackPot]
  | cons hd tl ih =>
      simp [stackPot, ih]
      omega

theorem get?_some_of_lt_len :
    ∀ (items : ValList) (idx : Nat), idx < items.len → ∃ c, items.get? idx = some c
  | .nil, _, h => by simp [ValList.len] at h
  | .cons hd _, 0, _ => ⟨hd, rfl⟩
  | .cons _ tl, idx + 1, h => by
      simp [ValList.len] at h
      exact get?_some_of_lt_len tl idx (by omega)

/-- **Core Frame Progress Lemma**: For any well-formed `MessageType` (even with arbitrary cycles!)
and well-formed `Frame`, `stepFrame` either terminates immediately with `.misfit` or replaces `f`
with well-formed frames of **strictly smaller** `stackPot`! -/
theorem stepFrame_decreases_pot {mt : MessageType} (hwf : WfMessageType mt)
    {f : Frame} (hf : WfFrame mt f) :
    match stepFrame mt f with
    | .misfit _ _ => True
    | .frames repl _ =>
        (∀ g ∈ repl, WfFrame mt g) ∧ stackPot mt repl < framePot mt f := by
  rcases hf with ⟨htyLt, hwork⟩
  have htySome : ∃ ty, mt.types[f.ty]? = some ty := ⟨mt.types[f.ty], Array.getElem?_eq_getElem htyLt⟩
  rcases htySome with ⟨ty, hty⟩
  have hwidth : ty.localWidth ≤ mt.maxWidth := localWidth_le_maxWidth mt hty
  cases hw : f.work with
  | enter =>
      unfold stepFrame
      rw [hty, hw]
      dsimp only
      cases ty with
      | number =>
          cases hv : f.value <;> dsimp only
          case number _ =>
            refine ⟨(by intro g hg; cases hg), ?_⟩
            simp only [stackPot, framePot, hw, hv, enterPot]
            omega
          all_goals trivial
      | string =>
          cases hv : f.value <;> dsimp only
          case str _ =>
            refine ⟨(by intro g hg; cases hg), ?_⟩
            simp only [stackPot, framePot, hw, hv, enterPot]
            omega
          all_goals trivial
      | boolean =>
          cases hv : f.value <;> dsimp only
          case bool _ =>
            refine ⟨(by intro g hg; cases hg), ?_⟩
            simp only [stackPot, framePot, hw, hv, enterPot]
            omega
          all_goals trivial
      | null =>
          cases hv : f.value <;> dsimp only
          case null =>
            refine ⟨(by intro g hg; cases hg), ?_⟩
            simp only [stackPot, framePot, hw, hv, enterPot]
            omega
          all_goals trivial
      | undefined =>
          trivial
      | literal lit =>
          by_cases hlit : fitsLiteral f.value lit = true
          · simp only [hlit, ite_true]
            refine ⟨(by intro g hg; cases hg), ?_⟩
            simp only [stackPot, framePot, hw]
            cases f.value <;> simp only [enterPot] <;> omega
          · simp only [hlit, Bool.false_eq_true, ite_false]
          -- `simp only` already reduces outer `match .misfit` to `True` and closes it
      | array elemTy =>
          cases hv : f.value <;> dsimp only
          case arr items =>
            refine ⟨?_, ?_⟩
            · intro g hg; simp at hg; subst hg
              exact ⟨htyLt, elemTy, items, hty, rfl, Nat.zero_le _⟩
            · simp only [stackPot, framePot, hw, hv, enterPot, arrRemPot_zero]
              omega
          all_goals trivial
      | tuple elems =>
          cases hv : f.value <;> dsimp only
          case arr items =>
            by_cases hlen : (items.len == elems.size) = true
            · simp only [hlen, ite_true]
              have hlenEq : items.len = elems.size := beq_iff_eq.mp hlen
              refine ⟨?_, ?_⟩
              · intro g hg; simp at hg; subst hg
                exact ⟨htyLt, elems, items, hty, rfl, hlenEq, Nat.zero_le _⟩
              · simp only [stackPot, framePot, hw, hv, enterPot, arrRemPot_zero]
                omega
            · simp only [hlen, Bool.false_eq_true, ite_false]
          all_goals trivial
      | object obj =>
          cases hv : f.value <;> dsimp only
          case obj entries =>
            by_cases hle : entries.len ≤ obj.fields.size
            · simp only [hle, ite_true]
              refine ⟨?_, ?_⟩
              · intro g hg; simp at hg; subst hg
                refine ⟨htyLt, ⟨obj, hty⟩, entries, rfl, ?_, Nat.zero_le _⟩
                simpa [hty] using hle
              · simp only [stackPot, framePot, hw, hv, enterPot]
                omega
            · simp only [hle, ite_false]
          all_goals trivial
      | union members =>
          have hmle : members.size ≤ mt.maxWidth := by simpa [Ty.localWidth] using hwidth
          refine ⟨?_, ?_⟩
          · intro g hg
            simp at hg; subst hg
            refine ⟨htyLt, ⟨members, hty⟩, ?_⟩
            cases f.value <;> simp
          · cases hv : f.value with
            | obj entries =>
                simp only [stackPot, framePot, hw, hv, hty, enterPot, Nat.sub_zero]
                have hmul : members.size * (entries.len + 2) + (entries.len + 2) ≤ (mt.maxWidth + 1) * (entries.len + 2) := by
                  have h1 : members.size + 1 ≤ mt.maxWidth + 1 := by omega
                  have h2 := Nat.mul_le_mul_right (entries.len + 2) h1
                  simpa [Nat.add_mul] using h2
                omega
            | arr items =>
                simp only [stackPot, framePot, hw, hv, hty, enterPot, Nat.sub_zero]
                omega
            | _ =>
                simp only [stackPot, framePot, hw, hv, hty, enterPot, Nat.sub_zero]
                omega
  | union member entry req =>
      rw [hw] at hwork
      rcases hwork with ⟨⟨members, htyU⟩, hentry⟩
      rw [hty] at htyU; cases htyU
      unfold stepFrame
      rw [hty, hw]
      dsimp only
      by_cases hm : member < members.size
      · simp only [hm, dite_true]
        let cand := members[member]
        have hcandMem : members[member]? = some cand := Array.getElem?_eq_getElem hm
        have hcandIn : cand.ty < mt.types.size := hwf.union_in_bounds f.ty members member cand hty hcandMem
        have hcandSome : ∃ cty, mt.types[cand.ty]? = some cty := ⟨mt.types[cand.ty], Array.getElem?_eq_getElem hcandIn⟩
        rcases hcandSome with ⟨cty, hcty⟩
        have hnoU : cty.isUnion = false := hwf.no_nested_union f.ty members member cand hty hcandMem cty hcty
        have hnextMember : ∀ {v' : Val}, f.value = v' →
            (∀ g ∈ ([{ f with value := v', work := .union (member + 1) 0 0 }] : List Frame), WfFrame mt g) ∧
            stackPot mt [{ f with value := v', work := .union (member + 1) 0 0 }] < framePot mt f := by
          intro v' hv'
          cases hv'
          refine ⟨?_, ?_⟩
          · intro g hg; simp at hg; subst hg
            refine ⟨htyLt, ⟨members, hty⟩, ?_⟩
            cases f.value <;> simp
          · cases hv : f.value with
            | obj entries =>
                rw [hv] at hentry
                simp only [stackPot, framePot, hw, hv, hty]
                have hsub : members.size - (member + 1) + 1 = members.size - member := by omega
                have hmul : (members.size - (member + 1)) * (entries.len + 2) + (entries.len + 2) =
                    (members.size - member) * (entries.len + 2) := by
                  rw [← hsub, Nat.add_mul, Nat.one_mul]
                omega
            | arr items =>
                simp only [stackPot, framePot, hw, hv, hty]; omega
            | _ =>
                simp only [stackPot, framePot, hw, hv, hty]; omega
        have hpop :
            (∀ g ∈ ([] : List Frame), WfFrame mt g) ∧ stackPot mt [] < framePot mt f := by
          refine ⟨(by intro g hg; cases hg), ?_⟩
          have hp := framePot_pos mt f
          simp only [stackPot]; omega
        rw [hcty]
        cases cty with
        | number =>
            dsimp only
            cases hv : f.value <;> dsimp only <;> first | exact hpop | exact hnextMember hv
        | string =>
            dsimp only
            cases hv : f.value <;> dsimp only <;> first | exact hpop | exact hnextMember hv
        | boolean =>
            dsimp only
            cases hv : f.value <;> dsimp only <;> first | exact hpop | exact hnextMember hv
        | null =>
            dsimp only
            cases hv : f.value <;> dsimp only <;> first | exact hpop | exact hnextMember hv
        | undefined =>
            dsimp only
            exact hnextMember rfl
        | literal lit =>
            dsimp only
            by_cases hlit : fitsLiteral f.value lit = true
            · simp only [hlit, ite_true]; exact hpop
            · simp only [hlit, Bool.false_eq_true, ite_false]; exact hnextMember rfl
        | array elemTy =>
            dsimp only
            cases hv : f.value <;> dsimp only
            case arr items =>
              refine ⟨?_, ?_⟩
              · intro g hg; simp at hg; subst hg
                exact ⟨hcandIn, elemTy, items, hcty, rfl, Nat.zero_le _⟩
              · simp only [stackPot, framePot, hw, hv, hty, arrRemPot_zero]; omega
            all_goals exact hnextMember hv
        | tuple elems =>
            dsimp only
            cases hv : f.value <;> dsimp only
            case arr items =>
              by_cases hlen : (items.len == elems.size) = true
              · simp only [hlen, ite_true]
                refine ⟨?_, ?_⟩
                · intro g hg; simp at hg; subst hg
                  exact ⟨hcandIn, elems, items, hcty, rfl, beq_iff_eq.mp hlen, Nat.zero_le _⟩
                · simp only [stackPot, framePot, hw, hv, hty, arrRemPot_zero]; omega
              · simp only [hlen, Bool.false_eq_true, ite_false]
                exact hnextMember hv
            all_goals exact hnextMember hv
        | object obj =>
            dsimp only
            cases hv : f.value <;> dsimp only
            case obj entries =>
              rw [hv] at hentry
              have htoScan (hlenLe : entries.len ≤ obj.fields.size) :
                  (∀ g ∈ ([{ f with ty := cand.ty, value := .obj entries, work := .objectScan 0 }] : List Frame), WfFrame mt g) ∧
                  stackPot mt [{ f with ty := cand.ty, value := .obj entries, work := .objectScan 0 }] < framePot mt f := by
                refine ⟨?_, ?_⟩
                · intro g hg; simp at hg; subst hg
                  refine ⟨hcandIn, ⟨obj, hcty⟩, entries, rfl, ?_, Nat.zero_le _⟩
                  simpa [hcty] using hlenLe
                · simp only [stackPot, framePot, hw, hv, hty, Nat.sub_zero]
                  have hpos : 1 ≤ members.size - member := by omega
                  have hmul : entries.len + 2 ≤ (members.size - member) * (entries.len + 2) := by
                    simpa using Nat.mul_le_mul_right (entries.len + 2) hpos
                  omega
              by_cases hbounds : (decide (entries.len < obj.required) || decide (entries.len > obj.fields.size)) = true
              · simp only [hbounds, ite_true]
                exact hnextMember hv
              · simp only [hbounds, Bool.false_eq_true, ite_false]
                have hlenLe : entries.len ≤ obj.fields.size := by
                  simp only [Bool.or_eq_true, decide_eq_true_eq] at hbounds
                  omega
                by_cases hltEntry : entry < entries.len
                · simp only [hltEntry, ite_true]
                  cases entries.get? entry with
                  | none =>
                      dsimp only
                      exact hnextMember hv
                  | some kv =>
                      dsimp only
                      cases obj.findFieldIdx? kv.1 with
                      | none =>
                          dsimp only
                          exact hnextMember hv
                      | some fidx =>
                          dsimp only
                          by_cases hbadTag : (!match members[member].tagFor? fidx with | none => true | some allowed => anyLiteralFits kv.2 allowed) = true
                          · simp only [hbadTag, ite_true]
                            exact hnextMember hv
                          · simp only [hbadTag, Bool.false_eq_true, ite_false]
                            by_cases hend : (entry + 1 == entries.len) = true
                            · simp only [hend, ite_true]
                              by_cases hreqOk : ((if hf : fidx < obj.fields.size then if !obj.fields[fidx].optional then req + 1 else req else req) == obj.required) = true
                              · simp only [hreqOk, ite_true]
                                exact htoScan hlenLe
                              · simp only [hreqOk, Bool.false_eq_true, ite_false]
                                exact hnextMember hv
                            · simp only [hend, Bool.false_eq_true, ite_false]
                              refine ⟨?_, ?_⟩
                              · intro g hg; simp at hg; subst hg
                                refine ⟨htyLt, ⟨members, hty⟩, ?_⟩
                                dsimp only
                                omega
                              · simp only [stackPot, framePot, hw, hv, hty]
                                omega
                · simp only [hltEntry, ite_false]
                  by_cases hreq0 : (req == obj.required) = true
                  · simp only [hreq0, ite_true]
                    exact htoScan hlenLe
                  · simp only [hreq0, Bool.false_eq_true, ite_false]
                    exact hnextMember hv
            all_goals exact hnextMember hv
        | union _ =>
            simp [Ty.isUnion] at hnoU
      · simp only [hm, dite_false]
  | objectScan entry =>
      rw [hw] at hwork
      rcases hwork with ⟨⟨obj, htyO⟩, ⟨entries, hv, hlenCap, hentry⟩⟩
      rw [hty] at htyO; cases htyO
      unfold stepFrame
      rw [hty, hw, hv]
      dsimp only
      by_cases hlt : entry < entries.len
      · simp only [hlt, ite_true]
        cases entries.get? entry with
        | none => trivial
        | some kv =>
            dsimp only
            by_cases hfound : (obj.findFieldIdx? kv.1).isSome = true
            · simp only [hfound, ite_true]
              refine ⟨?_, ?_⟩
              · intro g hg; simp at hg; subst hg
                exact ⟨htyLt, ⟨obj, hty⟩, entries, rfl, hlenCap, by omega⟩
              · simp only [stackPot, framePot, hw, hv]; omega
            · simp only [hfound, Bool.false_eq_true, ite_false]
      · simp only [hlt, ite_false]
        refine ⟨?_, ?_⟩
        · intro g hg; simp at hg; subst hg
          exact ⟨htyLt, obj, entries, hty, rfl, Nat.zero_le _⟩
        · have hobjW : obj.fields.size ≤ mt.maxWidth := by simpa [Ty.localWidth] using hwidth
          simp only [stackPot, framePot, hw, hv, hty, Nat.sub_zero]
          have hmul : obj.fields.size * (objPot (mt.maxWidth + 1) entries + 1) + (objPot (mt.maxWidth + 1) entries + 1) ≤
              (mt.maxWidth + 1) * (objPot (mt.maxWidth + 1) entries + 1) := by
            have h1 : obj.fields.size + 1 ≤ mt.maxWidth + 1 := by omega
            have h2 := Nat.mul_le_mul_right (objPot (mt.maxWidth + 1) entries + 1) h1
            simpa [Nat.add_mul] using h2
          omega
  | objectWalk field =>
      rw [hw] at hwork
      rcases hwork with ⟨obj, entries, htyO, hv, hfield⟩
      rw [hty] at htyO; cases htyO
      unfold stepFrame
      rw [hty, hw, hv]
      dsimp only
      by_cases hfLt : field < obj.fields.size
      · simp only [hfLt, dite_true]
        let spec := obj.fields[field]
        have hspecMem : obj.fields[field]? = some spec := Array.getElem?_eq_getElem hfLt
        have hspecIn : spec.ty < mt.types.size := hwf.object_in_bounds f.ty obj field spec hty hspecMem
        cases hfind : entries.findKey? spec.key with
        | some child =>
            dsimp only
            refine ⟨?_, ?_⟩
            · intro g hg
              simp at hg
              rcases hg with rfl | rfl
              · exact ⟨hspecIn, trivial⟩
              · exact ⟨htyLt, obj, entries, hty, rfl, by omega⟩
            · have hchildLe := findKey_le_objPot (mt.maxWidth + 1) entries spec.key child hfind
              simp only [stackPot, framePot, hw, hv, hty]
              have hsub : obj.fields.size - (field + 1) + 1 = obj.fields.size - field := by omega
              have hmul : (obj.fields.size - (field + 1)) * (objPot (mt.maxWidth + 1) entries + 1) +
                  (objPot (mt.maxWidth + 1) entries + 1) =
                  (obj.fields.size - field) * (objPot (mt.maxWidth + 1) entries + 1) := by
                rw [← hsub, Nat.add_mul, Nat.one_mul]
              omega
        | none =>
            dsimp only
            cases hopt : obj.fields[field].optional
            · simp only [Bool.not_false, ite_true]
            · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
              refine ⟨?_, ?_⟩
              · intro g hg; simp at hg; subst hg
                exact ⟨htyLt, obj, entries, hty, rfl, by omega⟩
              · simp only [stackPot, framePot, hw, hv, hty]
                have hsub : obj.fields.size - (field + 1) + 1 = obj.fields.size - field := by omega
                have hmul : (obj.fields.size - (field + 1)) * (objPot (mt.maxWidth + 1) entries + 1) +
                    (objPot (mt.maxWidth + 1) entries + 1) =
                    (obj.fields.size - field) * (objPot (mt.maxWidth + 1) entries + 1) := by
                  rw [← hsub, Nat.add_mul, Nat.one_mul]
                omega
      · simp only [hfLt, dite_false]
        refine ⟨(by intro g hg; cases hg), ?_⟩
        simp only [stackPot, framePot, hw, hv, hty]
        omega
  | array idx =>
      rw [hw] at hwork
      rcases hwork with ⟨elemTy, items, htyA, hv, hidx⟩
      rw [hty] at htyA; cases htyA
      have helemIn : elemTy < mt.types.size := hwf.array_in_bounds f.ty elemTy hty
      unfold stepFrame
      rw [hty, hw, hv]
      dsimp only
      by_cases hlt : idx < items.len
      · simp only [hlt, ite_true]
        rcases get?_some_of_lt_len items idx hlt with ⟨child, hget⟩
        rw [hget]
        dsimp only
        refine ⟨?_, ?_⟩
        · intro g hg
          simp at hg
          rcases hg with rfl | rfl
          · exact ⟨helemIn, trivial⟩
          · exact ⟨htyLt, elemTy, items, hty, rfl, by omega⟩
        · have hsplit := arrRemPot_split (mt.maxWidth + 1) items idx child hget
          simp only [stackPot, framePot, hw, hv, hsplit]
          omega
      · simp only [hlt, ite_false]
        refine ⟨(by intro g hg; cases hg), ?_⟩
        simp only [stackPot, framePot, hw, hv]
        omega
  | tuple idx =>
      rw [hw] at hwork
      rcases hwork with ⟨elems, items, htyT, hv, hlenEq, hidx⟩
      rw [hty] at htyT; cases htyT
      unfold stepFrame
      rw [hty, hw, hv]
      dsimp only
      by_cases hlt : idx < elems.size
      · simp only [hlt, dite_true]
        have helemMem : elems[idx]? = some elems[idx] := Array.getElem?_eq_getElem hlt
        have helemIn : elems[idx] < mt.types.size := hwf.tuple_in_bounds f.ty elems idx elems[idx] hty helemMem
        rcases get?_some_of_lt_len items idx (by omega) with ⟨child, hget⟩
        rw [hget]
        dsimp only
        refine ⟨?_, ?_⟩
        · intro g hg
          simp at hg
          rcases hg with rfl | rfl
          · exact ⟨helemIn, trivial⟩
          · exact ⟨htyLt, elems, items, hty, rfl, hlenEq, by omega⟩
        · have hsplit := arrRemPot_split (mt.maxWidth + 1) items idx child hget
          simp only [stackPot, framePot, hw, hv, hsplit]
          omega
      · simp only [hlt, dite_false]
        refine ⟨(by intro g hg; cases hg), ?_⟩
        simp only [stackPot, framePot, hw, hv]
        omega

/-!
## Total Termination Proof (`checkRunTotal`)
-/

def WfStack (mt : MessageType) (stack : List Frame) : Prop :=
  ∀ f ∈ stack, WfFrame mt f

/-- **Total Crossing Validator (`checkRunLoop`)**:
Terminates unconditionally for every well-formed `MessageType` (including cyclic/recursive types!)
and every finite `Val` by well-founded recursion on `stackPot mt stack`! -/
def checkRunLoop (mt : MessageType) (hwf : WfMessageType mt)
    (stack : List Frame) (hstack : WfStack mt stack) : Outcome :=
  match stack with
  | [] => .fits
  | f :: rest =>
      have hf : WfFrame mt f := hstack f (List.Mem.head _)
      have hprog := stepFrame_decreases_pot hwf hf
      match hact : stepFrame mt f with
      | .misfit extra _ => .misfit (placeOf (f :: rest) extra)
      | .frames repl _ =>
          have hprog' : (∀ g ∈ repl, WfFrame mt g) ∧ stackPot mt repl < framePot mt f := by
            simpa [hact] using hprog
          have hwfNext : WfStack mt (repl ++ rest) := by
            intro g hg
            rcases List.mem_append.mp hg with h1 | h2
            · exact hprog'.1 g h1
            · exact hstack g (List.Mem.tail _ h2)
          have hdec : stackPot mt (repl ++ rest) < stackPot mt (f :: rest) := by
            rw [stackPot_append]
            simp only [stackPot]
            have := hprog'.2
            omega
          checkRunLoop mt hwf (repl ++ rest) hwfNext
termination_by stackPot mt stack
decreasing_by exact hdec

def initFrame (mt : MessageType) (rootVal : Val) : Frame :=
  { ty := mt.root, value := rootVal, step := none, work := .enter }

/-- **Theorem 1A (Crossing Validator Total Termination)**:
Every crossing check from `(mt.root, rootVal)` terminates with `.fits` or `.misfit path`
(never `.pending` and never diverging, even on cyclic/recursive `MessageType`s!). -/
def checkTotal (mt : MessageType) (hwf : WfMessageType mt) (rootVal : Val) : Outcome :=
  checkRunLoop mt hwf [initFrame mt rootVal] (by
    intro f hf
    simp at hf
    subst hf
    exact ⟨hwf.root_in_bounds, trivial⟩)

theorem checkRunLoop_never_pending (mt : MessageType) (hwf : WfMessageType mt) :
    ∀ (stack : List Frame) (hstack : WfStack mt stack),
      checkRunLoop mt hwf stack hstack ≠ .pending := by
  intro stack
  induction stack using WellFounded.induction
    (InvImage.wf (fun s => stackPot mt s) Nat.lt_wfRel.wf) with
  | h s ih =>
      intro hstack
      cases s with
      | nil =>
          unfold checkRunLoop
          simp
      | cons f rest =>
          unfold checkRunLoop
          have hf : WfFrame mt f := hstack f (List.Mem.head _)
          have hprog := stepFrame_decreases_pot hwf hf
          split
          · simp
          · rename_i repl extra hact
            have hprog' : (∀ g ∈ repl, WfFrame mt g) ∧ stackPot mt repl < framePot mt f := by
              simpa [hact] using hprog
            have hdec : stackPot mt (repl ++ rest) < stackPot mt (f :: rest) := by
              rw [stackPot_append]; simp only [stackPot]; have := hprog'.2; omega
            exact ih (repl ++ rest) hdec _

theorem checkTotal_terminates_decisively (mt : MessageType) (hwf : WfMessageType mt) (v : Val) :
    checkTotal mt hwf v = .fits ∨ ∃ path, checkTotal mt hwf v = .misfit path := by
  have hne := checkRunLoop_never_pending mt hwf [initFrame mt v] (by
    intro f hf; simp at hf; subst hf; exact ⟨hwf.root_in_bounds, trivial⟩)
  cases h : checkTotal mt hwf v with
  | pending => exact absurd h hne
  | fits => exact .inl rfl
  | misfit p => exact .inr ⟨p, rfl⟩

/-!
## Step-Indexed Operational Validator & Soundness Proof (`check_fits_sound`)
-/

def runSteps (mt : MessageType) : Nat → List Frame → Outcome
  | _, [] => .fits
  | 0, _ :: _ => .pending
  | n + 1, f :: rest =>
      match stepFrame mt f with
      | .misfit extra _ => .misfit (placeOf (f :: rest) extra)
      | .frames repl _ => runSteps mt n (repl ++ rest)

theorem runSteps_mono (mt : MessageType) :
    ∀ {n m : Nat} {stack : List Frame} {out : Outcome},
      runSteps mt n stack = out → out ≠ .pending → n ≤ m → runSteps mt m stack = out := by
  intro n
  induction n with
  | zero =>
      intro m stack out h hne _
      cases stack with
      | nil => simp [runSteps] at h ⊢; exact h
      | cons _ _ => simp [runSteps] at h; exact absurd h.symm hne
  | succ k ih =>
      intro m stack out h hne hle
      cases stack with
      | nil => simp [runSteps] at h ⊢; exact h
      | cons f rest =>
          cases m with
          | zero => omega
          | succ m' =>
              simp only [runSteps] at h ⊢
              cases hact : stepFrame mt f with
              | misfit _ _ =>
                  rw [hact] at h
                  dsimp only at h ⊢
                  exact h
              | frames repl _ =>
                  rw [hact] at h
                  dsimp only at h ⊢
                  exact ih h hne (by omega)

/-- Context-free stack decomposition: if `a ++ b` reaches `.fits` in `n` steps, then
`a` alone reaches `.fits` in `n₁ ≤ n` steps AND `b` reaches `.fits` in `n₂ ≤ n` steps
(and when `a` is non-empty, `n₂ < n`)! -/
theorem runSteps_append_fits (mt : MessageType) :
    ∀ {n : Nat} {a b : List Frame},
      runSteps mt n (a ++ b) = .fits →
      (∃ n₁ ≤ n, runSteps mt n₁ a = .fits) ∧
      (∃ n₂ ≤ n, (a ≠ [] → n₂ < n) ∧ runSteps mt n₂ b = .fits) := by
  intro n
  induction n with
  | zero =>
      intro a b h
      cases a with
      | nil =>
          cases b with
          | nil => exact ⟨⟨0, Nat.le_refl _, rfl⟩, ⟨0, Nat.le_refl _, fun hc => absurd rfl hc, rfl⟩⟩
          | cons _ _ => simp [runSteps] at h
      | cons _ _ => simp [runSteps] at h
  | succ k ih =>
      intro a b h
      cases a with
      | nil =>
          simp only [List.nil_append] at h
          exact ⟨⟨0, Nat.zero_le _, rfl⟩, ⟨k + 1, Nat.le_refl _, fun hc => absurd rfl hc, h⟩⟩
      | cons f aRest =>
          simp only [List.cons_append, runSteps] at h
          cases hact : stepFrame mt f with
          | misfit _ _ => rw [hact] at h; simp at h
          | frames repl _ =>
              rw [hact] at h
              dsimp only at h
              rw [← List.append_assoc] at h
              rcases ih h with ⟨⟨n₁, hn₁, hfitA⟩, ⟨n₂, hn₂, _, hfitB⟩⟩
              refine ⟨⟨n₁ + 1, by omega, ?_⟩, ⟨n₂, by omega, fun _ => by omega, hfitB⟩⟩
              simp [runSteps, hact, hfitA]

/-- Bridges `checkRunLoop` to `runSteps`: `checkTotal mt hwf v = .fits` implies
`∃ n, runSteps mt n [initFrame mt v] = .fits`. -/
theorem checkRunLoop_to_runSteps (mt : MessageType) (hwf : WfMessageType mt) :
    ∀ (stack : List Frame) (hstack : WfStack mt stack),
      ∃ n, runSteps mt n stack = checkRunLoop mt hwf stack hstack := by
  intro stack
  induction stack using WellFounded.induction
    (InvImage.wf (fun s => stackPot mt s) Nat.lt_wfRel.wf) with
  | h s ih =>
      intro hstack
      cases s with
      | nil => exact ⟨0, by unfold checkRunLoop; rfl⟩
      | cons f rest =>
          have hf : WfFrame mt f := hstack f (List.Mem.head _)
          have hprog := stepFrame_decreases_pot hwf hf
          unfold checkRunLoop
          split
          · rename_i extra cost hact
            exact ⟨1, by simp [runSteps, hact]⟩
          · rename_i repl cost hact
            have hprog' : (∀ g ∈ repl, WfFrame mt g) ∧ stackPot mt repl < framePot mt f := by
              simpa [hact] using hprog
            have hdec : stackPot mt (repl ++ rest) < stackPot mt (f :: rest) := by
              rw [stackPot_append]; simp only [stackPot]; have := hprog'.2; omega
            have hwfNext : WfStack mt (repl ++ rest) := by
              intro g hg
              rcases List.mem_append.mp hg with h1 | h2
              · exact hprog'.1 g h1
              · exact hstack g (List.Mem.tail _ h2)
            rcases ih (repl ++ rest) hdec hwfNext with ⟨n, hn⟩
            exact ⟨n + 1, by simp [runSteps, hact, hn]⟩

/-- Frame-level soundness specification: what reducing `[f]` to `.fits` guarantees! -/
def FramePost (mt : MessageType) (f : Frame) : Prop :=
  match f.work with
  | .enter => Fits mt f.ty f.value
  | .union member _ _ =>
      ∃ (members : Array Member) (midx : Nat) (m : Member),
        mt.types[f.ty]? = some (Ty.union members) ∧
        member ≤ midx ∧
        members[midx]? = some m ∧
        Fits mt m.ty f.value
  | .objectScan startEntry =>
      ∃ (obj : ObjectSpec) (entries : ObjEntries),
        mt.types[f.ty]? = some (Ty.object obj) ∧
        f.value = .obj entries ∧
        entries.len ≤ obj.fields.size ∧
        (∀ (idx : Nat) (k : Nat) (v : Val), startEntry ≤ idx → entries.get? idx = some (k, v) → (obj.findFieldIdx? k).isSome = true) ∧
        (∀ (fidx : Nat) (field : Field) (child : Val),
          obj.fields[fidx]? = some field →
          entries.findKey? field.key = some child →
          Fits mt field.ty child) ∧
        (∀ (fidx : Nat) (field : Field),
          obj.fields[fidx]? = some field →
          entries.findKey? field.key = none →
          field.optional = true)
  | .objectWalk startField =>
      ∃ (obj : ObjectSpec) (entries : ObjEntries),
        mt.types[f.ty]? = some (Ty.object obj) ∧
        f.value = .obj entries ∧
        (∀ (fidx : Nat) (field : Field) (child : Val),
          startField ≤ fidx →
          obj.fields[fidx]? = some field →
          entries.findKey? field.key = some child →
          Fits mt field.ty child) ∧
        (∀ (fidx : Nat) (field : Field),
          startField ≤ fidx →
          obj.fields[fidx]? = some field →
          entries.findKey? field.key = none →
          field.optional = true)
  | .array startIdx =>
      ∃ (elemTy : Nat) (items : ValList),
        mt.types[f.ty]? = some (Ty.array elemTy) ∧
        f.value = .arr items ∧
        (∀ (idx : Nat) (child : Val), startIdx ≤ idx → items.get? idx = some child → Fits mt elemTy child)
  | .tuple startIdx =>
      ∃ (elems : Array Nat) (items : ValList),
        mt.types[f.ty]? = some (Ty.tuple elems) ∧
        f.value = .arr items ∧
        items.len = elems.size ∧
        (∀ (idx : Nat) (elemTy : Nat) (child : Val), startIdx ≤ idx → elems[idx]? = some elemTy → items.get? idx = some child → Fits mt elemTy child)

theorem get?_none_of_ge_len :
    ∀ (items : ValList) (idx : Nat), items.len ≤ idx → items.get? idx = none
  | .nil, _, _ => rfl
  | .cons _ tl, idx + 1, h => by
      simp [ValList.len] at h
      exact get?_none_of_ge_len tl idx (by omega)
  | .cons _ _, 0, h => by simp [ValList.len] at h

theorem obj_get?_none_of_ge_len :
    ∀ (entries : ObjEntries) (idx : Nat), entries.len ≤ idx → entries.get? idx = none
  | .nil, _, _ => rfl
  | .cons _ _ tl, idx + 1, h => by
      simp [ObjEntries.len] at h
      exact obj_get?_none_of_ge_len tl idx (by omega)
  | .cons _ _ _, 0, h => by simp [ObjEntries.len] at h

/-- **Inductive Single-Frame Soundness**: for any number of steps `n`, if `runSteps mt n [f] = .fits`
on a well-formed frame `f`, then `FramePost mt f` holds! -/
theorem runSteps_single_sound {mt : MessageType} (hwf : WfMessageType mt) :
    ∀ (n : Nat) (f : Frame),
      WfFrame mt f →
      runSteps mt n [f] = .fits →
      FramePost mt f := by
  intro n
  induction n using WellFounded.induction Nat.lt_wfRel.wf with
  | h n ih =>
      intro f hwfF hrun
      cases n with
      | zero => simp [runSteps] at hrun
      | succ k =>
          rcases hwfF with ⟨htyLt, hworkWf⟩
          have hty : mt.types[f.ty]? = some mt.types[f.ty] := Array.getElem?_eq_getElem htyLt
          simp only [runSteps] at hrun
          cases hw : f.work with
          | enter =>
              simp only [FramePost, hw]
              unfold stepFrame at hrun
              rw [hty, hw] at hrun
              dsimp only at hrun
              cases htyEq : mt.types[f.ty] <;> rw [htyEq] at hrun hty <;> dsimp only at hrun
              · -- number
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case number n => exact Fits.number hty
                all_goals cases hrun
              · -- string
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case str s => exact Fits.string hty
                all_goals cases hrun
              · -- boolean
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case bool b => exact Fits.boolean hty
                all_goals cases hrun
              · -- null
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case null => exact Fits.null hty
                all_goals cases hrun
              · -- undefined
                cases hrun
              · -- literal
                rename_i lit
                by_cases hlit : fitsLiteral f.value lit = true
                · exact Fits.literal hty hlit
                · simp [hlit] at hrun
              · -- array
                rename_i elemTy
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case arr items =>
                  have hf' : WfFrame mt { f with value := .arr items, work := .array 0 } :=
                    ⟨htyLt, elemTy, items, hty, rfl, Nat.zero_le _⟩
                  have hpost := ih k (Nat.lt_succ_self k) { f with value := .arr items, work := .array 0 } hf' hrun
                  rcases hpost with ⟨elemTy', items', hty', hv', hall⟩
                  rw [hty] at hty'; cases hty'
                  cases hv'
                  exact Fits.array hty (fun idx c hc => hall idx c (Nat.zero_le _) hc)
                all_goals cases hrun
              · -- tuple
                rename_i elems
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case arr items =>
                  by_cases hlen : (items.len == elems.size) = true
                  · simp only [hlen, ite_true] at hrun
                    have hlenEq : items.len = elems.size := beq_iff_eq.mp hlen
                    have hf' : WfFrame mt { f with value := .arr items, work := .tuple 0 } :=
                      ⟨htyLt, elems, items, hty, rfl, hlenEq, Nat.zero_le _⟩
                    have hpost := ih k (Nat.lt_succ_self k) { f with value := .arr items, work := .tuple 0 } hf' hrun
                    rcases hpost with ⟨elems', items', hty', hv', _, hall⟩
                    rw [hty] at hty'; cases hty'
                    cases hv'
                    exact Fits.tuple hty hlenEq (fun idx et c he hc => hall idx et c (Nat.zero_le _) he hc)
                  · simp [hlen] at hrun
                all_goals cases hrun
              · -- object
                rename_i obj
                cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                case obj entries =>
                  by_cases hle : entries.len ≤ obj.fields.size
                  · simp only [hle, ite_true] at hrun
                    have hf' : WfFrame mt { f with value := .obj entries, work := .objectScan 0 } := by
                      refine ⟨htyLt, ⟨obj, hty⟩, entries, rfl, ?_, Nat.zero_le _⟩
                      simpa [hty] using hle
                    have hpost := ih k (Nat.lt_succ_self k) { f with value := .obj entries, work := .objectScan 0 } hf' hrun
                    rcases hpost with ⟨obj', entries', hty', hv', _, hkeys, hfSome, hfNone⟩
                    rw [hty] at hty'; cases hty'
                    cases hv'
                    exact Fits.object hty hle (fun idx key val hget => hkeys idx key val (Nat.zero_le _) hget) hfSome hfNone
                  · simp [hle] at hrun
                all_goals cases hrun
              · -- union
                rename_i members
                have hf' : WfFrame mt { f with work := .union 0 0 0 } := by
                  refine ⟨htyLt, ⟨members, hty⟩, ?_⟩
                  cases f.value <;> simp
                have hpost := ih k (Nat.lt_succ_self k) { f with work := .union 0 0 0 } hf' hrun
                rcases hpost with ⟨members', midx, m, hty', _, hmem, hfitM⟩
                rw [hty] at hty'; cases hty'
                exact Fits.union hty hmem hfitM
          | array startIdx =>
              rw [hw] at hworkWf
              rcases hworkWf with ⟨elemTy, items, htyA, hv, hidxLe⟩
              simp only [FramePost, hw]
              unfold stepFrame at hrun
              rw [htyA, hw, hv] at hrun
              dsimp only at hrun
              by_cases hlt : startIdx < items.len
              · simp only [hlt, ite_true] at hrun
                rcases get?_some_of_lt_len items startIdx hlt with ⟨child, hget⟩
                rw [hget] at hrun
                dsimp only at hrun
                rcases runSteps_append_fits mt (a := [_]) (b := [_]) hrun with ⟨⟨n₁, hn₁, hfitChild⟩, ⟨n₂, hn₂, _, hfitRest⟩⟩
                have helemIn : elemTy < mt.types.size := hwf.array_in_bounds f.ty elemTy htyA
                have hchildFit : Fits mt elemTy child := by
                  have := ih n₁ (show n₁ < k + 1 by omega) { ty := elemTy, value := child, step := some (.index startIdx), work := .enter }
                    ⟨helemIn, trivial⟩ hfitChild
                  simpa [FramePost] using this
                have hrestWf : WfFrame mt { f with value := .arr items, work := .array (startIdx + 1) } :=
                  ⟨htyLt, elemTy, items, htyA, rfl, by omega⟩
                have hrestPost := ih n₂ (show n₂ < k + 1 by omega) { f with value := .arr items, work := .array (startIdx + 1) } hrestWf hfitRest
                rcases hrestPost with ⟨elemTy', items', hty', hv', hall⟩
                rw [htyA] at hty'; cases hty'
                cases hv'
                refine ⟨elemTy, items, htyA, hv, fun idx c hge hc => ?_⟩
                by_cases heq : idx = startIdx
                · subst heq; rw [hget] at hc; cases hc; exact hchildFit
                · exact hall idx c (by omega) hc
              · refine ⟨elemTy, items, htyA, hv, fun idx c hge hc => ?_⟩
                have hnone := get?_none_of_ge_len items idx (by omega)
                rw [hnone] at hc; cases hc
          | tuple startIdx =>
              rw [hw] at hworkWf
              rcases hworkWf with ⟨elems, items, htyT, hv, hlenEq, hidxLe⟩
              simp only [FramePost, hw]
              unfold stepFrame at hrun
              rw [htyT, hw, hv] at hrun
              dsimp only at hrun
              by_cases hlt : startIdx < elems.size
              · simp only [hlt, dite_true] at hrun
                rcases get?_some_of_lt_len items startIdx (by omega) with ⟨child, hget⟩
                rw [hget] at hrun
                dsimp only at hrun
                rcases runSteps_append_fits mt (a := [_]) (b := [_]) hrun with ⟨⟨n₁, hn₁, hfitChild⟩, ⟨n₂, hn₂, _, hfitRest⟩⟩
                have helemMem : elems[startIdx]? = some elems[startIdx] := Array.getElem?_eq_getElem hlt
                have helemIn : elems[startIdx] < mt.types.size := hwf.tuple_in_bounds f.ty elems startIdx elems[startIdx] htyT helemMem
                have hchildFit : Fits mt elems[startIdx] child := by
                  have := ih n₁ (show n₁ < k + 1 by omega) { ty := elems[startIdx], value := child, step := some (.index startIdx), work := .enter }
                    ⟨helemIn, trivial⟩ hfitChild
                  simpa [FramePost] using this
                have hrestWf : WfFrame mt { f with value := .arr items, work := .tuple (startIdx + 1) } :=
                  ⟨htyLt, elems, items, htyT, rfl, hlenEq, by omega⟩
                have hrestPost := ih n₂ (show n₂ < k + 1 by omega) { f with value := .arr items, work := .tuple (startIdx + 1) } hrestWf hfitRest
                rcases hrestPost with ⟨elems', items', hty', hv', _, hall⟩
                rw [htyT] at hty'; cases hty'
                cases hv'
                refine ⟨elems, items, htyT, hv, hlenEq, fun idx et c hge he hc => ?_⟩
                by_cases heq : idx = startIdx
                · subst heq
                  rw [helemMem] at he; cases he
                  rw [hget] at hc; cases hc
                  exact hchildFit
                · exact hall idx et c (by omega) he hc
              · refine ⟨elems, items, htyT, hv, hlenEq, fun idx et c hge he _ => ?_⟩
                have : idx < elems.size := (Array.getElem?_eq_some_iff.mp he).1
                omega
          | objectWalk startField =>
              rw [hw] at hworkWf
              rcases hworkWf with ⟨obj, entries, htyO, hv, hfLe⟩
              simp only [FramePost, hw]
              unfold stepFrame at hrun
              rw [htyO, hw, hv] at hrun
              dsimp only at hrun
              by_cases hlt : startField < obj.fields.size
              · simp only [hlt, dite_true] at hrun
                let spec := obj.fields[startField]
                have hspecMem : obj.fields[startField]? = some spec := Array.getElem?_eq_getElem hlt
                have hspecIn : spec.ty < mt.types.size := hwf.object_in_bounds f.ty obj startField spec htyO hspecMem
                cases hfind : entries.findKey? spec.key with
                | some child =>
                    rw [hfind] at hrun
                    dsimp only at hrun
                    rcases runSteps_append_fits mt (a := [_]) (b := [_]) hrun with ⟨⟨n₁, hn₁, hfitChild⟩, ⟨n₂, hn₂, _, hfitRest⟩⟩
                    have hchildFit : Fits mt spec.ty child := by
                      have := ih n₁ (show n₁ < k + 1 by omega) { ty := spec.ty, value := child, step := some (.key spec.key), work := .enter }
                        ⟨hspecIn, trivial⟩ hfitChild
                      simpa [FramePost] using this
                    have hrestWf : WfFrame mt { f with value := .obj entries, work := .objectWalk (startField + 1) } :=
                      ⟨htyLt, obj, entries, htyO, rfl, by omega⟩
                    have hrestPost := ih n₂ (show n₂ < k + 1 by omega) { f with value := .obj entries, work := .objectWalk (startField + 1) } hrestWf hfitRest
                    rcases hrestPost with ⟨obj', entries', hty', hv', hfSome, hfNone⟩
                    rw [htyO] at hty'; cases hty'
                    cases hv'
                    refine ⟨obj, entries, htyO, hv, ?_, ?_⟩
                    · intro fidx fld c hge hfld hfk
                      by_cases heq : fidx = startField
                      · subst heq
                        rw [hspecMem] at hfld; injection hfld with hfldEq; subst hfldEq
                        rw [hfind] at hfk; cases hfk
                        exact hchildFit
                      · exact hfSome fidx fld c (by omega) hfld hfk
                    · intro fidx fld hge hfld hfk
                      by_cases heq : fidx = startField
                      · subst heq
                        rw [hspecMem] at hfld; injection hfld with hfldEq; subst hfldEq
                        rw [hfind] at hfk; cases hfk
                      · exact hfNone fidx fld (by omega) hfld hfk
                | none =>
                    rw [hfind] at hrun
                    dsimp only at hrun
                    cases hopt : obj.fields[startField].optional
                    · rw [hopt] at hrun
                      simp only [Bool.not_false, ite_true] at hrun
                      cases hrun
                    · rw [hopt] at hrun
                      simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hrun
                      have hrestWf : WfFrame mt { f with value := .obj entries, work := .objectWalk (startField + 1) } :=
                        ⟨htyLt, obj, entries, htyO, rfl, by omega⟩
                      have hrestPost := ih k (Nat.lt_succ_self k) { f with value := .obj entries, work := .objectWalk (startField + 1) } hrestWf hrun
                      rcases hrestPost with ⟨obj', entries', hty', hv', hfSome, hfNone⟩
                      rw [htyO] at hty'; cases hty'
                      cases hv'
                      refine ⟨obj, entries, htyO, hv, ?_, ?_⟩
                      · intro fidx fld c hge hfld hfk
                        by_cases heq : fidx = startField
                        · subst heq
                          rw [hspecMem] at hfld; injection hfld with hfldEq; subst hfldEq
                          rw [hfind] at hfk; cases hfk
                        · exact hfSome fidx fld c (by omega) hfld hfk
                      · intro fidx fld hge hfld hfk
                        by_cases heq : fidx = startField
                        · subst heq
                          rw [hspecMem] at hfld; injection hfld with hfldEq; subst hfldEq
                          exact hopt
                        · exact hfNone fidx fld (by omega) hfld hfk
              · refine ⟨obj, entries, htyO, hv, ?_, ?_⟩
                · intro fidx fld _ hge hfld _
                  have : fidx < obj.fields.size := (Array.getElem?_eq_some_iff.mp hfld).1
                  omega
                · intro fidx fld hge hfld _
                  have : fidx < obj.fields.size := (Array.getElem?_eq_some_iff.mp hfld).1
                  omega
          | objectScan startEntry =>
              rw [hw] at hworkWf
              rcases hworkWf with ⟨⟨obj, htyO⟩, ⟨entries, hv, hlenCap, heLe⟩⟩
              have hlenLe : entries.len ≤ obj.fields.size := by simpa [htyO] using hlenCap
              simp only [FramePost, hw]
              unfold stepFrame at hrun
              rw [htyO, hw, hv] at hrun
              dsimp only at hrun
              by_cases hlt : startEntry < entries.len
              · simp only [hlt, ite_true] at hrun
                cases hget : entries.get? startEntry with
                | none => rw [hget] at hrun; cases hrun
                | some kv =>
                    rw [hget] at hrun
                    dsimp only at hrun
                    by_cases hfound : (obj.findFieldIdx? kv.1).isSome = true
                    · simp only [hfound, ite_true] at hrun
                      have hrestWf : WfFrame mt { f with value := .obj entries, work := .objectScan (startEntry + 1) } :=
                        ⟨htyLt, ⟨obj, htyO⟩, entries, rfl, hlenCap, by omega⟩
                      have hrestPost := ih k (Nat.lt_succ_self k) { f with value := .obj entries, work := .objectScan (startEntry + 1) } hrestWf hrun
                      rcases hrestPost with ⟨obj', entries', hty', hv', _, hkeys, hfSome, hfNone⟩
                      rw [htyO] at hty'; cases hty'
                      cases hv'
                      refine ⟨obj, entries, htyO, hv, hlenLe, fun idx key val hge hgetIdx => ?_, hfSome, hfNone⟩
                      by_cases heq : idx = startEntry
                      · subst heq
                        rw [hget] at hgetIdx; injection hgetIdx with hkv
                        cases kv; cases hkv
                        exact hfound
                      · exact hkeys idx key val (by omega) hgetIdx
                    · simp [hfound] at hrun
              · simp only [hlt, ite_false] at hrun
                have hwalkWf : WfFrame mt { f with value := .obj entries, work := .objectWalk 0 } :=
                  ⟨htyLt, obj, entries, htyO, rfl, Nat.zero_le _⟩
                have hwalkPost := ih k (Nat.lt_succ_self k) { f with value := .obj entries, work := .objectWalk 0 } hwalkWf hrun
                rcases hwalkPost with ⟨obj', entries', hty', hv', hfSome, hfNone⟩
                rw [htyO] at hty'; cases hty'
                cases hv'
                refine ⟨obj, entries, htyO, hv, hlenLe, fun idx key val hge hgetIdx => ?_,
                  fun fidx fld c hfld hfk => hfSome fidx fld c (Nat.zero_le _) hfld hfk,
                  fun fidx fld hfld hfk => hfNone fidx fld (Nat.zero_le _) hfld hfk⟩
                have hnone := obj_get?_none_of_ge_len entries idx (by omega)
                rw [hnone] at hgetIdx; cases hgetIdx
          | union member entry req =>
              rw [hw] at hworkWf
              rcases hworkWf with ⟨⟨members, htyU⟩, hentry⟩
              simp only [FramePost, hw]
              unfold stepFrame at hrun
              rw [htyU, hw] at hrun
              dsimp only at hrun
              by_cases hm : member < members.size
              · simp only [hm, dite_true] at hrun
                let cand := members[member]
                have hcandMem : members[member]? = some cand := Array.getElem?_eq_getElem hm
                have hcandIn : cand.ty < mt.types.size := hwf.union_in_bounds f.ty members member cand htyU hcandMem
                have hcty : mt.types[cand.ty]? = some mt.types[cand.ty] := Array.getElem?_eq_getElem hcandIn
                have hnoU : mt.types[cand.ty].isUnion = false := hwf.no_nested_union f.ty members member cand htyU hcandMem mt.types[cand.ty] hcty
                have hskip : ∀ {v' : Val}, f.value = v' →
                    runSteps mt k [{ f with value := v', work := .union (member + 1) 0 0 }] = .fits →
                    ∃ (members : Array Member) (midx : Nat) (m : Member),
                      mt.types[f.ty]? = some (Ty.union members) ∧
                      member ≤ midx ∧
                      members[midx]? = some m ∧
                      Fits mt m.ty v' := by
                  intro v' hv' hrunNext
                  cases hv'
                  have hnextWf : WfFrame mt { f with work := .union (member + 1) 0 0 } := by
                    refine ⟨htyLt, ⟨members, htyU⟩, ?_⟩
                    cases f.value <;> simp
                  have hpost := ih k (Nat.lt_succ_self k) { f with work := .union (member + 1) 0 0 } hnextWf hrunNext
                  rcases hpost with ⟨members', midx, m, hty', hge, hmem, hfitM⟩
                  rw [htyU] at hty'; cases hty'
                  exact ⟨members, midx, m, htyU, by omega, hmem, hfitM⟩
                rw [hcty] at hrun
                cases hctyEq : mt.types[cand.ty] <;> rw [hctyEq] at hrun hcty hnoU <;> dsimp only at hrun
                · -- number
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case number n =>
                    exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem, Fits.number hcty⟩
                  all_goals exact hskip hv hrun
                · -- string
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case str s =>
                    exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem, Fits.string hcty⟩
                  all_goals exact hskip hv hrun
                · -- boolean
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case bool b =>
                    exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem, Fits.boolean hcty⟩
                  all_goals exact hskip hv hrun
                · -- null
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case null =>
                    exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem, Fits.null hcty⟩
                  all_goals exact hskip hv hrun
                · -- undefined
                  exact hskip rfl hrun
                · -- literal
                  rename_i lit
                  by_cases hlit : fitsLiteral f.value lit = true
                  · exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem, Fits.literal hcty hlit⟩
                  · simp only [hlit, Bool.false_eq_true, ite_false] at hrun
                    exact hskip rfl hrun
                · -- array
                  rename_i elemTy
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case arr items =>
                    have harrWf : WfFrame mt { f with ty := cand.ty, value := .arr items, work := .array 0 } :=
                      ⟨hcandIn, elemTy, items, hcty, rfl, Nat.zero_le _⟩
                    have hpost := ih k (Nat.lt_succ_self k) { f with ty := cand.ty, value := .arr items, work := .array 0 } harrWf hrun
                    rcases hpost with ⟨elemTy', items', hcty', hv', hall⟩
                    rw [hcty] at hcty'; cases hcty'
                    cases hv'
                    exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem,
                      Fits.array hcty (fun idx c hc => hall idx c (Nat.zero_le _) hc)⟩
                  all_goals exact hskip hv hrun
                · -- tuple
                  rename_i elems
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case arr items =>
                    by_cases hlen : (items.len == elems.size) = true
                    · simp only [hlen, ite_true] at hrun
                      have hlenEq : items.len = elems.size := beq_iff_eq.mp hlen
                      have htupWf : WfFrame mt { f with ty := cand.ty, value := .arr items, work := .tuple 0 } :=
                        ⟨hcandIn, elems, items, hcty, rfl, hlenEq, Nat.zero_le _⟩
                      have hpost := ih k (Nat.lt_succ_self k) { f with ty := cand.ty, value := .arr items, work := .tuple 0 } htupWf hrun
                      rcases hpost with ⟨elems', items', hcty', hv', _, hall⟩
                      rw [hcty] at hcty'; cases hcty'
                      cases hv'
                      exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem,
                        Fits.tuple hcty hlenEq (fun idx et c he hc => hall idx et c (Nat.zero_le _) he hc)⟩
                    · simp only [hlen, Bool.false_eq_true, ite_false] at hrun
                      exact hskip hv hrun
                  all_goals exact hskip hv hrun
                · -- object
                  rename_i obj
                  cases hv : f.value <;> rw [hv] at hrun <;> dsimp only at hrun
                  case obj entries =>
                    rw [hv] at hentry
                    have hscanHit (hlenLe : entries.len ≤ obj.fields.size)
                        (hrunScan : runSteps mt k [{ f with ty := cand.ty, value := .obj entries, work := .objectScan 0 }] = .fits) :
                        ∃ (members : Array Member) (midx : Nat) (m : Member),
                          mt.types[f.ty]? = some (Ty.union members) ∧
                          member ≤ midx ∧
                          members[midx]? = some m ∧
                          Fits mt m.ty (.obj entries) := by
                      have hscanWf : WfFrame mt { f with ty := cand.ty, value := .obj entries, work := .objectScan 0 } := by
                        refine ⟨hcandIn, ⟨obj, hcty⟩, entries, rfl, ?_, Nat.zero_le _⟩
                        simpa [hcty] using hlenLe
                      have hpost := ih k (Nat.lt_succ_self k) { f with ty := cand.ty, value := .obj entries, work := .objectScan 0 } hscanWf hrunScan
                      rcases hpost with ⟨obj', entries', hcty', hv', _, hkeys, hfSome, hfNone⟩
                      rw [hcty] at hcty'; cases hcty'
                      cases hv'
                      exact ⟨members, member, cand, htyU, Nat.le_refl _, hcandMem,
                        Fits.object hcty hlenLe (fun idx key val hget => hkeys idx key val (Nat.zero_le _) hget) hfSome hfNone⟩
                    by_cases hbounds : (decide (entries.len < obj.required) || decide (entries.len > obj.fields.size)) = true
                    · simp only [hbounds, ite_true] at hrun
                      exact hskip hv hrun
                    · simp only [hbounds, Bool.false_eq_true, ite_false] at hrun
                      have hlenLe : entries.len ≤ obj.fields.size := by
                        simp only [Bool.or_eq_true, decide_eq_true_eq] at hbounds
                        omega
                      by_cases hltE : entry < entries.len
                      · simp only [hltE, ite_true] at hrun
                        cases hgetE : entries.get? entry with
                        | none =>
                            rw [hgetE] at hrun; dsimp only at hrun; exact hskip hv hrun
                        | some kv =>
                            rw [hgetE] at hrun; dsimp only at hrun
                            cases hfidx : obj.findFieldIdx? kv.1 with
                            | none =>
                                rw [hfidx] at hrun; dsimp only at hrun; exact hskip hv hrun
                            | some fidx =>
                                rw [hfidx] at hrun; dsimp only at hrun
                                by_cases hbadTag : (!match members[member].tagFor? fidx with | none => true | some allowed => anyLiteralFits kv.2 allowed) = true
                                · simp only [hbadTag, ite_true] at hrun
                                  exact hskip hv hrun
                                · simp only [hbadTag, Bool.false_eq_true, ite_false] at hrun
                                  by_cases hend : (entry + 1 == entries.len) = true
                                  · simp only [hend, ite_true] at hrun
                                    by_cases hreqOk : ((if hf : fidx < obj.fields.size then if !obj.fields[fidx].optional then req + 1 else req else req) == obj.required) = true
                                    · simp only [hreqOk, ite_true] at hrun
                                      exact hscanHit hlenLe hrun
                                    · simp only [hreqOk, Bool.false_eq_true, ite_false] at hrun
                                      exact hskip hv hrun
                                  · simp only [hend, Bool.false_eq_true, ite_false] at hrun
                                    let req1 := if hf : fidx < obj.fields.size then if !obj.fields[fidx].optional then req + 1 else req else req
                                    have hstepWf : WfFrame mt { f with value := .obj entries, work := .union member (entry + 1) req1 } := by
                                      refine ⟨htyLt, ⟨members, htyU⟩, ?_⟩
                                      dsimp only; omega
                                    have hpost := ih k (Nat.lt_succ_self k) { f with value := .obj entries, work := .union member (entry + 1) req1 } hstepWf hrun
                                    rcases hpost with ⟨members', midx, m, hty', hge, hmem, hfitM⟩
                                    rw [htyU] at hty'; cases hty'
                                    exact ⟨members, midx, m, htyU, hge, hmem, hfitM⟩
                      · simp only [hltE, ite_false] at hrun
                        by_cases hreq0 : (req == obj.required) = true
                        · simp only [hreq0, ite_true] at hrun
                          exact hscanHit hlenLe hrun
                        · simp only [hreq0, Bool.false_eq_true, ite_false] at hrun
                          exact hskip hv hrun
                  all_goals exact hskip hv hrun
                · -- union: impossible by `no_nested_union`
                  simp [Ty.isUnion] at hnoU
              · simp [hm] at hrun

/-- **Theorem 1B (Crossing Validator Soundness)**:
For every well-formed `MessageType` (including cyclic/recursive types!) and every input value `v`,
if `checkTotal mt hwf v = .fits`, then `Fits mt mt.root v` holds! -/
theorem checkTotal_fits_sound (mt : MessageType) (hwf : WfMessageType mt) (v : Val)
    (hfit : checkTotal mt hwf v = .fits) :
    Fits mt mt.root v := by
  have hwfStack : WfStack mt [initFrame mt v] := by
    intro f hf; simp at hf; subst hf; exact ⟨hwf.root_in_bounds, trivial⟩
  rcases checkRunLoop_to_runSteps mt hwf [initFrame mt v] hwfStack with ⟨n, hn⟩
  have hsteps : runSteps mt n [initFrame mt v] = .fits := by
    rw [hn]; exact hfit
  have hpost := runSteps_single_sound hwf n (initFrame mt v) ⟨hwf.root_in_bounds, trivial⟩ hsteps
  simpa [FramePost, initFrame] using hpost

/-!
## Fuel-Preempted Crossing Execution (`Check::step` in `src/runtime/check.rs`)
-/

def checkMeteredStep (mt : MessageType) (stack : List Frame) :
    TtsProofs.Preemption.StepOut (List Frame) Outcome :=
  match stack with
  | [] => .done .fits 0
  | f :: rest =>
      match stepFrame mt f with
      | .misfit extra cost => .done (.misfit (placeOf (f :: rest) extra)) cost
      | .frames repl cost =>
          match repl ++ rest with
          | [] => .done .fits cost
          | nextStack => .cont nextStack cost

theorem checkUnbounded_eq_runSteps (mt : MessageType) :
    ∀ {n : Nat} {stack : List Frame} {out : Outcome},
      stack ≠ [] →
      runSteps mt n stack = out →
      out ≠ .pending →
      TtsProofs.Preemption.runUnbounded (checkMeteredStep mt) n stack = some out := by
  intro n
  induction n with
  | zero =>
      intro stack out hne h hnp
      cases stack with
      | nil => exact absurd rfl hne
      | cons _ _ => simp [runSteps] at h; exact absurd h.symm hnp
  | succ k ih =>
      intro stack out hne h hnp
      cases stack with
      | nil => exact absurd rfl hne
      | cons f rest =>
          simp only [runSteps] at h
          simp only [TtsProofs.Preemption.runUnbounded, checkMeteredStep]
          cases hact : stepFrame mt f with
          | misfit extra cost =>
              rw [hact] at h
              dsimp only at h ⊢
              exact congrArg some h
          | frames repl cost =>
              rw [hact] at h
              dsimp only at h ⊢
              cases hnext : repl ++ rest with
              | nil =>
                  rw [hnext] at h
                  dsimp only
                  simp [runSteps] at h
                  exact congrArg some h
              | cons g gs =>
                  rw [hnext] at h
                  dsimp only
                  exact ih (by simp) h hnp

/-- **Theorem 1C (Crossing Validator Preemption Equivalence & Soundness)**:
Across any two fuel slice schedules `slices₁` and `slices₂`, `Check::step` produces the
exact same `Fits` / `Misfit path` verdict as `checkTotal`, and `.fits` implies `Fits mt mt.root v`. -/
theorem check_fuel_schedule_equiv_and_sound
    (mt : MessageType) (hwf : WfMessageType mt) (v : Val) :
    ∃ n, ∀ {b : Nat}, n ≤ b →
      ∀ (slices : List Nat) (carry : Int) {out : Outcome} {rem : Int},
        TtsProofs.Preemption.runSchedule (checkMeteredStep mt) b slices [initFrame mt v] carry = .inr (out, rem) →
        out = checkTotal mt hwf v ∧ (out = .fits → Fits mt mt.root v) := by
  have hwfStack : WfStack mt [initFrame mt v] := by
    intro f hf; simp at hf; subst hf; exact ⟨hwf.root_in_bounds, trivial⟩
  rcases checkRunLoop_to_runSteps mt hwf [initFrame mt v] hwfStack with ⟨n, hn⟩
  have hnp : checkTotal mt hwf v ≠ .pending := checkRunLoop_never_pending mt hwf [initFrame mt v] hwfStack
  have hunb := checkUnbounded_eq_runSteps mt (n := n) (stack := [initFrame mt v]) (out := checkTotal mt hwf v)
    (by simp) hn hnp
  refine ⟨n, fun hb slices carry out rem hsched => ?_⟩
  have hsound := TtsProofs.Preemption.runSchedule_sound slices (carry := carry) hunb hb
  rw [hsched] at hsound
  refine ⟨hsound, fun hfits => ?_⟩
  rw [hsound] at hfits
  exact checkTotal_fits_sound mt hwf v hfits

/-!
## Large-Object `present` Map Correspondence (`check.rs:177,284,307-331`)
When `image.object_len(value) > 8`, `Check` populates `present : HashMap<u32, Value>` mapping
`field_idx -> val` during `ObjectScan` and queries `present.get(&fidx)` during `ObjectWalk`.
On deduplicated `Image` objects (`runtime/json.rs::order`) and unique schema field keys, this
lookup is observationally identical to `entries.findKey? obj.fields[fidx].key`.
-/

def NoDupKeys : ObjEntries → Prop
  | .nil => True
  | .cons k _ tl => tl.findKey? k = none ∧ NoDupKeys tl

def NoDupFieldKeys (obj : ObjectSpec) : Prop :=
  ∀ i j : Nat, (h1 : i < obj.fields.size) → (h2 : j < obj.fields.size) →
    obj.fields[i].key = obj.fields[j].key → i = j

def buildPresentMap (obj : ObjectSpec) : ObjEntries → Option (List (Nat × Val))
  | .nil => some []
  | .cons k v tl =>
      match obj.findFieldIdx? k, buildPresentMap obj tl with
      | some fidx, some rest => some ((fidx, v) :: rest)
      | _, _ => none

def presentLookup : List (Nat × Val) → Nat → Option Val
  | [], _ => none
  | (fidx, v) :: tl, target => if fidx == target then some v else presentLookup tl target

private theorem findFieldIdxGo_spec (obj : ObjectSpec) (key i ridx : Nat)
    (hgo : ObjectSpec.findFieldIdx?.go obj key i = some ridx) :
    ∃ hlt : ridx < obj.fields.size, obj.fields[ridx].key = key := by
  unfold ObjectSpec.findFieldIdx?.go at hgo
  split at hgo
  · rename_i hlt
    split at hgo
    · rename_i heq
      cases hgo
      exact ⟨hlt, Nat.eq_of_beq_eq_true heq⟩
    · exact findFieldIdxGo_spec obj key (i + 1) ridx hgo
  · cases hgo
termination_by obj.fields.size - i

theorem findFieldIdx_eq_some_spec (obj : ObjectSpec) (key ridx : Nat)
    (hfind : obj.findFieldIdx? key = some ridx) :
    ∃ hlt : ridx < obj.fields.size, obj.fields[ridx].key = key :=
  findFieldIdxGo_spec obj key 0 ridx hfind

theorem presentLookup_eq_findKey_of_noDup (obj : ObjectSpec)
    (hNoDupFields : NoDupFieldKeys obj) :
    ∀ (entries : ObjEntries) (_ : NoDupKeys entries) (map : List (Nat × Val)),
      buildPresentMap obj entries = some map →
      ∀ (fidx : Nat) (hf : fidx < obj.fields.size),
        presentLookup map fidx = entries.findKey? obj.fields[fidx].key
  | .nil, _, map, hbuild, fidx, hf => by
      simp [buildPresentMap] at hbuild
      subst hbuild
      rfl
  | .cons k v tl, ⟨_, hNoDupTl⟩, map, hbuild, fidx, hf => by
      simp only [buildPresentMap] at hbuild
      cases hfind : obj.findFieldIdx? k <;> simp only [hfind] at hbuild
      · cases hbuild
      · cases hrest : buildPresentMap obj tl <;> simp only [hrest] at hbuild
        · cases hbuild
        · rename_i ridx rest
          cases hbuild
          simp only [presentLookup, ObjEntries.findKey?]
          rcases findFieldIdx_eq_some_spec obj k ridx hfind with ⟨hrlt, hrkey⟩
          by_cases hk : k = obj.fields[fidx].key
          · have hsame : ridx = fidx := hNoDupFields ridx fidx hrlt hf (hrkey.trans hk)
            simp [hk, hsame]
          · have hne : ridx ≠ fidx := fun heq => hk (hrkey.symm.trans (by simp [heq]))
            have hbeq1 : (ridx == fidx) = false := beq_false_of_ne hne
            have hbeq2 : (k == obj.fields[fidx].key) = false := beq_false_of_ne hk
            simp only [hbeq1, hbeq2, Bool.false_eq_true, ↓reduceIte]
            exact presentLookup_eq_findKey_of_noDup obj hNoDupFields tl hNoDupTl rest hrest fidx hf

end TtsProofs.Crossing

