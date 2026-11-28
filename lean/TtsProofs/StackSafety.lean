namespace TtsProofs.StackSafety

/-!
# Operand-Stack Height Safety (`emit.rs` Frame Calculator & `interp.rs` Machine)

Formalizes all 41 bytecode instructions (`crates/tts-kernel/src/bytecode.rs`), static per-function
exception-handler tables (`HandlerSpec` / `Function.handlers`), the compiler's `Emitter`
frame-height calculator (`crates/tts-engine/src/compiler/emit.rs`), the static bytecode verifier
(`Program::verify_function_stack`), and multi-frame call-stack + exception-unwinding execution
(`crates/tts-engine/src/engine/interp.rs`), proving:
1. **Emitter Frame Bound (`emitter_frame_bound`)**: `Emitter` maintains `slots ≤ mostSlots` and
   `depth ≤ mostDepth` across all emitted instructions and expressions/statements, producing
   `frame = mostSlots + 2 + mostDepth`.
2. **Exception-Unwinding & Operand-Stack Height Safety (`unwindFrames_preserves_inv`,
   `stepMach_preserves_inv` & `runMachTrace_stack_safe`)**:
   Across all 41 `Op` variants—including `Op.throw`, recoverable runtime `End::Error` unwinding
   via `findHandler` and `unwindFrames`, asymmetric `And`/`Or` short-circuit vs fallthrough
   heights, and nested `Call`/`Return` frames with 2-word return records—every reachable state
   satisfies **`base + func.slots + 2 ≤ top ≤ base + func.frame ≤ reserved`** at every PC!
-/

inductive Builtin where
  | pop
  | slice
  | indexOf
  | startsWith
  | endsWith
  | charCodeAt
  | mapGet
  | mapSet
  | mapHas
  | mapDelete
  | mapEntries
  | hasKey
  | trim
  | trimStart
  | trimEnd
  | toLowerCase
  | toUpperCase
  | includes
  | lastIndexOf
  | split
  | replace
  | replaceAll
  | padStart
  | padEnd
  | repeat
  | arrJoin
  | arrConcat
  | arrSpread
  | objKeys
  | objAssign
  | mathFloor
  | mathCeil
  | mathRound
  | mathTrunc
  | mathAbs
  | mathMin
  | mathMax
  | numIsFinite
  | numIsNaN
  | numIsInteger
  | numIsSafeInteger
  | parseInt
  | parseFloat
  | jsonStringify
  | jsonParse
  | objValues
  | objEntries
  | objFromEntries
  | typeof_
  | at_
  | arrFlat
  | arrToReversed
  | strCharAt
  | strSubstring
  | arrIsArray
  | objHasOwn
  | strFromCharCode
  | pow
  | bitAnd
  | bitOr
  | bitXor
  | bitNot
  | shl
  | shr
  | ushr
  | arrReverse
  | arrShift
  | arrUnshift
  | arrToSorted
  | arrSort
  | objOmit
  | mapClear
  | arrWith
  | mathSqrt
  | mathSign
  | arrFill
  | mathImul
  | objIs
  | strCodePointAt
  | strFromCodePoint
  | mathClz32
  | setNew
  | setAdd
  | setValues
  | arrToSpliced
  | arrSplice
  | strIsWellFormed
  | strToWellFormed
  | mathFround
  | encodeUriComponent
  | decodeUriComponent
  | btoa
  | atob
  | regexTest
  | regexMatch
  | regexReplace
  | regexSplit
  deriving Repr, DecidableEq, Inhabited

inductive Op where
  | number (atIdx : Nat)
  | text (atIdx : Nat)
  | undefined
  | null
  | true_
  | false_
  | load (slot : Nat)
  | store (slot : Nat)
  | pop
  | object (shape : Nat)
  | array (len : Nat)
  | newMap (argc : Nat)
  | get (key : Nat)
  | length
  | size
  | set (key : Nat)
  | index
  | setIndex
  | receiver
  | push
  | builtin (b : Builtin) (argc : Nat)
  | call (callee : Nat)
  | return_
  | throw
  | jump (to : Nat)
  | jumpIfNot (to : Nat)
  | and_ (to : Nat)
  | or_ (to : Nat)
  | not_
  | neg
  | add
  | sub
  | mul
  | div
  | rem
  | lt
  | le
  | gt
  | ge
  | eq
  | ne
  deriving Repr, DecidableEq, Inhabited

/-- Exact mirror of `tts_kernel::bytecode::stack_effect` (`crates/tts-kernel/src/bytecode.rs`). -/
def stackEffect (shapes arity : Array Nat) : Op → Nat × Nat
  | .number _ | .text _ | .undefined | .null | .true_ | .false_ | .load _ => (0, 1)
  | .store _ | .pop | .jumpIfNot _ | .and_ _ | .or_ _ | .return_ | .throw => (1, 0)
  | .object shape => (shapes.getD shape 0, 1)
  | .array len => (len, 1)
  | .newMap argc => (argc, 1)
  | .get _ | .length | .size | .not_ | .neg => (1, 1)
  | .receiver | .jump _ => (0, 0)
  | .set _ => (2, 0)
  | .setIndex => (3, 0)
  | .builtin _ argc => (1 + argc, 1)
  | .call callee => (arity.getD callee 0, 1)
  | .index | .push | .add | .sub | .mul | .div | .rem
  | .lt | .le | .gt | .ge | .eq | .ne => (2, 1)

/-!
## Part 1: `emit.rs` Frame Calculator Invariant
-/

structure EmitState where
  code : Array Op
  slots : Nat
  mostSlots : Nat
  depth : Nat
  mostDepth : Nat
  deriving Repr, DecidableEq

def EmitInv (st : EmitState) : Prop :=
  st.slots ≤ st.mostSlots ∧ st.depth ≤ st.mostDepth

def EmitState.init : EmitState :=
  { code := #[], slots := 0, mostSlots := 0, depth := 0, mostDepth := 0 }

def EmitState.declareSlot (st : EmitState) : EmitState × Nat :=
  let slot := st.slots
  let slots' := st.slots + 1
  ({ st with slots := slots', mostSlots := max st.mostSlots slots' }, slot)

def EmitState.emitOp (shapes arity : Array Nat) (st : EmitState) (op : Op) : EmitState :=
  let (pops, pushes) := stackEffect shapes arity op
  let depth' := st.depth - pops + pushes
  { st with
    code := st.code.push op
    depth := depth'
    mostDepth := max st.mostDepth depth' }

def EmitState.computedFrame (st : EmitState) : Nat :=
  st.mostSlots + 2 + st.mostDepth

theorem emitInit_inv : EmitInv EmitState.init :=
  ⟨Nat.le_refl 0, Nat.le_refl 0⟩

theorem declareSlot_preserves_inv (st : EmitState) (h : EmitInv st) :
    let (st', slot) := st.declareSlot
    EmitInv st' ∧ slot < st'.mostSlots ∧ st'.depth = st.depth := by
  dsimp [EmitState.declareSlot, EmitInv] at h ⊢
  refine ⟨⟨Nat.le_max_right _ _, h.2⟩, ?_, rfl⟩
  have : st.slots + 1 ≤ max st.mostSlots (st.slots + 1) := Nat.le_max_right _ _
  omega

theorem emitOp_preserves_inv (shapes arity : Array Nat) (st : EmitState) (op : Op)
    (h : EmitInv st) :
    let st' := st.emitOp shapes arity op
    EmitInv st' ∧ st.mostDepth ≤ st'.mostDepth ∧ st.mostSlots = st'.mostSlots := by
  dsimp [EmitState.emitOp, EmitInv] at h ⊢
  exact ⟨⟨h.1, Nat.le_max_right _ _⟩, Nat.le_max_left _ _, rfl⟩

/-- **Emitter Frame Bound**: for every intermediate height `h ≤ st.mostDepth` recorded during
emission, `base + st.mostSlots + 2 + h ≤ base + st.computedFrame`. -/
theorem emitter_frame_bound (st : EmitState) (base h : Nat) (hh : h ≤ st.mostDepth) :
    base + st.mostSlots + 2 + h ≤ base + st.computedFrame := by
  unfold EmitState.computedFrame
  omega

/-!
## Part 2: Static Bytecode & Exception-Handler Height Typing (`Program::verify_function_stack`)
-/

/-- Exact mirror of `tts_kernel::bytecode::Handler` (`[start, endPc) -> target` at `stackDepth`). -/
structure HandlerSpec where
  start : Nat
  endPc : Nat
  target : Nat
  stackDepth : Nat
  deriving Repr, DecidableEq, Inhabited

structure FunctionSpec where
  code : Array Op
  params : Nat
  slots : Nat
  frame : Nat
  handlers : List HandlerSpec := []
  deriving Repr, DecidableEq

structure ProgramSpec where
  functions : Array FunctionSpec
  handle : Nat
  numNumbers : Nat
  numTexts : Nat
  shapes : Array Nat
  deriving Repr, DecidableEq

def ProgramSpec.arity (p : ProgramSpec) : Array Nat :=
  p.functions.map FunctionSpec.params

@[simp]
def indexOk (p : ProgramSpec) (f : FunctionSpec) : Op → Bool
  | .number i => decide (i < p.numNumbers)
  | .text i => decide (i < p.numTexts)
  | .load s | .store s => decide (s < f.slots)
  | .object sh => decide (sh < p.shapes.size)
  | .newMap argc => decide (argc ≤ 1)
  | .builtin _ argc => decide (argc ≤ 2)
  | .call c => decide (c < p.functions.size)
  | _ => true

/-- Up-front handler table structural bounds (`start < endPc ≤ code.size`, `target < code.size`,
`stackDepth + 1 ≤ maxDepth`). -/
def checkHandlerBounds (codeSize maxDepth : Nat) (hd : HandlerSpec) : Bool :=
  decide (hd.start < hd.endPc) &&
  decide (hd.endPc ≤ codeSize) &&
  decide (hd.target < codeSize) &&
  decide (hd.stackDepth + 1 ≤ maxDepth)

def checkAllHandlerBounds (f : FunctionSpec) : Bool :=
  let maxDepth := f.frame - f.slots - 2
  f.handlers.all (checkHandlerBounds f.code.size maxDepth)

/-- Per-reachable-PC handler height check: every handler covering `pc` requires
`hd.stackDepth ≤ h` and propagates `hd.target` at height `hd.stackDepth + 1 ≤ maxDepth`. -/
def checkHandlerAt (heights : Array (Option Nat)) (maxDepth pc h : Nat)
    (hd : HandlerSpec) : Bool :=
  if decide (hd.start ≤ pc ∧ pc < hd.endPc) then
    decide (hd.stackDepth ≤ h) &&
    ((heights[hd.target]? == some (some (hd.stackDepth + 1))) &&
     decide (hd.stackDepth + 1 ≤ maxDepth))
  else
    true

/-- Executable per-instruction bytecode height check matching `Program::verify_function_stack`. -/
def checkInstrAt (p : ProgramSpec) (f : FunctionSpec) (heights : Array (Option Nat))
    (pc : Nat) (h : Nat) : Bool :=
  if f.params > f.slots || f.frame < f.slots + 2 || !checkAllHandlerBounds f then
    false
  else
    let maxDepth := f.frame - f.slots - 2
    if h > maxDepth then
      false
    else if !(f.handlers.all (checkHandlerAt heights maxDepth pc h)) then
      false
    else
      match f.code[pc]? with
      | none => false
      | some op =>
          if !indexOk p f op then
            false
          else
            let hasHeight (target expected : Nat) : Bool :=
              heights[target]? == some (some expected) && decide (expected ≤ maxDepth)
            match op with
            | .return_ | .throw => decide (1 ≤ h)
            | .jump to => hasHeight to h
            | .jumpIfNot to =>
                decide (1 ≤ h) && hasHeight to (h - 1) && hasHeight (pc + 1) (h - 1)
            | .and_ to | .or_ to =>
                -- Asymmetric control-flow heights (`emit.rs`, `interp.rs`):
                -- short-circuit jump to `to` keeps the left operand (`h`),
                -- fallthrough to `pc + 1` pops it (`h - 1`)!
                decide (1 ≤ h) && hasHeight to h && hasHeight (pc + 1) (h - 1)
            | _ =>
                let (pops, pushes) := stackEffect p.shapes p.arity op
                decide (pops ≤ h) && hasHeight (pc + 1) (h - pops + pushes)

/-- Declarative well-typedness of `f` under height table `heights`. -/
structure WellTypedWith (p : ProgramSpec) (f : FunctionSpec) (heights : Array (Option Nat)) : Prop where
  size_eq : heights.size = f.code.size
  params_le_slots : f.params ≤ f.slots
  slots_plus_record_le_frame : f.slots + 2 ≤ f.frame
  handlers_ok : checkAllHandlerBounds f = true
  entry_zero : heights[0]? = some (some 0)
  instr_ok : ∀ pc h, heights[pc]? = some (some h) → checkInstrAt p f heights pc h = true

structure WellTypedProgram (p : ProgramSpec) (heightsOf : Nat → Array (Option Nat)) : Prop where
  handle_ok : p.handle < p.functions.size
  fn_typed : ∀ i f, p.functions[i]? = some f → WellTypedWith p f (heightsOf i)

/-!
## Part 3: Multi-Frame Machine & Exception Unwinding Semantics (`interp.rs`)
-/

/-- Saved 2-word activation record written at `record = base + slots` (`interp.rs:151-155`). -/
structure SavedFrame where
  callerFn : Nat
  returnPc : Nat
  callerBase : Nat
  prevReserved : Nat
  deriving Repr, DecidableEq

/-- Non-deterministic environment choice for branch outcomes, non-catchable resource/unsupported
faults (`heapOk = false`), and catchable runtime `End::Error` faults (`runtimeErr = true`). -/
structure StepEnv where
  cond : Bool
  canReserve : Bool
  heapOk : Bool
  runtimeErr : Bool := false
  deriving Repr, DecidableEq

/-- Machine stack configuration (`crates/tts-engine/src/engine/interp.rs`). -/
structure MachState where
  fnIdx : Nat
  pc : Nat
  base : Nat
  top : Nat
  reserved : Nat
  depth : Nat
  depthLimit : Nat
  frames : List SavedFrame
  deriving Repr, DecidableEq

inductive MachOut where
  | cont (next : MachState)
  | returned
  | ended
  deriving Repr, DecidableEq

/-- First matching handler in inner-to-outer `handlers` covering `faultPc`. -/
def findHandler : List HandlerSpec → Nat → Option HandlerSpec
  | [], _ => none
  | hd :: rest, faultPc =>
      if decide (hd.start ≤ faultPc ∧ faultPc < hd.endPc) then
        some hd
      else
        findHandler rest faultPc

/-- Multi-frame exception unwinding across `frames`:
If `fnIdx` has a matching handler `hd` for `faultPc`, truncates operand stack to `hd.stackDepth`,
pushes the caught exception (`top = base + f.slots + 2 + hd.stackDepth + 1`), and jumps to
`hd.target`. Otherwise pops the caller frame `(callerFn, returnPc, callerBase, prevReserved)`
(refunding stack reservation to `prevReserved`) and continues unwinding at `returnPc - 1`.
If no frames remain (`[]`), halts cleanly (`MachOut.ended`). -/
def unwindFrames (p : ProgramSpec) (depthLimit : Nat) :
    List SavedFrame → Nat → Nat → Nat → Nat → Nat → MachOut
  | [], fnIdx, faultPc, base, reserved, depth =>
      match p.functions[fnIdx]? with
      | none => .ended
      | some f =>
          match findHandler f.handlers faultPc with
          | some hd =>
              .cont {
                fnIdx := fnIdx
                pc := hd.target
                base := base
                top := base + f.slots + 2 + hd.stackDepth + 1
                reserved := reserved
                depth := depth
                depthLimit := depthLimit
                frames := []
              }
          | none => .ended
  | sf :: rest, fnIdx, faultPc, base, reserved, depth =>
      match p.functions[fnIdx]? with
      | none => .ended
      | some f =>
          match findHandler f.handlers faultPc with
          | some hd =>
              .cont {
                fnIdx := fnIdx
                pc := hd.target
                base := base
                top := base + f.slots + 2 + hd.stackDepth + 1
                reserved := reserved
                depth := depth
                depthLimit := depthLimit
                frames := sf :: rest
              }
          | none =>
              if sf.returnPc < 1 then
                .ended
              else
                unwindFrames p depthLimit rest
                  sf.callerFn (sf.returnPc - 1) sf.callerBase sf.prevReserved (depth - 1)

/-- Exact stack-pointer transition of `Machine::execute`, `enter`, `leave`, and exception unwinding
across all 41 bytecode instructions (`crates/tts-engine/src/engine/interp.rs`). -/
def stepMach (p : ProgramSpec) (env : StepEnv) (m : MachState) : MachOut :=
  match p.functions[m.fnIdx]? with
  | none => .ended
  | some f =>
      match f.code[m.pc]? with
      | none => .ended
      | some op =>
          if !env.heapOk then
            -- Non-catchable faults (`End::Memory`, `End::Stack`, `End::Unsupported`, fuel)
            -- bypass all handlers and halt/pause immediately.
            .ended
          else if env.runtimeErr then
            -- Catchable runtime `End::Error` unwinds through static handler tables!
            unwindFrames p m.depthLimit m.frames m.fnIdx m.pc m.base m.reserved m.depth
          else
            match op with
            | .throw =>
                if m.top < 1 then
                  .ended
                else
                  unwindFrames p m.depthLimit m.frames m.fnIdx m.pc m.base m.reserved m.depth
            | .return_ =>
                -- `leave`: pops 1 return value; if top-level frame, returns to host,
                -- else restores caller frame and pushes 1 return value at `callerTop'`.
                if m.top < 1 then
                  .ended
                else
                  match m.frames with
                  | [] => .returned
                  | sf :: rest =>
                      .cont {
                        fnIdx := sf.callerFn
                        pc := sf.returnPc
                        base := sf.callerBase
                        top := m.base + 1
                        reserved := sf.prevReserved
                        depth := m.depth - 1
                        depthLimit := m.depthLimit
                        frames := rest
                      }
            | .call callee =>
                if m.depth ≥ m.depthLimit then
                  .ended
                else
                  match p.functions[callee]? with
                  | none => .ended
                  | some cf =>
                      if m.top < cf.params || !env.canReserve then
                        .ended
                      else
                        let newBase := m.top - cf.params
                        let newReserved := max m.reserved (newBase + cf.frame)
                        let record := newBase + cf.slots
                        let saved : SavedFrame := {
                          callerFn := m.fnIdx
                          returnPc := m.pc + 1
                          callerBase := m.base
                          prevReserved := m.reserved
                        }
                        .cont {
                          fnIdx := callee
                          pc := 0
                          base := newBase
                          top := record + 2
                          reserved := newReserved
                          depth := m.depth + 1
                          depthLimit := m.depthLimit
                          frames := saved :: m.frames
                        }
            | .jump to =>
                .cont { m with pc := to }
            | .jumpIfNot to =>
                if m.top < 1 then .ended
                else
                  let nextPc := if !env.cond then to else m.pc + 1
                  .cont { m with pc := nextPc, top := m.top - 1 }
            | .and_ to =>
                if m.top < 1 then .ended
                else if env.cond == false then
                  -- Short-circuit `false && ...`: keeps falsy left operand on stack!
                  .cont { m with pc := to }
                else
                  -- Fallthrough `true && ...`: pops left operand, evaluates right!
                  .cont { m with pc := m.pc + 1, top := m.top - 1 }
            | .or_ to =>
                if m.top < 1 then .ended
                else if env.cond == true then
                  -- Short-circuit `true || ...`: keeps truthy left operand on stack!
                  .cont { m with pc := to }
                else
                  -- Fallthrough `false || ...`: pops left operand, evaluates right!
                  .cont { m with pc := m.pc + 1, top := m.top - 1 }
            | _ =>
                let (pops, pushes) := stackEffect p.shapes p.arity op
                if m.top < pops then .ended
                else
                  .cont { m with pc := m.pc + 1, top := m.top - pops + pushes }

/-- Inductive call-chain invariant linking every suspended caller activation record
(both at the `Call` site `returnPc - 1` for exception unwinding and at `returnPc` for `Return`)
to the current frame's `calleeBase` and `curReserved`. -/
inductive ValidFrames (p : ProgramSpec) (heightsOf : Nat → Array (Option Nat)) :
    List SavedFrame → Nat → Nat → Prop where
  | nil {calleeBase curReserved} :
      ValidFrames p heightsOf [] calleeBase curReserved
  | cons {sf rest calleeBase curReserved cf hcall hret} :
      p.functions[sf.callerFn]? = some cf →
      1 ≤ sf.returnPc →
      (heightsOf sf.callerFn)[sf.returnPc - 1]? = some (some hcall) →
      hcall ≤ cf.frame - cf.slots - 2 →
      (heightsOf sf.callerFn)[sf.returnPc]? = some (some hret) →
      1 ≤ hret →
      hret ≤ cf.frame - cf.slots - 2 →
      calleeBase = sf.callerBase + cf.slots + 2 + (hret - 1) →
      sf.callerBase + cf.frame ≤ sf.prevReserved →
      sf.prevReserved ≤ curReserved →
      ValidFrames p heightsOf rest sf.callerBase sf.prevReserved →
      ValidFrames p heightsOf (sf :: rest) calleeBase curReserved

/-- **Global Machine Stack-Safety Invariant**:
At every reachable PC and call depth:
1. `base + f.slots + 2 ≤ top` (locals `[base .. base + slots)` and 2-word record `[record, record+1]`
   are strictly below `top` and never underflowed).
2. **`top ≤ base + f.frame`** (operand stack never exceeds `function.frame`!).
3. **`base + f.frame ≤ reserved`** (`Region::slot` / `set_slot` never exceed `Region.stack`!). -/
structure MachInv (p : ProgramSpec) (heightsOf : Nat → Array (Option Nat)) (m : MachState) : Prop where
  fn_lt : m.fnIdx < p.functions.size
  cur_height : ∃ h,
    let f := p.functions[m.fnIdx]
    (heightsOf m.fnIdx)[m.pc]? = some (some h) ∧
    h ≤ f.frame - f.slots - 2 ∧
    m.top = m.base + f.slots + 2 + h ∧
    m.base + f.frame ≤ m.reserved
  depth_ok : m.frames.length + 1 = m.depth ∧ m.depth ≤ m.depthLimit
  frames_ok : ValidFrames p heightsOf m.frames m.base m.reserved

/-- Direct extraction of the headline stack-height theorem at any `MachInv` state! -/
theorem machInv_stack_bounds {p : ProgramSpec} {heightsOf : Nat → Array (Option Nat)}
    (hprog : WellTypedProgram p heightsOf) {m : MachState} (hinv : MachInv p heightsOf m) :
    let f := p.functions[m.fnIdx]'hinv.fn_lt
    m.base + f.slots + 2 ≤ m.top ∧
    m.top ≤ m.base + f.frame ∧
    m.base + f.frame ≤ m.reserved := by
  rcases hinv.cur_height with ⟨h, _, hhle, htop, hres⟩
  have hfMem : p.functions[m.fnIdx]? = some (p.functions[m.fnIdx]'hinv.fn_lt) :=
    Array.getElem?_eq_getElem hinv.fn_lt
  have hwt := hprog.fn_typed m.fnIdx _ hfMem
  have hslots := hwt.slots_plus_record_le_frame
  dsimp only
  omega

/-- Initial entry into `program.handle` (`Machine::start` in `interp.rs`) satisfies `MachInv`. -/
def startMach (p : ProgramSpec) (depthLimit : Nat) : Option MachState :=
  if h : p.handle < p.functions.size then
    if 1 ≤ depthLimit then
      let f := p.functions[p.handle]
      some {
        fnIdx := p.handle
        pc := 0
        base := 0
        top := f.slots + 2
        reserved := max (max f.params 2) f.frame
        depth := 1
        depthLimit := depthLimit
        frames := []
      }
    else none
  else none

theorem startMach_satisfies_inv {p : ProgramSpec} {heightsOf : Nat → Array (Option Nat)}
    (hprog : WellTypedProgram p heightsOf) {depthLimit : Nat} {m₀ : MachState}
    (hstart : startMach p depthLimit = some m₀) :
    MachInv p heightsOf m₀ := by
  unfold startMach at hstart
  split at hstart
  · rename_i hlt
    split at hstart
    · rename_i hdl
      injection hstart with hm0
      subst hm0
      have hfMem : p.functions[p.handle]? = some p.functions[p.handle] := Array.getElem?_eq_getElem hlt
      have hwt := hprog.fn_typed p.handle _ hfMem
      refine ⟨hlt, ?_, ⟨rfl, hdl⟩, ValidFrames.nil⟩
      refine ⟨0, hwt.entry_zero, Nat.zero_le _, by dsimp only; omega, ?_⟩
      dsimp only
      omega
    · cases hstart
  · cases hstart

theorem arity_getD_eq {p : ProgramSpec} {c : Nat} (hc : c < p.functions.size) :
    p.arity.getD c 0 = p.functions[c].params := by
  unfold ProgramSpec.arity Array.getD
  have hsz : (p.functions.map FunctionSpec.params).size = p.functions.size := Array.size_map
  split
  · simp
  · rename_i hge; omega

private theorem extract_hasHeight {heights : Array (Option Nat)} {maxDepth target expected : Nat}
    (h : (heights[target]? == some (some expected) && decide (expected ≤ maxDepth)) = true) :
    heights[target]? = some (some expected) ∧ expected ≤ maxDepth := by
  simp only [Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at h
  exact h

/-- Soundness of `findHandler`: any handler matched at `pc` satisfies `stackDepth ≤ h` and
propagates `hd.target` with height `hd.stackDepth + 1 ≤ maxDepth`. -/
theorem findHandler_sound {hs : List HandlerSpec} {heights : Array (Option Nat)}
    {maxDepth pc h : Nat} {hd : HandlerSpec}
    (hall : hs.all (checkHandlerAt heights maxDepth pc h) = true)
    (hfind : findHandler hs pc = some hd) :
    hd.start ≤ pc ∧ pc < hd.endPc ∧ hd.stackDepth ≤ h ∧
    heights[hd.target]? = some (some (hd.stackDepth + 1)) ∧
    hd.stackDepth + 1 ≤ maxDepth := by
  induction hs with
  | nil => cases hfind
  | cons x xs ih =>
      simp only [List.all_cons, Bool.and_eq_true] at hall
      simp only [findHandler] at hfind
      split at hfind
      · rename_i hcov
        injection hfind with hxeq; subst x
        have hcov' : hd.start ≤ pc ∧ pc < hd.endPc := of_decide_eq_true hcov
        have h1 := hall.1
        simp only [checkHandlerAt, hcov, ite_true, Bool.and_eq_true,
          decide_eq_true_eq, beq_iff_eq] at h1
        exact ⟨hcov'.1, hcov'.2, h1.1, h1.2.1, h1.2.2⟩
      · exact ih hall.2 hfind

private theorem extract_handlers_ok {p : ProgramSpec} {f : FunctionSpec}
    {heights : Array (Option Nat)} {pc h : Nat}
    (hwt : WellTypedWith p f heights)
    (hhLe : h ≤ f.frame - f.slots - 2)
    (hchk : checkInstrAt p f heights pc h = true) :
    f.handlers.all (checkHandlerAt heights (f.frame - f.slots - 2) pc h) = true := by
  unfold checkInstrAt at hchk
  have hparams := hwt.params_le_slots
  have hslots := hwt.slots_plus_record_le_frame
  have hbnds := hwt.handlers_ok
  have hnotBad : (f.params > f.slots || f.frame < f.slots + 2 || !checkAllHandlerBounds f) = false := by
    simp only [hbnds, Bool.not_true, Bool.or_false, Bool.or_eq_false_iff, decide_eq_false_iff_not]
    exact ⟨by omega, by omega⟩
  have hnotOver : ¬ (h > f.frame - f.slots - 2) := by omega
  simp only [hnotBad, Bool.false_eq_true, hnotOver, ite_false] at hchk
  cases hall : f.handlers.all (checkHandlerAt heights (f.frame - f.slots - 2) pc h)
  · simp [hall] at hchk
  · rfl

private theorem unwindFrames_aux_preserves_inv {p : ProgramSpec} {heightsOf : Nat → Array (Option Nat)}
    (hprog : WellTypedProgram p heightsOf) {depthLimit : Nat}
    (frames : List SavedFrame)
    {fnIdx faultPc base reserved depth h : Nat} {m' : MachState}
    (hfnLt : fnIdx < p.functions.size)
    (hpcH : (heightsOf fnIdx)[faultPc]? = some (some h))
    (hhLe : h ≤ p.functions[fnIdx].frame - p.functions[fnIdx].slots - 2)
    (hresLe : base + p.functions[fnIdx].frame ≤ reserved)
    (hdepEq : frames.length + 1 = depth)
    (hdepLe : depth ≤ depthLimit)
    (hframes : ValidFrames p heightsOf frames base reserved)
    (hunw : unwindFrames p depthLimit frames fnIdx faultPc base reserved depth = .cont m') :
    MachInv p heightsOf m' := by
  induction frames generalizing fnIdx faultPc base reserved depth h with
  | nil =>
      have hfMem : p.functions[fnIdx]? = some p.functions[fnIdx] := Array.getElem?_eq_getElem hfnLt
      have hwt := hprog.fn_typed fnIdx p.functions[fnIdx] hfMem
      have hchk := hwt.instr_ok faultPc h hpcH
      have hall := extract_handlers_ok hwt hhLe hchk
      simp only [unwindFrames, hfMem] at hunw
      cases hfind : findHandler p.functions[fnIdx].handlers faultPc with
      | none => simp [hfind] at hunw
      | some hd =>
          simp only [hfind] at hunw
          injection hunw with hm'; subst hm'
          rcases findHandler_sound hall hfind with ⟨_, _, _, htargetH, htargetLe⟩
          exact ⟨hfnLt, ⟨hd.stackDepth + 1, htargetH, htargetLe, by dsimp only; omega, hresLe⟩,
            ⟨hdepEq, hdepLe⟩, ValidFrames.nil⟩
  | cons sf rest ih =>
      have hfMem : p.functions[fnIdx]? = some p.functions[fnIdx] := Array.getElem?_eq_getElem hfnLt
      have hwt := hprog.fn_typed fnIdx p.functions[fnIdx] hfMem
      have hchk := hwt.instr_ok faultPc h hpcH
      have hall := extract_handlers_ok hwt hhLe hchk
      simp only [unwindFrames, hfMem] at hunw
      cases hfind : findHandler p.functions[fnIdx].handlers faultPc with
      | some hd =>
          simp only [hfind] at hunw
          injection hunw with hm'; subst hm'
          rcases findHandler_sound hall hfind with ⟨_, _, _, htargetH, htargetLe⟩
          exact ⟨hfnLt, ⟨hd.stackDepth + 1, htargetH, htargetLe, by dsimp only; omega, hresLe⟩,
            ⟨hdepEq, hdepLe⟩, hframes⟩
      | none =>
          simp only [hfind] at hunw
          cases hframes with
          | @cons _ _ _ _ cf hcall hret hcfMem hretPcPos hcallH hcallLe _ _ _ _ hcfRes _ hrest =>
              have hnotLt1 : ¬ (sf.returnPc < 1) := by omega
              simp only [hnotLt1, ite_false] at hunw
              have hcallerLt : sf.callerFn < p.functions.size :=
                (Array.getElem?_eq_some_iff.mp hcfMem).1
              have hcfEq : p.functions[sf.callerFn] = cf :=
                Option.some.inj ((Array.getElem?_eq_getElem hcallerLt).symm.trans hcfMem)
              exact @ih sf.callerFn (sf.returnPc - 1) sf.callerBase sf.prevReserved (depth - 1) hcall
                hcallerLt hcallH (by rw [hcfEq]; exact hcallLe) (by rw [hcfEq]; exact hcfRes)
                (by simp at hdepEq; omega) (by omega) hrest hunw

/-- **Theorem 2A.1 (Exception-Unwinding Invariant Preservation)**:
Whenever `unwindFrames` catches a thrown or runtime exception across zero or more call frames,
the resulting catch-entry `MachState` satisfies `MachInv`! -/
theorem unwindFrames_preserves_inv {p : ProgramSpec} {heightsOf : Nat → Array (Option Nat)}
    (hprog : WellTypedProgram p heightsOf) {m m' : MachState}
    (hinv : MachInv p heightsOf m)
    (hunw : unwindFrames p m.depthLimit m.frames m.fnIdx m.pc m.base m.reserved m.depth = .cont m') :
    MachInv p heightsOf m' := by
  rcases hinv with ⟨hfnLt, ⟨h, hpcH, hhLe, _, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
  exact unwindFrames_aux_preserves_inv hprog m.frames hfnLt hpcH hhLe hresLe hdepEq hdepLe hframes hunw

/-- **Theorem 2A (Single-Step Preservation Across All 41 Opcodes & Exception Unwinding)**:
Every non-terminating bytecode transition `stepMach p env m = .cont m'` preserves `MachInv`! -/
theorem stepMach_preserves_inv {p : ProgramSpec} {heightsOf : Nat → Array (Option Nat)}
    (hprog : WellTypedProgram p heightsOf) {env : StepEnv} {m m' : MachState}
    (hinv : MachInv p heightsOf m)
    (hstep : stepMach p env m = .cont m') :
    MachInv p heightsOf m' := by
  rcases m with ⟨fnIdx, pc, base, top, reserved, depth, depthLimit, frames⟩
  have hinvOrig : MachInv p heightsOf
      { fnIdx := fnIdx, pc := pc, base := base, top := top, reserved := reserved,
        depth := depth, depthLimit := depthLimit, frames := frames } := hinv
  rcases hinv with ⟨hfnLt, ⟨h, hpcH, hhLe, htopEq, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
  dsimp only at hfnLt hpcH hhLe htopEq hresLe hdepEq hdepLe hframes
  have hfMem : p.functions[fnIdx]? = some p.functions[fnIdx] := Array.getElem?_eq_getElem hfnLt
  have hwt := hprog.fn_typed fnIdx p.functions[fnIdx] hfMem
  have hpcLtH : pc < (heightsOf fnIdx).size := (Array.getElem?_eq_some_iff.mp hpcH).1
  have hpcLt : pc < p.functions[fnIdx].code.size := by rw [← hwt.size_eq]; exact hpcLtH
  have hopMem : p.functions[fnIdx].code[pc]? = some p.functions[fnIdx].code[pc] := Array.getElem?_eq_getElem hpcLt
  have hchk := hwt.instr_ok pc h hpcH
  have hall := extract_handlers_ok hwt hhLe hchk
  have hparamsSlots := hwt.params_le_slots
  have hslotsFrame := hwt.slots_plus_record_le_frame
  have hbnds := hwt.handlers_ok
  unfold stepMach at hstep
  simp only [hfMem, hopMem] at hstep
  split at hstep; · cases hstep
  split at hstep
  · exact unwindFrames_preserves_inv hprog hinvOrig hstep
  unfold checkInstrAt at hchk
  have hnotBad : (p.functions[fnIdx].params > p.functions[fnIdx].slots ||
      p.functions[fnIdx].frame < p.functions[fnIdx].slots + 2 ||
      !checkAllHandlerBounds p.functions[fnIdx]) = false := by
    simp only [hbnds, Bool.not_true, Bool.or_false, Bool.or_eq_false_iff, decide_eq_false_iff_not]
    exact ⟨by omega, by omega⟩
  have hnotOver : ¬ (h > p.functions[fnIdx].frame - p.functions[fnIdx].slots - 2) := by omega
  simp only [hnotBad, Bool.false_eq_true, hnotOver, hall, Bool.not_true, ite_false, hopMem] at hchk
  have hseq (op : Op)
      (hchkSeq : (decide ((stackEffect p.shapes p.arity op).1 ≤ h) &&
        (((heightsOf fnIdx)[pc + 1]? == some (some (h - (stackEffect p.shapes p.arity op).1 + (stackEffect p.shapes p.arity op).2))) &&
         decide (h - (stackEffect p.shapes p.arity op).1 + (stackEffect p.shapes p.arity op).2 ≤ p.functions[fnIdx].frame - p.functions[fnIdx].slots - 2))) = true)
      (hstepSeq : (if top < (stackEffect p.shapes p.arity op).1 then MachOut.ended
        else MachOut.cont { fnIdx := fnIdx, pc := pc + 1, base := base, top := top - (stackEffect p.shapes p.arity op).1 + (stackEffect p.shapes p.arity op).2, reserved := reserved, depth := depth, depthLimit := depthLimit, frames := frames }) = .cont m') :
      MachInv p heightsOf m' := by
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hchkSeq
    rcases hchkSeq with ⟨hpopsLe, hnextH, hnextLe⟩
    have hnotTopLt : ¬ (top < (stackEffect p.shapes p.arity op).1) := by omega
    simp only [hnotTopLt, ite_false] at hstepSeq
    injection hstepSeq with hm'
    subst hm'
    refine ⟨hfnLt, ⟨h - (stackEffect p.shapes p.arity op).1 + (stackEffect p.shapes p.arity op).2,
      hnextH, hnextLe, ?_, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
    dsimp only; omega
  cases hopEq : p.functions[fnIdx].code[pc] <;> simp only [hopEq, indexOk] at hstep hchk
  case throw =>
    split at hstep; · cases hstep
    exact unwindFrames_preserves_inv hprog hinvOrig hstep
  case return_ =>
    split at hstep; · cases hstep
    cases hframes with
    | nil => simp at hstep
    | @cons sf rest _ _ cf hcall hret hcfMem hretPcPos hcallH hcallLe hretH hretPos hretLe hbaseEq hcfRes hprevLe hrest =>
        injection hstep with hm'
        subst hm'
        have hcallerLt : sf.callerFn < p.functions.size := (Array.getElem?_eq_some_iff.mp hcfMem).1
        have hcfEq : p.functions[sf.callerFn] = cf :=
          Option.some.inj ((Array.getElem?_eq_getElem hcallerLt).symm.trans hcfMem)
        refine ⟨hcallerLt, ⟨hret, hretH, ?_, ?_, ?_⟩, ⟨?_, ?_⟩, hrest⟩
        · dsimp only; rw [hcfEq]; exact hretLe
        · dsimp only; rw [hcfEq]; omega
        · dsimp only; rw [hcfEq]; exact hcfRes
        · simp at hdepEq ⊢; omega
        · simp at hdepEq; dsimp only; omega
  case call callee =>
    split at hchk; · simp at hchk
    rename_i hcalleeNotFalse
    have hcalleeLt : callee < p.functions.size := by
      simp only [Bool.not_eq_true', decide_eq_false_iff_not, Classical.not_not] at hcalleeNotFalse ⊢
      simpa using hcalleeNotFalse
    simp only [Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hchk
    rcases hchk with ⟨hpopsLe, hretH, hretLe⟩
    have harity : (stackEffect p.shapes p.arity (.call callee)).1 = p.functions[callee].params := by
      simp [stackEffect, arity_getD_eq hcalleeLt]
    have hpushes : (stackEffect p.shapes p.arity (.call callee)).2 = 1 := rfl
    rw [harity] at hpopsLe hretH hretLe
    rw [hpushes] at hretH hretLe
    split at hstep; · cases hstep
    have hcfMem : p.functions[callee]? = some p.functions[callee] := Array.getElem?_eq_getElem hcalleeLt
    simp only [hcfMem] at hstep
    split at hstep; · cases hstep
    injection hstep with hm'
    subst hm'
    have hcfWt := hprog.fn_typed callee p.functions[callee] hcfMem
    refine ⟨hcalleeLt, ⟨0, hcfWt.entry_zero, Nat.zero_le _, rfl, ?_⟩,
      ⟨by simp; omega, by dsimp only; omega⟩, ?_⟩
    · dsimp only; exact Nat.le_max_right _ _
    · exact ValidFrames.cons hfMem (by dsimp only; omega)
        (by dsimp only; simpa [Nat.add_sub_cancel] using hpcH) hhLe
        hretH (by omega) hretLe (by dsimp only; omega) hresLe (Nat.le_max_left _ _) hframes
  case jump to =>
    simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hchk
    rcases extract_hasHeight hchk with ⟨htoH, htoLe⟩
    injection hstep with hm'; subst hm'
    exact ⟨hfnLt, ⟨h, htoH, htoLe, htopEq, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
  case jumpIfNot to =>
    simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.and_assoc, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hchk
    rcases hchk with ⟨h1, htoH, htoLe, hnextH, hnextLe⟩
    split at hstep; · cases hstep
    injection hstep with hm'; subst hm'
    refine ⟨hfnLt, ?_, ⟨hdepEq, hdepLe⟩, hframes⟩
    dsimp only
    cases hc : env.cond
    · simp only [Bool.not_false, ite_true]
      exact ⟨h - 1, htoH, htoLe, by omega, hresLe⟩
    · simp only [Bool.not_true, Bool.false_eq_true, ite_false]
      exact ⟨h - 1, hnextH, hnextLe, by omega, hresLe⟩
  case and_ to =>
    simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.and_assoc, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hchk
    rcases hchk with ⟨h1, htoH, htoLe, hnextH, hnextLe⟩
    split at hstep; · cases hstep
    split at hstep
    · injection hstep with hm'; subst hm'
      exact ⟨hfnLt, ⟨h, htoH, htoLe, htopEq, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
    · injection hstep with hm'; subst hm'
      exact ⟨hfnLt, ⟨h - 1, hnextH, hnextLe, by dsimp only; omega, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
  case or_ to =>
    simp only [Bool.not_true, Bool.false_eq_true, ite_false, Bool.and_assoc, Bool.and_eq_true, decide_eq_true_eq, beq_iff_eq] at hchk
    rcases hchk with ⟨h1, htoH, htoLe, hnextH, hnextLe⟩
    split at hstep; · cases hstep
    split at hstep
    · injection hstep with hm'; subst hm'
      exact ⟨hfnLt, ⟨h, htoH, htoLe, htopEq, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
    · injection hstep with hm'; subst hm'
      exact ⟨hfnLt, ⟨h - 1, hnextH, hnextLe, by dsimp only; omega, hresLe⟩, ⟨hdepEq, hdepLe⟩, hframes⟩
  all_goals
    try (split at hchk; · simp at hchk)
    try (simp only [Bool.not_true, Bool.false_eq_true, ite_false] at hchk)
    exact hseq _ hchk hstep

/-- Multi-step execution trace over an arbitrary sequence of runtime `StepEnv` nondeterminism
(including branches, nested calls, `Op.throw`, and catchable runtime errors). -/
def runMachTrace (p : ProgramSpec) : List StepEnv → MachState → Option MachState
  | [], m => some m
  | env :: rest, m =>
      match stepMach p env m with
      | .cont m' => runMachTrace p rest m'
      | _ => none

/-- **Theorem 2B (Global Multi-Step Operand-Stack & Exception-Unwinding Safety)**:
Starting from `startMach` on any well-typed `ProgramSpec`, after **any** sequence of executed
instructions `trace` (across arbitrarily nested calls, returns, `Op.throw` and catchable runtime
exception unwinds, loops, and short-circuit branches), `top ≤ base + function.frame` and
`base + function.slots + 2 ≤ top` and `base + function.frame ≤ reserved` hold unconditionally! -/
theorem runMachTrace_stack_safe {p : ProgramSpec} {heightsOf : Nat → Array (Option Nat)}
    (hprog : WellTypedProgram p heightsOf)
    {depthLimit : Nat} {m₀ mf : MachState}
    (hstart : startMach p depthLimit = some m₀)
    (trace : List StepEnv)
    (hrun : runMachTrace p trace m₀ = some mf) :
    ∃ (hlt : mf.fnIdx < p.functions.size),
      let f := p.functions[mf.fnIdx]'hlt
      mf.base + f.slots + 2 ≤ mf.top ∧
      mf.top ≤ mf.base + f.frame ∧
      mf.base + f.frame ≤ mf.reserved := by
  have hinv0 := startMach_satisfies_inv hprog hstart
  have aux : ∀ (tr : List StepEnv) (cur : MachState),
      MachInv p heightsOf cur → runMachTrace p tr cur = some mf → MachInv p heightsOf mf := by
    intro tr
    induction tr with
    | nil =>
        intro cur hinv htr
        simp [runMachTrace] at htr
        subst htr; exact hinv
    | cons env rest ih =>
        intro cur hinv htr
        simp only [runMachTrace] at htr
        cases hs : stepMach p env cur with
        | cont next =>
            rw [hs] at htr
            exact ih next (stepMach_preserves_inv hprog hinv hs) htr
        | returned => rw [hs] at htr; cases htr
        | ended => rw [hs] at htr; cases htr
  have hinvF := aux trace m₀ hinv0 hrun
  exact ⟨hinvF.fn_lt, machInv_stack_bounds hprog hinvF⟩

end TtsProofs.StackSafety
