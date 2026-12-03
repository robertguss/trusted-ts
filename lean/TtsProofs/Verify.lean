namespace TtsProofs.Verify

/-!
# Soundness of `tts prove`: Inductive Verification Conditions, Floyd-Hoare Loop Invariants, Transactional Rollback, Crossing Taint Non-Interference, CPS Frame Isolation & State Migration

Mechanizes seven core meta-theorems over standalone abstract transition and VC models for `tts prove`
and the runtime (abstract-model soundness; Rust AST/SMT-LIB2 emission refinement is checked via
adversarial test suites rather than mechanized end-to-end):
1. **`rollback_preserves_invariant`**: Runtime invariant gating with transactional pre-turn rollback
   (`src/runtime/sched.rs`, `src/engine/copy.rs::PreservingCopier`) guarantees `inv s = true` across
   arbitrary message traces—even for unverified `handle` implementations.
2. **`inductive_vc_sound`**: Discharging the three `tts prove` SMT verification conditions
   (`init_invariant`, `handle_no_panic`, `inductive_invariant` in `src/prove/symexec.rs`) guarantees
   zero runtime faults, zero invariant rollbacks, `inv` preservation, and exact observational
   agreement with unguarded execution across all finite valid message traces.
3. **`taint_crossing_noninterference`**: Static capability-crossing label tracking with explicit
   redacting sanitizers (`src/compiler/check/meta_taint.rs`, `src/prove/taint.rs`) enforces
   explicit-flow relational non-interference at every crossing sink.
4. **`hoare_loop_sound`**: Discharging the Floyd-Hoare loop verification conditions—Initiation
   (`Inv s₀`), Consecution (`Inv s ∧ guard s = true → Inv (step s)`), and Body No-Panic
   (`Inv s ∧ guard s = true → ¬ fault s`) (`src/prove/exec/loop_inv.rs`)—guarantees zero runtime
   faults and `Inv` preservation across arbitrary iteration counts `n`, and `Inv sₙ ∧ guard sₙ = false`
   upon loop exit.
5. **`cps_frame_isolation_sound`**: Concurrent suspended continuation frames `(userState, seq, frames)`
   (`src/compiler/emit/cps.rs`, `src/runtime/sched.rs`) isolate per-turn `workingState` from every
   existing frame's captured `locals`, unwrap back to plain `userState` with `seq = 0` when the last
   open frame completes, and restore `(userState, seq, frames)` identically on `invariant_violated`
   rollback.
6. **`migrate_preserves_invariant_sound`**: Discharging `migrate_no_panic` and
   `migrate_preserves_invariant` guarantees guarded schema migration succeeds on every valid prior
   snapshot and preserves `inv`.
7. **`serial_workflow_no_lost_update`**: A queued trigger starts on the state committed by
   the matching resume of the active workflow.
-/

/-- Outcome of one invariant-guarded actor turn (`src/runtime/sched.rs`). -/
inductive GuardedTurnOut (State Reply Fault : Type) where
  | committed (next : State) (reply : Reply)
  | rolledBack (preserved : State)
  | faulted (err : Fault)
  deriving Repr, DecidableEq

/-- Single guarded turn: executes `handle s m`; on `inr (s', r)`, commits `s'` iff `inv s' = true`,
otherwise rolls back to the untouched pre-turn state `s`. -/
def guardedTurn
    (inv : State → Bool)
    (handle : State → Msg → Sum Fault (State × Reply))
    (s : State) (m : Msg) : GuardedTurnOut State Reply Fault :=
  match handle s m with
  | .inl err => .faulted err
  | .inr (s', r) =>
      if inv s' then .committed s' r else .rolledBack s

/-- Multi-turn guarded trace semantics from state `s` over incoming messages `List Msg`. -/
def runGuardedTrace
    (inv : State → Bool)
    (handle : State → Msg → Sum Fault (State × Reply)) :
    State → List Msg → Sum Fault (State × List (Option Reply))
  | s, [] => .inr (s, [])
  | s, m :: rest =>
      match guardedTurn inv handle s m with
      | .faulted err => .inl err
      | .rolledBack sPrev =>
          match runGuardedTrace inv handle sPrev rest with
          | .inl err => .inl err
          | .inr (sFinal, outs) => .inr (sFinal, none :: outs)
      | .committed sNext r =>
          match runGuardedTrace inv handle sNext rest with
          | .inl err => .inl err
          | .inr (sFinal, outs) => .inr (sFinal, some r :: outs)

/-- Unguarded multi-turn reference execution (`inv` check omitted). -/
def runUnguardedTrace
    (handle : State → Msg → Sum Fault (State × Reply)) :
    State → List Msg → Sum Fault (State × List Reply)
  | s, [] => .inr (s, [])
  | s, m :: rest =>
      match handle s m with
      | .inl err => .inl err
      | .inr (sNext, r) =>
          match runUnguardedTrace handle sNext rest with
          | .inl err => .inl err
          | .inr (sFinal, outs) => .inr (sFinal, r :: outs)

/-- **Theorem 1 (`rollback_preserves_invariant`)**:
For **any** `handle` implementation, starting from `s₀` satisfying `inv s₀ = true`, every non-faulting
guarded trace execution preserves `inv sFinal = true` (rolling back any violating turn to the prior
valid state). -/
theorem rollback_preserves_invariant
    (inv : State → Bool)
    (handle : State → Msg → Sum Fault (State × Reply))
    {s₀ sFinal : State} {trace : List Msg} {outs : List (Option Reply)}
    (hInit : inv s₀ = true)
    (hRun : runGuardedTrace inv handle s₀ trace = .inr (sFinal, outs)) :
    inv sFinal = true := by
  induction trace generalizing s₀ outs with
  | nil =>
      simp [runGuardedTrace] at hRun
      rcases hRun with ⟨rfl, _⟩
      exact hInit
  | cons m rest ih =>
      simp only [runGuardedTrace, guardedTurn] at hRun
      cases hh : handle s₀ m with
      | inl err =>
          rw [hh] at hRun
          simp at hRun
      | inr pair =>
          rcases pair with ⟨s', r⟩
          rw [hh] at hRun
          dsimp only at hRun
          cases hNext : inv s' with
          | true =>
              simp [hNext] at hRun
              cases hTail : runGuardedTrace inv handle s' rest with
              | inl err =>
                  rw [hTail] at hRun
                  simp at hRun
              | inr resPair =>
                  rcases resPair with ⟨sEnd, restOuts⟩
                  rw [hTail] at hRun
                  injection hRun with hEq
                  injection hEq with hSt _
                  subst hSt
                  exact ih hNext hTail
          | false =>
              simp [hNext] at hRun
              cases hTail : runGuardedTrace inv handle s₀ rest with
              | inl err =>
                  rw [hTail] at hRun
                  simp at hRun
              | inr resPair =>
                  rcases resPair with ⟨sEnd, restOuts⟩
                  rw [hTail] at hRun
                  injection hRun with hEq
                  injection hEq with hSt _
                  subst hSt
                  exact ih hInit hTail

/-- Predicate asserting every message in `trace` fits the compiled `MessageType`. -/
inductive AllValid (validMsg : Msg → Prop) : List Msg → Prop where
  | nil : AllValid validMsg []
  | cons {m : Msg} {rest : List Msg} :
      validMsg m → AllValid validMsg rest → AllValid validMsg (m :: rest)

/-- Inductive trace step lemma for verified actors from any state `s` satisfying `inv s = true`. -/
theorem verified_from_invariant_state
    {inv : State → Bool}
    {validMsg : Msg → Prop}
    {handle : State → Msg → Sum Fault (State × Reply)}
    (vcNoPanic : ∀ s m, inv s = true → validMsg m → ∃ s' r, handle s m = .inr (s', r))
    (vcInductive : ∀ s m s' r, inv s = true → validMsg m → handle s m = .inr (s', r) → inv s' = true)
    {s : State} {trace : List Msg}
    (hInv : inv s = true)
    (hValid : AllValid validMsg trace) :
    ∃ (sFinal : State) (replies : List Reply),
      inv sFinal = true ∧
      runUnguardedTrace handle s trace = .inr (sFinal, replies) ∧
      runGuardedTrace inv handle s trace = .inr (sFinal, replies.map some) := by
  induction hValid generalizing s with
  | nil =>
      exact ⟨s, [], hInv, rfl, rfl⟩
  | @cons m rest hm _ ih =>
      rcases vcNoPanic s m hInv hm with ⟨s', r, hStep⟩
      have hInvNext : inv s' = true := vcInductive s m s' r hInv hm hStep
      rcases ih hInvNext with ⟨sFinal, replies, hInvFinal, hUnguarded, hGuarded⟩
      refine ⟨sFinal, r :: replies, hInvFinal, ?_, ?_⟩
      · simp [runUnguardedTrace, hStep, hUnguarded]
      · simp [runGuardedTrace, guardedTurn, hStep, hInvNext, hGuarded]

/-- **Theorem 2 (`inductive_vc_sound`)**:
If `tts prove` discharges `vcInit` (`init_invariant`), `vcNoPanic` (`handle_no_panic`), and
`vcInductive` (`inductive_invariant`), then for every finite trace of valid messages from `start`:
1. Execution completes with **zero faults** and **zero rollbacks** (`replies.map some`),
2. `inv sFinal = true` holds at completion, and
3. Guarded and unguarded execution produce the exact same state and replies. -/
theorem inductive_vc_sound
    {inv : State → Bool}
    {validMsg : Msg → Prop}
    {handle : State → Msg → Sum Fault (State × Reply)}
    {start : State}
    (vcInit : inv start = true)
    (vcNoPanic : ∀ s m, inv s = true → validMsg m → ∃ s' r, handle s m = .inr (s', r))
    (vcInductive : ∀ s m s' r, inv s = true → validMsg m → handle s m = .inr (s', r) → inv s' = true)
    {trace : List Msg}
    (hValid : AllValid validMsg trace) :
    ∃ (sFinal : State) (replies : List Reply),
      inv sFinal = true ∧
      runUnguardedTrace handle start trace = .inr (sFinal, replies) ∧
      runGuardedTrace inv handle start trace = .inr (sFinal, replies.map some) :=
  verified_from_invariant_state vcNoPanic vcInductive vcInit hValid

/-!
## Capability-Crossing Taint & Sanitizer Non-Interference
-/

/-- Expression language over labeled inputs and explicit sanitizer calls (`src/compiler/meta.rs`). -/
inductive TaintExpr (Val SanId : Type) where
  | const (v : Val)
  | var (idx : Nat)
  | combine (op : Val → Val → Val) (lhs rhs : TaintExpr Val SanId)
  | sanitize (sid : SanId) (arg : TaintExpr Val SanId)

/-- Concrete evaluation of `TaintExpr` under variable environment `env` and sanitizer semantics `sanFn`. -/
def evalConcrete (sanFn : SanId → Val → Val) (env : Nat → Val) : TaintExpr Val SanId → Val
  | .const v => v
  | .var idx => env idx
  | .combine op lhs rhs => op (evalConcrete sanFn env lhs) (evalConcrete sanFn env rhs)
  | .sanitize sid arg => sanFn sid (evalConcrete sanFn env arg)

/-- Static label propagation matching `TaintAnalyzer` (`src/compiler/meta.rs`):
sanitizer `sid` strips `sanStripped sid` from the label set of `arg`. -/
def evalTaint [BEq Label]
    (varLabels : Nat → List Label)
    (sanStripped : SanId → List Label) :
    TaintExpr Val SanId → List Label
  | .const _ => []
  | .var idx => varLabels idx
  | .combine _ lhs rhs => evalTaint varLabels sanStripped lhs ++ evalTaint varLabels sanStripped rhs
  | .sanitize sid arg =>
      (evalTaint varLabels sanStripped arg).filter (fun l => !(sanStripped sid).contains l)

/-- Low-equivalence of environments at a capability crossing allowing `allowed`:
variables carrying only `allowed` labels have identical values in `env₁` and `env₂`, while variables
carrying disallowed labels (e.g. `"secret"` or another tenant's label) may vary arbitrarily. -/
def envAgree (allowed : List Label) (varLabels : Nat → List Label) (env₁ env₂ : Nat → Val) : Prop :=
  ∀ idx, (∀ l, l ∈ varLabels idx → l ∈ allowed) → env₁ idx = env₂ idx

/-- Well-formedness contract for explicit redacting sanitizers: whenever a sanitizer strips a label
`l` not permitted at the crossing (`l ∉ allowed`), its output does not depend on the secret input
(e.g. `redactMemo : Secret → string` returning `"[redacted]"`). -/
def RedactingSanitizers
    (allowed : List Label)
    (sanFn : SanId → Val → Val)
    (sanStripped : SanId → List Label) : Prop :=
  ∀ sid l, l ∈ sanStripped sid → l ∉ allowed → ∀ v₁ v₂, sanFn sid v₁ = sanFn sid v₂

/-- Decidable list membership helper: either every element of `xs` lies in `allowed`,
or there exists a witness `x ∈ xs` with `x ∉ allowed`. -/
theorem all_mem_or_exists_not_mem [DecidableEq Label] (xs allowed : List Label) :
    (∀ l, l ∈ xs → l ∈ allowed) ∨ (∃ l, l ∈ xs ∧ l ∉ allowed) := by
  induction xs with
  | nil =>
      left
      intro l hl
      cases hl
  | cons hd tl ih =>
      by_cases hMem : hd ∈ allowed
      · cases ih with
        | inl hAll =>
            left
            intro l hl
            cases hl with
            | head => exact hMem
            | tail _ hTail => exact hAll l hTail
        | inr hEx =>
            rcases hEx with ⟨w, hwMem, hwNot⟩
            right
            exact ⟨w, List.Mem.tail _ hwMem, hwNot⟩
      · right
        exact ⟨hd, List.Mem.head _, hMem⟩

/-- **Theorem 3 (`taint_crossing_noninterference`)**:
Whenever static crossing taint checking (`src/prove/taint.rs::check_allowed`) accepts expression `e`
for a crossing sink with permitted labels `allowed`, concrete evaluation of `e` is completely
invariant to arbitrary changes in secret/disallowed inputs (`envAgree allowed varLabels env₁ env₂`). -/
theorem taint_crossing_noninterference [DecidableEq Label]
    {allowed : List Label}
    {varLabels : Nat → List Label}
    {sanFn : SanId → Val → Val}
    {sanStripped : SanId → List Label}
    {env₁ env₂ : Nat → Val}
    (hSan : RedactingSanitizers allowed sanFn sanStripped)
    (hAgree : envAgree allowed varLabels env₁ env₂)
    (e : TaintExpr Val SanId)
    (hPass : ∀ l, l ∈ evalTaint varLabels sanStripped e → l ∈ allowed) :
    evalConcrete sanFn env₁ e = evalConcrete sanFn env₂ e := by
  induction e with
  | const v =>
      rfl
  | var idx =>
      exact hAgree idx hPass
  | combine op lhs rhs ihL ihR =>
      have hL : ∀ l, l ∈ evalTaint varLabels sanStripped lhs → l ∈ allowed := by
        intro l hl
        exact hPass l (List.mem_append_left _ hl)
      have hR : ∀ l, l ∈ evalTaint varLabels sanStripped rhs → l ∈ allowed := by
        intro l hr
        exact hPass l (List.mem_append_right _ hr)
      simp only [evalConcrete, ihL hL, ihR hR]
  | sanitize sid arg ih =>
      rcases all_mem_or_exists_not_mem (evalTaint varLabels sanStripped arg) allowed with hClean | ⟨w, hwMem, hwNot⟩
      · simp only [evalConcrete, ih hClean]
      · by_cases hContains : (sanStripped sid).contains w = true
        · have hwStripped : w ∈ sanStripped sid := List.contains_iff_mem.mp hContains
          exact hSan sid w hwStripped hwNot _ _
        · have hKeep : (!(sanStripped sid).contains w) = true := by
            cases hc : (sanStripped sid).contains w
            · rfl
            · exact absurd hc hContains
          have hwFiltered : w ∈ (evalTaint varLabels sanStripped arg).filter (fun l => !(sanStripped sid).contains l) :=
            List.mem_filter.mpr ⟨hwMem, hKeep⟩
          exact absurd (hPass w hwFiltered) hwNot

/-!
## Floyd-Hoare Inductive Loop-Invariant Soundness (`src/prove/loop_inv.rs`)
-/

/-- Pure `n`-step loop state evolution stopping once `guard s = false`. -/
def loopIter (guard : State → Bool) (step : State → State) : Nat → State → State
  | 0, s => s
  | n + 1, s => if guard s then loopIter guard step n (step s) else s

/-- Outcome of executing a loop for up to `n` iterations with runtime fault detection. -/
inductive LoopRunOut (State : Type) where
  | running (curr : State)
  | exited (final : State)
  | faulted
  deriving Repr, DecidableEq

/-- Fault-aware `n`-iteration operational semantics of `while (guard) { body }` / `for` loops. -/
def runLoop
    (guard : State → Bool)
    (fault : State → Prop) [DecidablePred fault]
    (step : State → State) : Nat → State → LoopRunOut State
  | 0, s => if guard s then .running s else .exited s
  | n + 1, s =>
      if guard s then
        if fault s then .faulted
        else runLoop guard fault step n (step s)
      else .exited s

/-- Inductive lemma: Initiation + Consecution preserves `Inv (loopIter guard step n s₀)` for every `n`. -/
theorem hoare_iter_preserves_inv
    {Inv : State → Prop}
    {guard : State → Bool}
    {fault : State → Prop}
    {step : State → State}
    (vcStep : ∀ s, Inv s → guard s = true → ¬ fault s ∧ Inv (step s)) :
    ∀ (n : Nat) {s₀ : State}, Inv s₀ → Inv (loopIter guard step n s₀)
  | 0, _, hInit => hInit
  | n + 1, s₀, hInit => by
      simp only [loopIter]
      cases hg : guard s₀ with
      | false =>
          simp
          exact hInit
      | true =>
          simp
          exact hoare_iter_preserves_inv vcStep n (vcStep s₀ hInit hg).2

/-- **Theorem 4 (`hoare_loop_sound`)**:
If `tts prove` discharges:
1. **Initiation** (`vcInit : Inv s₀`), and
2. **Consecution + Body No-Panic** (`vcStep : ∀ s, Inv s → guard s = true → ¬ fault s ∧ Inv (step s)`),
then for every iteration bound `n : Nat`:
- `Inv (loopIter guard step n s₀)` holds,
- `runLoop` never faults (`runLoop guard fault step n s₀ ≠ .faulted`),
- if the loop has not yet exited after `n` steps (`.running sₙ`), `sₙ = loopIter guard step n s₀` and
  `Inv sₙ ∧ guard sₙ = true` holds, and
- upon loop termination (`.exited sₙ`), `sₙ = loopIter guard step n s₀` and the post-loop condition
  `Inv sₙ ∧ guard sₙ = false` holds with zero faults. -/
theorem hoare_loop_sound
    {Inv : State → Prop}
    {guard : State → Bool}
    {fault : State → Prop} [DecidablePred fault]
    {step : State → State}
    {s₀ : State}
    (vcInit : Inv s₀)
    (vcStep : ∀ s, Inv s → guard s = true → ¬ fault s ∧ Inv (step s))
    (n : Nat) :
    Inv (loopIter guard step n s₀) ∧
    runLoop guard fault step n s₀ ≠ .faulted ∧
    (∀ sₙ, runLoop guard fault step n s₀ = .running sₙ →
      sₙ = loopIter guard step n s₀ ∧ Inv sₙ ∧ guard sₙ = true) ∧
    (∀ sₙ, runLoop guard fault step n s₀ = .exited sₙ →
      sₙ = loopIter guard step n s₀ ∧ Inv sₙ ∧ guard sₙ = false) := by
  induction n generalizing s₀ with
  | zero =>
      simp only [loopIter, runLoop]
      cases hg : guard s₀ with
      | false =>
          simp [vcInit, hg]
      | true =>
          simp [vcInit, hg]
  | succ k ih =>
      simp only [loopIter, runLoop]
      cases hg : guard s₀ with
      | false =>
          simp [vcInit, hg]
      | true =>
          rcases vcStep s₀ vcInit hg with ⟨hNoFault, hNextInv⟩
          simp [hNoFault]
          exact ih hNextInv

/-!
## Concurrent CPS Continuation Frame Isolation & Unwrap/Rollback Soundness (`src/compiler/cps.rs`, `src/runtime/sched.rs`)
-/

/-- A suspended `async` continuation frame `{ tag, k, locals }` stored in `__tts_frames`
(`src/compiler/cps.rs::emit_await_suspend`). -/
structure CpsFrame (ContId Locals : Type) where
  tag : Nat
  k : ContId
  locals : Locals
  deriving Repr, DecidableEq

/-- Process state of an `async` CPS actor: either plain unwrapped `userState` (when zero
continuations are open) or wrapped `{ __tts_state: userState, __tts_seq: seq, __tts_frames: frames }`
(`src/compiler/cps.rs::emit_wrap_state_obj`, `src/runtime/sched.rs::unwrap_async_snapshot`). -/
inductive CpsProcState (UserState ContId Locals : Type) where
  | plain (userState : UserState)
  | wrapped (userState : UserState) (seq : Nat) (frames : List (CpsFrame ContId Locals))
  deriving Repr, DecidableEq

/-- Prologue unpack matching `emit_unwrap_prologue` (`src/compiler/cps.rs`):
`.plain u` unpacks to `(u, 0, [])` with `seq` reset to `0`, while `.wrapped u seq frames`
unpacks to `(u, seq, frames)`. -/
def cpsUnwrap : CpsProcState UserState ContId Locals → UserState × Nat × List (CpsFrame ContId Locals)
  | .plain u => (u, 0, [])
  | .wrapped u seq frames => (u, seq, frames)

/-- Effective user state checked by `__tts_invariant_wrap` (`src/compiler/cps.rs`) and
`unwrap_async_snapshot` (`src/runtime/sched.rs`). -/
def cpsUserState (s : CpsProcState UserState ContId Locals) : UserState :=
  (cpsUnwrap s).1

/-- Terminal state re-packing (`src/compiler/cps.rs::emit_terminal_return`):
returns plain unwrapped `.plain userState` as soon as `frames = []`, and `.wrapped` otherwise. -/
def cpsFinish (userState : UserState) (seq : Nat) :
    List (CpsFrame ContId Locals) → CpsProcState UserState ContId Locals
  | [] => .plain userState
  | f :: fs => .wrapped userState seq (f :: fs)

/-- Extract the first open continuation frame matching `targetTag` while preserving the order and
captured `locals` of all other open frames (`src/compiler/cps.rs::emit_answer_check_and_resume`). -/
def takeMatchingFrame (targetTag : Nat) :
    List (CpsFrame ContId Locals) → Option (CpsFrame ContId Locals × List (CpsFrame ContId Locals))
  | [] => none
  | f :: fs =>
      if f.tag == targetTag then
        some (f, fs)
      else
        match takeMatchingFrame targetTag fs with
        | none => none
        | some (matched, rest) => some (matched, f :: rest)

/-- Result of executing one CPS turn body on isolated `workingState` before invariant checking. -/
inductive CpsBodyOut (UserState ContId Locals Reply : Type) where
  | suspend (workingState : UserState) (k : ContId) (newLocals : Locals) (effect : Reply)
  | complete (nextUserState : UserState) (reply : Reply)
  deriving Repr, DecidableEq

/-- Incoming CPS turn: clones `workingState := cloneState userState` (`isolate_async_state`) and runs
`stepWorking` on `workingState` without touching existing suspended `frames`. -/
def runIncomingCpsTurn
    (cloneState : UserState → UserState)
    (stepWorking : UserState → CpsBodyOut UserState ContId Locals Reply)
    (s : CpsProcState UserState ContId Locals) :
    CpsProcState UserState ContId Locals × Reply :=
  let (userState, seq, frames) := cpsUnwrap s
  let workingState := cloneState userState
  match stepWorking workingState with
  | .suspend workingNext k newLocals eff =>
      let nextSeq := seq + 1
      let newFrame : CpsFrame ContId Locals := { tag := nextSeq, k := k, locals := newLocals }
      (.wrapped workingNext nextSeq (frames ++ [newFrame]), eff)
  | .complete nextUser reply =>
      (cpsFinish nextUser seq frames, reply)

/-- Capability-answer resumption turn: removes the frame matching `targetTag` and runs `resumeStep`
on its captured `matched.locals` alongside isolated `workingState := cloneState userState`. -/
def runResumeCpsTurn
    (cloneState : UserState → UserState)
    (resumeStep : UserState → Locals → Ans → CpsBodyOut UserState ContId Locals Reply)
    (s : CpsProcState UserState ContId Locals)
    (targetTag : Nat)
    (ans : Ans) :
    Option (CpsProcState UserState ContId Locals × Reply) :=
  let (userState, seq, frames) := cpsUnwrap s
  let workingState := cloneState userState
  match takeMatchingFrame targetTag frames with
  | none => none
  | some (matched, remaining) =>
      match resumeStep workingState matched.locals ans with
      | .suspend workingNext k newLocals eff =>
          let nextSeq := seq + 1
          let newFrame : CpsFrame ContId Locals := { tag := nextSeq, k := k, locals := newLocals }
          some (.wrapped workingNext nextSeq (remaining ++ [newFrame]), eff)
      | .complete nextUser reply =>
          some (cpsFinish nextUser seq remaining, reply)

/-- Invariant-gated CPS commit (`__tts_invariant_wrap` + `src/runtime/sched.rs`): commits `cand`
iff `inv (cpsUserState cand) = true`, otherwise rolls back to `s` on `invariant_violated`. -/
def guardedCpsCommit
    (inv : UserState → Bool)
    (s cand : CpsProcState UserState ContId Locals)
    (r : Reply) : GuardedTurnOut (CpsProcState UserState ContId Locals) Reply Unit :=
  if inv (cpsUserState cand) then .committed cand r else .rolledBack s

/-- Prefix helper: appending a newly suspended frame preserves all existing frames at `0 .. xs.length`. -/
theorem take_append_singleton (xs : List α) (y : α) :
    (xs ++ [y]).take xs.length = xs := by
  induction xs with
  | nil => rfl
  | cons _ tl ih => simp [ih]

/-- Frame-matching helper: `takeMatchingFrame` returns an unmodified frame from `frames` and leaves
every remaining sibling frame's `tag`, `k`, and `locals` untouched. -/
theorem takeMatchingFrame_preserves_siblings
    {targetTag : Nat} {frames remaining : List (CpsFrame ContId Locals)}
    {matched : CpsFrame ContId Locals}
    (hTake : takeMatchingFrame targetTag frames = some (matched, remaining)) :
    matched ∈ frames ∧ ∀ f, f ∈ remaining → f ∈ frames := by
  induction frames generalizing remaining with
  | nil =>
      simp [takeMatchingFrame] at hTake
  | cons hd tl ih =>
      simp only [takeMatchingFrame] at hTake
      cases hEq : (hd.tag == targetTag) with
      | true =>
          simp [hEq] at hTake
          rcases hTake with ⟨rfl, rfl⟩
          exact ⟨List.Mem.head _, fun _ hf => List.Mem.tail _ hf⟩
      | false =>
          simp [hEq] at hTake
          cases hRec : takeMatchingFrame targetTag tl with
          | none =>
              rw [hRec] at hTake
              simp at hTake
          | some pair =>
              rcases pair with ⟨m, rest⟩
              rw [hRec] at hTake
              simp at hTake
              rcases hTake with ⟨rfl, rfl⟩
              rcases ih hRec with ⟨hmMem, hRest⟩
              refine ⟨List.Mem.tail _ hmMem, ?_⟩
              intro f hf
              cases hf with
              | head => exact List.Mem.head _
              | tail _ hfTail => exact List.Mem.tail _ (hRest f hfTail)

/-- **Theorem 5 (`cps_frame_isolation_sound`)**:
For concurrent suspended continuation frames `(userState, seq, frames)` with isolated per-turn
`workingState`:
1. **Per-frame `locals` isolation**: Mutating an incoming turn's isolated `workingState` never alters
   any existing suspended frame's captured `locals` (the prefix `frames'.take frames.length` equals
   `frames` identically, and every `f ∈ frames` remains unmodified in `frames'`), and resuming one
   frame preserves every sibling frame's `locals` from `frames`.
2. **Clean unwrap on last-frame completion**: When the last open frame completes (`frames = []`),
   the process returns plain unwrapped `.plain nextUser`, whose prologue view `(nextUser, 0, [])`
   resets `seq` to `0` with `frames = []`.
3. **Exact rollback on `invariant_violated`**: Whenever `inv (cpsUserState cand) = false`,
   `guardedCpsCommit` rolls back to `s`, restoring `(userState, seq, frames)` identically. -/
theorem cps_frame_isolation_sound
    (inv : UserState → Bool)
    (cloneState : UserState → UserState)
    (stepWorking : UserState → CpsBodyOut UserState ContId Locals Reply)
    (resumeStep : UserState → Locals → Ans → CpsBodyOut UserState ContId Locals Reply)
    (s : CpsProcState UserState ContId Locals) :
    (let (_, _, frames) := cpsUnwrap s
     let (s', _) := runIncomingCpsTurn cloneState stepWorking s
     let (_, _, frames') := cpsUnwrap s'
     frames'.take frames.length = frames ∧
     (∀ f, f ∈ frames → f ∈ frames') ∧
     ∀ targetTag matched remaining,
       takeMatchingFrame targetTag frames = some (matched, remaining) →
       matched ∈ frames ∧ ∀ f, f ∈ remaining → f ∈ frames) ∧
    (∀ (userState nextUser : UserState) (seq : Nat) (lastFrame : CpsFrame ContId Locals)
       (ans : Ans) (reply : Reply),
      resumeStep (cloneState userState) lastFrame.locals ans = .complete nextUser reply →
      runResumeCpsTurn cloneState resumeStep (.wrapped userState seq [lastFrame]) lastFrame.tag ans =
        some (.plain nextUser, reply) ∧
      cpsUnwrap (.plain nextUser : CpsProcState UserState ContId Locals) = (nextUser, 0, [])) ∧
    (∀ (cand : CpsProcState UserState ContId Locals) (r : Reply),
      inv (cpsUserState cand) = false →
      guardedCpsCommit inv s cand r = .rolledBack s ∧
      ∀ u seq fs, cpsUnwrap s = (u, seq, fs) →
        ∃ sPreserved, guardedCpsCommit inv s cand r = .rolledBack sPreserved ∧
          cpsUnwrap sPreserved = (u, seq, fs)) := by
  refine ⟨?_, ?_, ?_⟩
  · dsimp only [runIncomingCpsTurn]
    cases hStep : stepWorking (cloneState (cpsUnwrap s).1) with
    | suspend workingNext k newLocals eff =>
        simp only [cpsUnwrap]
        exact ⟨take_append_singleton _ _, fun f hf => List.mem_append_left _ hf,
          fun _ _ _ hTake => takeMatchingFrame_preserves_siblings hTake⟩
    | complete nextUser reply =>
        cases hFs : (cpsUnwrap s).2.2 with
        | nil =>
            simp [cpsFinish, cpsUnwrap, takeMatchingFrame]
        | cons hd tl =>
            simp only [cpsFinish, cpsUnwrap]
            exact ⟨List.take_length, fun _ hf => hf,
              fun _ _ _ hTake => takeMatchingFrame_preserves_siblings hTake⟩
  · intro userState nextUser seq lastFrame ans reply hComp
    simp [runResumeCpsTurn, cpsUnwrap, takeMatchingFrame, hComp, cpsFinish]
  · intro cand r hViol
    refine ⟨by simp [guardedCpsCommit, hViol], ?_⟩
    intro u seq fs hUnwrap
    exact ⟨s, by simp [guardedCpsCommit, hViol], hUnwrap⟩

/-!
## Theorem 6: Z3-Proved Durable State Migration Soundness (Engine Contract v22)
-/

inductive MigrateOutcome (State : Type) where
  | ok (next : State)
  | failed
  | invariantViolated
  deriving DecidableEq

def guardedMigrate
    (migrateFn : PrevState → Option State)
    (inv : State → Bool)
    (old : PrevState) : MigrateOutcome State :=
  match migrateFn old with
  | none => .failed
  | some next =>
      if inv next then .ok next else .invariantViolated

/-- **Theorem 6 (`migrate_preserves_invariant_sound`)**:
Whenever Z3 discharges `migrate_no_panic` (for every `old` satisfying `prevInv`, `migrateFn old`
terminates with `some next`) and `migrate_preserves_invariant` (for every such `next`,
`inv next = true`), `guardedMigrate` succeeds without fault on every valid prior snapshot and
installs a state satisfying `inv`, and if `guardedMigrate` returns `.ok next`, `inv next = true`. -/
theorem migrate_preserves_invariant_sound
    (prevInv : PrevState → Bool)
    (migrateFn : PrevState → Option State)
    (inv : State → Bool)
    (hNoPanic : ∀ old, prevInv old = true → ∃ next, migrateFn old = some next)
    (hPres : ∀ old next, prevInv old = true → migrateFn old = some next → inv next = true) :
    (∀ old, prevInv old = true →
      ∃ next, guardedMigrate migrateFn inv old = .ok next ∧ inv next = true) ∧
    (∀ old next, guardedMigrate migrateFn inv old = .ok next → inv next = true) := by
  constructor
  · intro old hPrev
    rcases hNoPanic old hPrev with ⟨next, hMig⟩
    have hInv : inv next = true := hPres old next hPrev hMig
    refine ⟨next, ?_, hInv⟩
    simp [guardedMigrate, hMig, hInv]
  · intro old next hOk
    unfold guardedMigrate at hOk
    cases hMig : migrateFn old with
    | none =>
        simp [hMig] at hOk
    | some cand =>
        simp [hMig] at hOk
        cases hInv : inv cand with
        | false =>
            simp [hInv] at hOk
        | true =>
            simp [hInv] at hOk
            subst hOk
            exact hInv

structure SerialMailbox (State Msg Ans : Type) where
  state : State
  frame : Option (Nat × (Ans → State))
  queued : List (Nat × Msg)

def serialTrigger (start : State → Msg → Ans → State)
    (box : SerialMailbox State Msg Ans) (tag : Nat) (msg : Msg) :
    SerialMailbox State Msg Ans :=
  match box.frame with
  | none => { box with frame := some (tag, start box.state msg) }
  | some _ => { box with queued := box.queued ++ [(tag, msg)] }

def serialResume (start : State → Msg → Ans → State)
    (box : SerialMailbox State Msg Ans) (tag : Nat) (ans : Ans) :
    SerialMailbox State Msg Ans :=
  match box.frame with
  | none => box
  | some (expected, complete) =>
      if expected = tag then
        let next := complete ans
        match box.queued with
        | [] => ⟨next, none, []⟩
        | (nextTag, msg) :: rest => ⟨next, some (nextTag, start next msg), rest⟩
      else box

theorem serial_workflow_no_lost_update
    (start : State → Msg → Ans → State)
    (s₀ : State) (m₁ m₂ : Msg) (a₁ a₂ : Ans)
    (t₁ t₂ other : Nat) (hOther : t₁ ≠ other) :
    let active := serialTrigger start ⟨s₀, none, []⟩ t₁ m₁
    let queued := serialTrigger start active t₂ m₂
    let afterFirst := serialResume start queued t₁ a₁
    let afterSecond := serialResume start afterFirst t₂ a₂
    let s₁ := start s₀ m₁ a₁
    let s₂ := start s₁ m₂ a₂
    queued = ⟨s₀, some (t₁, start s₀ m₁), [(t₂, m₂)]⟩ ∧
      serialResume start queued other a₁ = queued ∧
      afterFirst = ⟨s₁, some (t₂, start s₁ m₂), []⟩ ∧
      afterSecond = ⟨s₂, none, []⟩ := by
  simp [serialTrigger, serialResume, hOther]

end TtsProofs.Verify
