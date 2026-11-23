namespace TtsProofs.Verify

/-!
# Soundness of `tts prove`: Inductive Verification Conditions, Transactional Rollback & Crossing Taint Non-Interference

Mechanizes three core meta-theorems for Milestone 5 (`Slice 7` — Proof-Carrying AI Software Factory):
1. **`rollback_preserves_invariant`**: Runtime invariant gating with transactional pre-turn rollback
   (`src/runtime/sched.rs`, `src/engine/copy.rs::PreservingCopier`) guarantees `inv s = true` across
   arbitrary message traces—even for unverified `handle` implementations.
2. **`inductive_vc_sound`**: Discharging the three `tts prove` SMT verification conditions
   (`init_invariant`, `handle_no_panic`, `inductive_invariant` in `src/prove/symexec.rs`) guarantees
   zero runtime faults, zero invariant rollbacks, `inv` preservation, and exact observational
   agreement with unguarded execution across all finite valid message traces.
3. **`taint_crossing_noninterference`**: Static capability-crossing label tracking with explicit
   redacting sanitizers (`src/compiler/meta.rs`, `src/prove/taint.rs`) enforces relational
   non-interference at every crossing sink (`reply`, `stop`, `ask`, `http`, `peer`).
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

end TtsProofs.Verify
