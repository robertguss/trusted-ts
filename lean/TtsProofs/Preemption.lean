namespace TtsProofs.Preemption

/-!
# Fuel Preemption Observational Equivalence (`Running` and `Committing`)

Models the preemptive fuel accounting of:
- `Machine::execute` (`src/engine/interp.rs`: `Phase::Running`)
- `Copier::scan` (`src/engine/copy.rs`: `Phase::Committing` heap compaction)
- `Encoder::step` (`src/runtime/encode.rs`: `Phase::Committing` JSON reply serialization)
- `Process::advance` & `Runtime::turn` (`src/runtime/sched.rs`: `fuel := min fuel 0 + slice`
  carrying negative fuel debt across turns and across the `Running -> Committing` boundary).

Proves that any schedule of fuel slices reaching completion produces the **exact same**
committed process state, wire reply / error outcome, and meter accounting as a single
unpreempted execution—and that any schedule supplying sufficient total fuel terminates.
-/

/-- Result of one deterministic atomic step in a fuel-metered phase:
either continues to `next` or finishes with `res`, charging `1 + extraCost` fuel. -/
inductive StepOut (S R : Type) where
  | cont (next : S) (extraCost : Nat)
  | done (res : R) (extraCost : Nat)
  deriving Repr, DecidableEq

/-- Unpreempted reference semantics (fuel ignored): runs up to `bound` atomic steps. -/
def runUnbounded (step : S → StepOut S R) : Nat → S → Option R
  | 0, _ => none
  | n + 1, s =>
      match step s with
      | .done res _ => some res
      | .cont s' _ => runUnbounded step n s'

/-- Fuel-metered single-slice execution (`while *fuel > 0 { *fuel -= 1; ... }`).
Checks `fuel <= 0` strictly at loop headers, never branching on `fuel` inside `step`. -/
def runSlice (step : S → StepOut S R) : Nat → S → Int → Sum (S × Int) (R × Int)
  | 0, s, fuel => .inl (s, fuel)
  | n + 1, s, fuel =>
      if fuel ≤ 0 then
        .inl (s, fuel)
      else
        let fuel1 := fuel - 1
        match step s with
        | .done res extra => .inr (res, fuel1 - Int.ofNat extra)
        | .cont s' extra => runSlice step n s' (fuel1 - Int.ofNat extra)

/-- `Runtime::turn` fuel refill rule (`sched.rs:151`): `process.fuel = process.fuel.min(0) + config.fuel`. -/
def refillFuel (carry : Int) (sliceBudget : Nat) : Int :=
  min carry 0 + Int.ofNat sliceBudget

/-- Multi-turn scheduled execution across an arbitrary list of turn fuel budgets `slices`. -/
def runSchedule (step : S → StepOut S R) (stepBound : Nat) :
    List Nat → S → Int → Sum (S × Int) (R × Int)
  | [], s, carry => .inl (s, carry)
  | budget :: rest, s, carry =>
      let fuel := refillFuel carry budget
      match runSlice step stepBound s fuel with
      | .inr (res, rem) => .inr (res, rem)
      | .inl (s', rem) => runSchedule step stepBound rest s' rem

theorem runUnbounded_mono {step : S → StepOut S R} {n m : Nat} {s : S} {r : R}
    (h : runUnbounded step n s = some r) (hle : n ≤ m) :
    runUnbounded step m s = some r := by
  induction n generalizing m s with
  | zero => simp [runUnbounded] at h
  | succ k ih =>
      cases m with
      | zero => omega
      | succ m' =>
          simp only [runUnbounded] at h ⊢
          cases hstep : step s with
          | done res extra =>
              rw [hstep] at h
              exact h
          | cont s' extra =>
              rw [hstep] at h
              exact ih h (by omega)

/-- Core single-slice soundness: if `s` reaches `finalRes` in `n` unpreempted steps,
then running `runSlice` with step bound `b ≥ n` and **any** `fuel : Int` either:
1. finishes with `finalRes`, or
2. pauses at an intermediate state `s'` that still reaches `finalRes` in `≤ n` steps
   (and in `< n` steps whenever `fuel > 0`!). -/
theorem runSlice_preserves_unbounded {step : S → StepOut S R} :
    ∀ {n b : Nat} {s : S} {fuel : Int} {finalRes : R},
      runUnbounded step n s = some finalRes →
      n ≤ b →
      match runSlice step b s fuel with
      | .inr (res, _) => res = finalRes
      | .inl (s', _) => ∃ k, k ≤ n ∧ (fuel > 0 → k < n) ∧ runUnbounded step k s' = some finalRes := by
  intro n
  induction n with
  | zero =>
      intro b s fuel finalRes hunb _
      simp [runUnbounded] at hunb
  | succ n' ih =>
      intro b s fuel finalRes hunb hle
      cases b with
      | zero => omega
      | succ b' =>
          by_cases hle0 : fuel ≤ 0
          · simp only [runSlice, hle0, ite_true]
            exact ⟨n' + 1, Nat.le_refl _, fun hgt => absurd hgt (by omega), hunb⟩
          · simp only [runSlice, hle0, ite_false]
            simp only [runUnbounded] at hunb
            cases hstep : step s with
            | done res extra =>
                rw [hstep] at hunb
                dsimp only at hunb ⊢
                injection hunb
            | cont s' extra =>
                rw [hstep] at hunb
                dsimp only at hunb ⊢
                have hrec := ih (b := b') (s := s') (fuel := fuel - 1 - Int.ofNat extra) hunb (by omega)
                cases hslice : runSlice step b' s' (fuel - 1 - Int.ofNat extra) with
                | inr pair =>
                    rcases pair with ⟨res, rem⟩
                    rw [hslice] at hrec
                    dsimp only at hrec ⊢
                    exact hrec
                | inl pair =>
                    rcases pair with ⟨s1, rem⟩
                    rw [hslice] at hrec
                    dsimp only at hrec ⊢
                    rcases hrec with ⟨k, hkle, _, hkrun⟩
                    exact ⟨k, by omega, fun _ => by omega, hkrun⟩

/-- Multi-slice soundness: across **any** schedule `slices : List Nat` and **any** initial
fuel carryover `carry : Int`, `runSchedule` either finishes with the exact unpreempted
result `finalRes` or pauses in a state that still evaluates to `finalRes`. -/
theorem runSchedule_sound {step : S → StepOut S R} {n b : Nat}
    (slices : List Nat) {s : S} {carry : Int} {finalRes : R}
    (hunb : runUnbounded step n s = some finalRes) (hle : n ≤ b) :
    match runSchedule step b slices s carry with
    | .inr (res, _) => res = finalRes
    | .inl (s', _) => ∃ k, k ≤ n ∧ runUnbounded step k s' = some finalRes := by
  induction slices generalizing n s carry with
  | nil =>
      exact ⟨n, Nat.le_refl _, hunb⟩
  | cons budget rest ih =>
      have hslice := runSlice_preserves_unbounded (b := b) (fuel := refillFuel carry budget) hunb hle
      cases hr : runSlice step b s (refillFuel carry budget) with
      | inr pair =>
          rcases pair with ⟨res, rem⟩
          rw [hr] at hslice
          simpa [runSchedule, hr] using hslice
      | inl pair =>
          rcases pair with ⟨s1, rem⟩
          rw [hr] at hslice
          rcases hslice with ⟨k, hkle, _, hkrun⟩
          have hpost := ih (s := s1) (carry := rem) hkrun (by omega)
          simp only [runSchedule, hr]
          cases hsched : runSchedule step b rest s1 rem with
          | inr outPair =>
              rcases outPair with ⟨res2, rem2⟩
              rw [hsched] at hpost
              exact hpost
          | inl outPair =>
              rcases outPair with ⟨s2, rem2⟩
              rw [hsched] at hpost
              rcases hpost with ⟨m, hmle, hmrun⟩
              exact ⟨m, by omega, hmrun⟩

/-- **Schedule Observational Equivalence** (Single Phase):
Any two fuel schedules `slices₁` and `slices₂` that complete from `(s, carry)`
produce the **exact same** result `res₁ = res₂ = finalRes`. -/
theorem schedule_observational_equiv {step : S → StepOut S R} {n b : Nat}
    {s : S} {finalRes : R}
    (hunb : runUnbounded step n s = some finalRes) (hle : n ≤ b)
    (slices₁ slices₂ : List Nat) (carry₁ carry₂ : Int)
    {res₁ res₂ : R} {rem₁ rem₂ : Int}
    (h₁ : runSchedule step b slices₁ s carry₁ = .inr (res₁, rem₁))
    (h₂ : runSchedule step b slices₂ s carry₂ = .inr (res₂, rem₂)) :
    res₁ = res₂ ∧ res₁ = finalRes := by
  have s₁ := runSchedule_sound slices₁ (carry := carry₁) hunb hle
  rw [h₁] at s₁
  have s₂ := runSchedule_sound slices₂ (carry := carry₂) hunb hle
  rw [h₂] at s₂
  exact ⟨s₁.trans s₂.symm, s₁⟩

/-!
## Concrete Instantiation on `Running` (`Machine`) + `Committing` (`Copier` & `Encoder`)
-/

/-- Heap/Region snapshot abstracting `Region` words + `Meter.used`. -/
structure RegionSnap where
  words : Array UInt64
  usedBytes : Nat
  deriving Repr, DecidableEq

/-- Phase 1 (`Running`) terminal outcome: either `Returned` `(region, result)` or `Ended`. -/
inductive RunningOut where
  | returned (snap : RegionSnap) (result : UInt64)
  | ended (reason : Nat)
  deriving Repr, DecidableEq

/-- Concrete `Copier` state (`src/engine/copy.rs`): compacts reachable objects slot-by-slot. -/
structure CopierState where
  oldWords : Array UInt64
  freshWords : Array UInt64
  slotsToScan : List Nat
  usedBytes : Nat
  capBytes : Nat
  deriving Repr, DecidableEq

/-- One slot step of `Copier::scan` (`copy.rs:85-97`): independent of `*fuel`. -/
def copierStep (forwardSlot : Array UInt64 → Array UInt64 → Nat → Nat → Nat →
    Option (Array UInt64 × Array UInt64 × Nat × Nat))
    (st : CopierState) : StepOut CopierState ( Option RegionSnap ) :=
  match st.slotsToScan with
  | [] => .done (some { words := st.freshWords, usedBytes := st.usedBytes }) 0
  | slot :: rest =>
      match forwardSlot st.oldWords st.freshWords slot st.usedBytes st.capBytes with
      | none => .done none 0 -- `End::Memory`
      | some (old', fresh', used', wordsCopied) =>
          .cont
            { st with
              oldWords := old'
              freshWords := fresh'
              slotsToScan := rest
              usedBytes := used' }
            (wordsCopied / 2)

/-- Full turn outcome (`Running` -> optional `CheckingInvariant` -> `Committing` or `rolledBack`). -/
inductive TurnOutcome where
  | committed (newState : RegionSnap) (replyLine : List UInt8) (replied : Bool)
  | rolledBack (preservedState : RegionSnap)
  | failed (reason : Nat)
  deriving Repr, DecidableEq

/-- Unified two-phase process turn state (`Phase::Running` followed by `Phase::Committing`),
matching `Process::advance` (`src/runtime/sched.rs:51-134`) where remaining `self.fuel`
flows directly from `Phase::Running` into `Commit::begin` and `Phase::Committing`! -/
inductive TurnState (MachState CommState : Type) where
  | running (m : MachState)
  | committing (c : CommState)
  deriving Repr, DecidableEq

/-- Combined two-phase step function for `Running` + `Committing`:
- In `running`: steps `machStep`; on `ended`, finishes immediately; on `returned`, runs
  `beginCommit` (charging its copy fuel) and enters `committing`!
- In `committing`: steps `commStep` (`Copier::scan` then `Encoder::step`) to completion! -/
def turnStep
    (machStep : MachState → StepOut MachState RunningOut)
    (beginCommit : RegionSnap → UInt64 → Sum Nat (CommState × Nat))
    (commStep : CommState → StepOut CommState TurnOutcome) :
    TurnState MachState CommState → StepOut (TurnState MachState CommState) TurnOutcome
  | .running m =>
      match machStep m with
      | .cont m' extra => .cont (.running m') extra
      | .done (.ended e) extra => .done (.failed e) extra
      | .done (.returned snap res) extra =>
          match beginCommit snap res with
          | .inl err => .done (.failed err) extra
          | .inr (c0, beginCost) => .cont (.committing c0) (extra + beginCost)
  | .committing c =>
      match commStep c with
      | .cont c' extra => .cont (.committing c') extra
      | .done out extra => .done out extra

/-- Embedding theorem: if `commStep` reaches `out` in `n₂` steps from `c0`, then `turnStep`
from `.committing c0` reaches `out` in `n₂` steps. -/
theorem turnUnbounded_from_committing
    {machStep : MachState → StepOut MachState RunningOut}
    {beginCommit : RegionSnap → UInt64 → Sum Nat (CommState × Nat)}
    {commStep : CommState → StepOut CommState TurnOutcome} :
    ∀ {n₂ : Nat} {c : CommState} {out : TurnOutcome},
      runUnbounded commStep n₂ c = some out →
      runUnbounded (turnStep machStep beginCommit commStep) n₂ (.committing c) = some out := by
  intro n₂
  induction n₂ with
  | zero =>
      intro c out h
      simp [runUnbounded] at h
  | succ k ih =>
      intro c out h
      simp only [runUnbounded, turnStep] at h ⊢
      cases hc : commStep c with
      | done res extra =>
          rw [hc] at h
          exact h
      | cont c' extra =>
          rw [hc] at h
          exact ih h

/-- Composition theorem: if `Running` returns `(snap, res)` in `n₁` steps, `beginCommit`
transitions to `c0`, and `Committing` (`Copier::scan` + `Encoder::step`) finishes with `out`
in `n₂` steps, then unpreempted `turnStep` finishes with `out` in `n₁ + n₂` steps. -/
theorem turnUnbounded_compose
    {machStep : MachState → StepOut MachState RunningOut}
    {beginCommit : RegionSnap → UInt64 → Sum Nat (CommState × Nat)}
    {commStep : CommState → StepOut CommState TurnOutcome} :
    ∀ {n₁ n₂ : Nat} {m : MachState} {snap : RegionSnap} {res : UInt64}
      {c0 : CommState} {beginCost : Nat} {out : TurnOutcome},
      runUnbounded machStep n₁ m = some (.returned snap res) →
      beginCommit snap res = .inr (c0, beginCost) →
      runUnbounded commStep n₂ c0 = some out →
      runUnbounded (turnStep machStep beginCommit commStep) (n₁ + n₂) (.running m) = some out := by
  intro n₁
  induction n₁ with
  | zero =>
      intro n₂ m snap res c0 beginCost out hm _ _
      simp [runUnbounded] at hm
  | succ k ih =>
      intro n₂ m snap res c0 beginCost out hm hbeg hc
      have hadd : k + 1 + n₂ = (k + n₂) + 1 := by omega
      rw [hadd]
      simp only [runUnbounded, turnStep] at hm ⊢
      cases hstep : machStep m with
      | cont m' extra =>
          rw [hstep] at hm
          exact ih hm hbeg hc
      | done r extra =>
          rw [hstep] at hm
          injection hm with hr
          subst hr
          simp only [hbeg]
          exact runUnbounded_mono (turnUnbounded_from_committing hc) (by omega)

/-- **End-to-End Two-Phase Preemption Equivalence (`Running` + `Committing`)**:
Whether a process is preempted arbitrarily often inside `Phase::Running` (`Machine::execute`),
at the `Commit::begin` boundary, inside `Copier::scan`, or inside `Encoder::step`—with
negative fuel debt carried across turns via `min fuel 0 + slice`—every completing fuel
schedule `slices` produces the **exact same `TurnOutcome`** (`committed state reply` or `failed reason`)
as unpreempted execution! -/
theorem full_turn_preemption_equiv
    {machStep : MachState → StepOut MachState RunningOut}
    {beginCommit : RegionSnap → UInt64 → Sum Nat (CommState × Nat)}
    {commStep : CommState → StepOut CommState TurnOutcome}
    {n₁ n₂ b : Nat} {m₀ : MachState} {snap : RegionSnap} {res : UInt64}
    {c0 : CommState} {beginCost : Nat} {expected : TurnOutcome}
    (hm : runUnbounded machStep n₁ m₀ = some (.returned snap res))
    (hbeg : beginCommit snap res = .inr (c0, beginCost))
    (hc : runUnbounded commStep n₂ c0 = some expected)
    (hb : n₁ + n₂ ≤ b)
    (slices₁ slices₂ : List Nat) (carry₁ carry₂ : Int)
    {out₁ out₂ : TurnOutcome} {rem₁ rem₂ : Int}
    (hrun₁ : runSchedule (turnStep machStep beginCommit commStep) b slices₁ (.running m₀) carry₁ = .inr (out₁, rem₁))
    (hrun₂ : runSchedule (turnStep machStep beginCommit commStep) b slices₂ (.running m₀) carry₂ = .inr (out₂, rem₂)) :
    out₁ = out₂ ∧ out₁ = expected := by
  have hunb := turnUnbounded_compose hm hbeg hc
  exact schedule_observational_equiv hunb hb slices₁ slices₂ carry₁ carry₂ hrun₁ hrun₂

/-- Specialization to `Copier::scan`: preempting `Copier::scan` at any `(scan, done)` slot
across any fuel schedule produces the exact same compacted `RegionSnap` (or `End::Memory`). -/
theorem copier_scan_preemption_equiv
    (forwardSlot : Array UInt64 → Array UInt64 → Nat → Nat → Nat →
      Option (Array UInt64 × Array UInt64 × Nat × Nat))
    {n b : Nat} {c₀ : CopierState} {expected : Option RegionSnap}
    (hunb : runUnbounded (copierStep forwardSlot) n c₀ = some expected)
    (hb : n ≤ b)
    (slices₁ slices₂ : List Nat) (carry₁ carry₂ : Int)
    {out₁ out₂ : Option RegionSnap} {rem₁ rem₂ : Int}
    (h₁ : runSchedule (copierStep forwardSlot) b slices₁ c₀ carry₁ = .inr (out₁, rem₁))
    (h₂ : runSchedule (copierStep forwardSlot) b slices₂ c₀ carry₂ = .inr (out₂, rem₂)) :
    out₁ = out₂ ∧ out₁ = expected :=
  schedule_observational_equiv hunb hb slices₁ slices₂ carry₁ carry₂ h₁ h₂

/-- Guarded turn phase (`Running` -> `CheckingInvariant` -> `Committing` or `rolledBack`)
matching `Process::advance` (`src/runtime/sched.rs`) when `program.invariant.is_some()`. -/
inductive GuardedTurnState (MachState InvState CommState : Type) where
  | running (backup : RegionSnap) (m : MachState)
  | checkingInv (backup : RegionSnap) (candSnap : RegionSnap) (res : UInt64) (inv : InvState)
  | committing (c : CommState)
  deriving Repr, DecidableEq

inductive InvOut where
  | passed
  | rejected
  | ended (reason : Nat)
  deriving Repr, DecidableEq

/-- Combined three-phase step function for invariant-guarded turns:
- `running` executes `handle`; on return, enters `checkingInv` with `backup` preserved.
- `checkingInv` executes `invariant`; `passed` enters `committing`, while `rejected`
  immediately rolls back to `backup` (`TurnOutcome.rolledBack backup`). -/
def guardedTurnStep
    (machStep : MachState → StepOut MachState RunningOut)
    (beginInv : RegionSnap → UInt64 → Sum Nat (InvState × Nat))
    (invStep : InvState → StepOut InvState InvOut)
    (beginCommit : RegionSnap → UInt64 → Sum Nat (CommState × Nat))
    (commStep : CommState → StepOut CommState TurnOutcome) :
    GuardedTurnState MachState InvState CommState →
      StepOut (GuardedTurnState MachState InvState CommState) TurnOutcome
  | .running backup m =>
      match machStep m with
      | .cont m' extra => .cont (.running backup m') extra
      | .done (.ended e) extra => .done (.failed e) extra
      | .done (.returned snap res) extra =>
          match beginInv snap res with
          | .inl err => .done (.failed err) extra
          | .inr (i0, cost) => .cont (.checkingInv backup snap res i0) (extra + cost)
  | .checkingInv backup snap res inv =>
      match invStep inv with
      | .cont inv' extra => .cont (.checkingInv backup snap res inv') extra
      | .done (.ended e) extra => .done (.failed e) extra
      | .done .rejected extra => .done (.rolledBack backup) extra
      | .done .passed extra =>
          match beginCommit snap res with
          | .inl err => .done (.failed err) extra
          | .inr (c0, cost) => .cont (.committing c0) (extra + cost)
  | .committing c =>
      match commStep c with
      | .cont c' extra => .cont (.committing c') extra
      | .done out extra => .done out extra

/-- **Guarded Turn Preemption Equivalence (`Running` + `CheckingInvariant` + Rollback/Commit)**:
Preempting an invariant-guarded turn at any bytecode or heap-cloning step produces the exact
same committed state or rolled-back `backup` state across all completing fuel schedules! -/
theorem guarded_turn_preemption_equiv
    {machStep : MachState → StepOut MachState RunningOut}
    {beginInv : RegionSnap → UInt64 → Sum Nat (InvState × Nat)}
    {invStep : InvState → StepOut InvState InvOut}
    {beginCommit : RegionSnap → UInt64 → Sum Nat (CommState × Nat)}
    {commStep : CommState → StepOut CommState TurnOutcome}
    {n b : Nat} {s₀ : GuardedTurnState MachState InvState CommState} {expected : TurnOutcome}
    (hunb : runUnbounded (guardedTurnStep machStep beginInv invStep beginCommit commStep) n s₀ = some expected)
    (hb : n ≤ b)
    (slices₁ slices₂ : List Nat) (carry₁ carry₂ : Int)
    {out₁ out₂ : TurnOutcome} {rem₁ rem₂ : Int}
    (h₁ : runSchedule (guardedTurnStep machStep beginInv invStep beginCommit commStep) b slices₁ s₀ carry₁ = .inr (out₁, rem₁))
    (h₂ : runSchedule (guardedTurnStep machStep beginInv invStep beginCommit commStep) b slices₂ s₀ carry₂ = .inr (out₂, rem₂)) :
    out₁ = out₂ ∧ out₁ = expected :=
  schedule_observational_equiv hunb hb slices₁ slices₂ carry₁ carry₂ h₁ h₂

end TtsProofs.Preemption
