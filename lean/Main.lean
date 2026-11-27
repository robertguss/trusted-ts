import TtsProofs

open TtsProofs.NanBox
open TtsProofs.Crossing
open TtsProofs.StackSafety
open TtsProofs.Preemption

/-- Build a depth-`n` linked-list `Val` `{ val: 1, next: { ... } }` to exercise cyclic `MessageType` checking. -/
def buildDeepLinkedList : Nat → Val
  | 0 => .obj (.cons 0 (.number 42) .nil)
  | n + 1 => .obj (.cons 0 (.number (UInt64.ofNat n)) (.cons 1 (buildDeepLinkedList n) .nil))

def main : IO UInt32 := do
  -- 1. Cyclic/recursive `MessageType`: `type Node = { val: number; next?: Node }` (`ty 0` references `ty 0`!)
  let cyclicMt : MessageType := {
    root := 0
    types := #[
      .object {
        fields := #[
          { key := 0, optional := false, ty := 1 },
          { key := 1, optional := true, ty := 0 }
        ]
        required := 1
      },
      .number
    ]
  }
  let deepOk := buildDeepLinkedList 65
  let deepBad : Val := .obj (.cons 0 (.number 1) (.cons 1 (.obj (.cons 0 .null .nil)) .nil))

  let .inr (outOk1, _) := runSchedule (checkMeteredStep cyclicMt) 5000 (List.replicate 1000 1) [initFrame cyclicMt deepOk] 0
    | IO.eprintln "FAIL: cyclic deepOk did not finish under 1-fuel preemption"; return 1
  let .inr (outOkFull, _) := runSchedule (checkMeteredStep cyclicMt) 5000 [5000] [initFrame cyclicMt deepOk] 0
    | IO.eprintln "FAIL: cyclic deepOk did not finish unpreempted"; return 1
  if outOk1 != .fits || outOk1 != outOkFull then
    IO.eprintln "FAIL: cyclic deepOk mismatch"
    return 1

  let .inr (outBad1, _) := runSchedule (checkMeteredStep cyclicMt) 5000 (List.replicate 50 1) [initFrame cyclicMt deepBad] 0
    | IO.eprintln "FAIL: cyclic deepBad did not finish"; return 1
  let .inr (outBadFull, _) := runSchedule (checkMeteredStep cyclicMt) 5000 [5000] [initFrame cyclicMt deepBad] 0
    | IO.eprintln "FAIL: cyclic deepBad did not finish unpreempted"; return 1
  if outBad1 != .misfit [.key 1, .key 0] || outBad1 != outBadFull then
    IO.eprintln s!"FAIL: cyclic deepBad path mismatch: {repr outBad1}"
    return 1

  -- 2. Stack effect table sanity check across representative opcodes
  let shapes := #[3, 0]
  let arity := #[2, 1]
  let checks : List (Op × (Nat × Nat)) := [
    (.number 0, (0, 1)),
    (.store 0, (1, 0)),
    (.object 0, (3, 1)),
    (.array 4, (4, 1)),
    (.newMap 0, (0, 1)),
    (.newMap 1, (1, 1)),
    (.size, (1, 1)),
    (.builtin .mapSet 2, (3, 1)),
    (.builtin .setNew 1, (2, 1)),
    (.builtin .setAdd 1, (2, 1)),
    (.builtin .setValues 1, (2, 1)),
    (.builtin .arrToSpliced 2, (3, 1)),
    (.builtin .arrSplice 2, (3, 1)),
    (.builtin .strIsWellFormed 0, (1, 1)),
    (.builtin .strToWellFormed 0, (1, 1)),
    (.builtin .mathFround 0, (1, 1)),
    (.builtin .pop 0, (1, 1)),
    (.set 0, (2, 0)),
    (.setIndex, (3, 0)),
    (.receiver, (0, 0)),
    (.push, (2, 1)),
    (.call 0, (2, 1)),
    (.throw, (1, 0)),
    (.and_ 5, (1, 0)),
    (.or_ 5, (1, 0)),
    (.add, (2, 1))
  ]
  for (op, expected) in checks do
    if stackEffect shapes arity op != expected then
      IO.eprintln s!"FAIL: stackEffect mismatch on {repr op}"
      return 1

  -- 3. `And` short-circuit vs fallthrough bytecode verification check
  let fnSpec : FunctionSpec := {
    code := #[.load 0, .and_ 3, .true_, .return_]
    params := 1
    slots := 1
    frame := 4 -- slots(1) + 2 + maxDepth(1) = 4
  }
  let progSpec : ProgramSpec := {
    functions := #[fnSpec]
    handle := 0
    numNumbers := 0
    numTexts := 0
    shapes := #[]
  }
  let heights : Array (Option Nat) := #[some 0, some 1, some 0, some 1]
  for pc in [0:4] do
    if !checkInstrAt progSpec fnSpec heights pc (heights[pc]!.getD 0) then
      IO.eprintln s!"FAIL: checkInstrAt rejected valid And short-circuit at pc={pc}"
      return 1

  -- 4. Multi-frame `call` -> `throw` -> caller `catch` unwinding check
  let callerSpec : FunctionSpec := {
    code := #[.call 1, .return_, .return_]
    params := 0
    slots := 0
    frame := 3
    handlers := [{ start := 0, endPc := 2, target := 2, stackDepth := 0 }]
  }
  let calleeSpec : FunctionSpec := {
    code := #[.true_, .throw]
    params := 0
    slots := 0
    frame := 3
  }
  let exProg : ProgramSpec := {
    functions := #[callerSpec, calleeSpec]
    handle := 0
    numNumbers := 0
    numTexts := 0
    shapes := #[]
  }
  let callerHeights : Array (Option Nat) := #[some 0, some 1, some 1]
  let calleeHeights : Array (Option Nat) := #[some 0, some 1]
  for pc in [0:3] do
    if !checkInstrAt exProg callerSpec callerHeights pc (callerHeights[pc]!.getD 0) then
      IO.eprintln s!"FAIL: checkInstrAt rejected valid caller handler at pc={pc}"
      return 1
  for pc in [0:2] do
    if !checkInstrAt exProg calleeSpec calleeHeights pc (calleeHeights[pc]!.getD 0) then
      IO.eprintln s!"FAIL: checkInstrAt rejected valid callee throw at pc={pc}"
      return 1
  let some m0 := startMach exProg 8
    | IO.eprintln "FAIL: startMach returned none"; return 1
  let envOk : StepEnv := { cond := true, canReserve := true, heapOk := true }
  let some mf := runMachTrace exProg [envOk, envOk, envOk] m0
    | IO.eprintln "FAIL: cross-frame throw -> catch trace did not reach catch return"; return 1
  if mf.fnIdx != 0 || mf.pc != 2 || mf.top != 3 || mf.depth != 1 then
    IO.eprintln s!"FAIL: unexpected post-unwind MachState: {repr mf}"
    return 1

  IO.println "PASS · Lean 4 crossing, stack-safety, exception-unwinding, and preemption checks verified"
  return 0
