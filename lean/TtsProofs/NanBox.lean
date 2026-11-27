import Std.Tactic.BVDecide

namespace TtsProofs.NanBox

/-!
# 64-Bit NaN-Boxing & Heap Header Bit-Vector Proofs (`bv_decide`)

Models the exact 64-bit NaN-boxed `Value` representation (`crates/tts-kernel/src/value.rs`)
including `Tag::Set` (`SET_BIT = 1 << 46`) and `Tag::Map` (`MAP_BIT = 1 << 47`), and 64-bit
`header` / `pair` object words (`crates/tts-kernel/src/object.rs`, `crates/tts-kernel/src/map.rs`).
-/

abbrev Word := BitVec 64
abbrev Index32 := BitVec 32

abbrev TAGGED : Word := 0xFFF8_0000_0000_0000#64
abbrev CANON_NAN : Word := 0x7FF8_0000_0000_0000#64
abbrev UNDEFINED_BITS : Word := 0xFFF9_0000_0000_0000#64
abbrev NULL_BITS : Word := 0xFFFA_0000_0000_0000#64
abbrev FALSE_BITS : Word := 0xFFFB_0000_0000_0000#64
abbrev TRUE_BITS : Word := 0xFFFC_0000_0000_0000#64
abbrev FIRST_REF : Word := 0xFFFD_0000_0000_0000#64
abbrev SET_BIT : Word := 0x0000_4000_0000_0000#64
abbrev MAP_BIT : Word := 0x0000_8000_0000_0000#64

abbrev PREFIX_STR : Word := 0xFFFD_0000_0000_0000#64
abbrev PREFIX_ARR : Word := 0xFFFE_0000_0000_0000#64
abbrev PREFIX_OBJ : Word := 0xFFFF_0000_0000_0000#64
abbrev PREFIX_SET : Word := 0xFFFF_4000_0000_0000#64
abbrev PREFIX_MAP : Word := 0xFFFF_8000_0000_0000#64

abbrev isTagged (w : Word) : Bool :=
  (w &&& TAGGED) == TAGGED

/-- Decoded `Value::tag`: `0=Number, 1=Undefined, 2=Null, 3=False, 4=True, 5=Str, 6=Arr, 7=Obj, 8=Map, 9=Set`. -/
abbrev tagCode (w : Word) : Word :=
  if isTagged w then
    let k := (w >>> 48) &&& 7#64
    if k == 7#64 then
      if (w &&& MAP_BIT) != 0#64 then 8#64
      else if (w &&& SET_BIT) != 0#64 then 9#64
      else 7#64
    else k
  else 0#64

abbrev isRef (w : Word) : Bool :=
  BitVec.ule FIRST_REF w

abbrev isNullish (w : Word) : Bool :=
  (w == UNDEFINED_BITS) || (w == NULL_BITS)

abbrev indexOf (w : Word) : Index32 :=
  w.truncate 32

abbrev refPrefix (code : Word) : Word :=
  if code == 5#64 then PREFIX_STR
  else if code == 6#64 then PREFIX_ARR
  else if code == 7#64 then PREFIX_OBJ
  else if code == 8#64 then PREFIX_MAP
  else PREFIX_SET

abbrev mkRef (code : Word) (idx : Index32) : Word :=
  refPrefix code ||| idx.zeroExtend 64

abbrev asMapView (w : Word) : Word :=
  mkRef 8#64 (indexOf w)

abbrev withIndex (w : Word) (next : Index32) : Word :=
  (w &&& ~~~0xFFFF_FFFF#64) ||| next.zeroExtend 64

abbrev rebase (w : Word) (by_ : Index32) : Word :=
  if isRef w then w + by_.zeroExtend 64 else w

abbrev mkHeader (kind : Word) (len : Index32) : Word :=
  kind ||| ((len.zeroExtend 64) <<< 32)

abbrev headerKind (w : Word) : Word :=
  w &&& 0xFF#64

abbrev headerHigh (w : Word) : Index32 :=
  (w >>> 32).truncate 32

abbrev mkPair (lo hi : Index32) : Word :=
  (lo.zeroExtend 64) ||| ((hi.zeroExtend 64) <<< 32)

abbrev pairLow (w : Word) : BitVec 32 :=
  w.truncate 32

abbrev pairHigh (w : Word) : BitVec 32 :=
  (w >>> 32).truncate 32

/-- Every reference tag (`5=Str`, `6=Arr`, `7=Obj`, `8=Map`, `9=Set`) round-trips its tag code, `isRef`, and 32-bit index. -/
theorem mkRef_roundtrip (code : Word) (idx : Index32)
    (hlo : BitVec.ule 5#64 code = true) (hhi : BitVec.ule code 9#64 = true) :
    isRef (mkRef code idx) = true ∧
    isTagged (mkRef code idx) = true ∧
    tagCode (mkRef code idx) = code ∧
    indexOf (mkRef code idx) = idx := by
  bv_decide

/-- Reference words (`Str`, `Arr`, `Obj`, `Map`, `Set`) never collide with `undefined`, `null`, `false`, `true`, or canonical `NaN`. -/
theorem mkRef_disjoint_singletons (code : Word) (idx : Index32)
    (hlo : BitVec.ule 5#64 code = true) (hhi : BitVec.ule code 9#64 = true) :
    mkRef code idx != UNDEFINED_BITS ∧
    mkRef code idx != NULL_BITS ∧
    mkRef code idx != FALSE_BITS ∧
    mkRef code idx != TRUE_BITS ∧
    mkRef code idx != CANON_NAN ∧
    isNullish (mkRef code idx) = false := by
  bv_decide

/-- `Tag::Set`, `Tag::Obj`, and `Tag::Map` reference words are pairwise disjoint, and `asMapView` retags `Set` to `Map` preserving index. -/
theorem set_disjoint_and_map_view (idx : Index32) :
    mkRef 9#64 idx != mkRef 7#64 idx ∧
    mkRef 9#64 idx != mkRef 8#64 idx ∧
    asMapView (mkRef 9#64 idx) = mkRef 8#64 idx ∧
    tagCode (asMapView (mkRef 9#64 idx)) = 8#64 ∧
    indexOf (asMapView (mkRef 9#64 idx)) = idx := by
  bv_decide

/-- Zero-extended 32-bit interned object property keys are never mistaken for heap references. -/
theorem u32_key_never_ref (key : Index32) :
    isRef (key.zeroExtend 64) = false ∧
    isTagged (key.zeroExtend 64) = false ∧
    tagCode (key.zeroExtend 64) = 0#64 := by
  bv_decide

/-- `withIndex` preserves `isRef` and `tagCode` (including `Obj` vs `Map`) while updating the 32-bit payload index. -/
theorem withIndex_roundtrip (w : Word) (next : Index32)
    (href : isRef w = true) :
    isRef (withIndex w next) = true ∧
    tagCode (withIndex w next) = tagCode w ∧
    indexOf (withIndex w next) = next := by
  bv_decide

/-- `rebase` shifts reference indices without corrupting upper tag or `MAP_BIT` bits when `idx + by_ <= u32::MAX`. -/
theorem rebase_ref_roundtrip (w : Word) (by_ : Index32)
    (href : isRef w = true)
    (hfit : BitVec.ule ((indexOf w).zeroExtend 64 + by_.zeroExtend 64) 0xFFFF_FFFF#64 = true) :
    isRef (rebase w by_) = true ∧
    tagCode (rebase w by_) = tagCode w ∧
    indexOf (rebase w by_) = indexOf w + by_ := by
  bv_decide

/-- `rebase` is the exact identity on all non-reference values (numbers, booleans, `null`, `undefined`). -/
theorem rebase_nonref_id (w : Word) (by_ : Index32)
    (hnonref : isRef w = false) :
    rebase w by_ = w := by
  bv_decide

/-- `header` packs an 8-bit object kind and 32-bit length with lossless `kind` / `high` projection. -/
theorem header_roundtrip (k : Word) (len : Index32)
    (hk : BitVec.ule k 0xFF#64 = true) :
    headerKind (mkHeader k len) = k ∧
    headerHigh (mkHeader k len) = len := by
  bv_decide

/-- `pair` packs two 32-bit indices (`low`, `high`) losslessly, and `0` decodes to `(0, 0)`. -/
theorem pair_roundtrip (lo hi : Index32) :
    pairLow (mkPair lo hi) = lo ∧
    pairHigh (mkPair lo hi) = hi ∧
    pairLow 0#64 = 0#32 ∧
    pairHigh 0#64 = 0#32 := by
  bv_decide

end TtsProofs.NanBox
