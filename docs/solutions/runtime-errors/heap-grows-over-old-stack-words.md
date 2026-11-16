---
title: The heap can grow over words the stack used, and they are not zero
date: 2026-11-16
category: runtime-errors
module: src/engine
problem_type: runtime_error
component: memory_region
symptoms:
  - A push onto a fresh empty array changes or destroys other values
  - A process ends with unsupported, or the program crashes, after a deep recursion has returned
root_cause: uninitialised_memory
resolution_type: code_fix
severity: critical
tags: [memory-region, bump-allocator, uninitialised-memory, regression-test]
---

# The heap can grow over words the stack used, and they are not zero

## Problem

Each process has one mapped region. The heap bumps up from the bottom and the value stack grows down from the top. A return gives its frame's bytes back to the meter, so the heap may later grow into words the stack used earlier. `write_array` in `src/engine/object.rs` wrote an empty array's header and left its second word unset. That word holds the buffer's index and its room. Made over old stack words, a fresh `[]` read a stale index and room, and `push` wrote through them.

## Symptoms

- State that a handler never touched came back changed.
- A process ended with `unsupported` after reading a value that a push had overwritten.
- In one reproduction the program crashed with a segmentation fault.
- Nothing went wrong until a recursion had gone deep and returned, and the heap had then grown far enough.

## What Didn't Work

- The first regression test recursed deep, returned, and made 2,000 empty arrays. It passed without the fix, because the heap had not reached the old stack words. The heap must grow past the region's size less the deepest stack bytes. The region is the cap plus the uncharged stack room its program can reach (`Program::spare`), which is zero for the test's program.
- Checking the value just pushed proves nothing. A stale index reads back whatever was written through it. The test has to check values made earlier, and that each array still holds its own item.

## Solution

Every allocation sets every word it will later read. `write_array` now always sets the second word:

```rust
pub fn write_array(to: &mut [u64], at: usize, len: usize) {
    to[0] = header(ARR, len);
    to[1] = 0;
    if len > 0 {
        to[1] = pair(at + 2, len);
        to[2] = header(BUF, len);
    }
}
```

The region also keeps the live stack depth apart from the deepest depth. `Machine::release` lowers the live depth, so the debug assertion `heap + stack <= words` in `Region::bump` stays true when the heap grows where the stack once was. The deepest depth is kept only so that `Releases::push` knows which pages were touched.

## Why This Works

Anonymous mapped memory is zero only the first time a word is used. A block taken again from the reserved range is zero for the same reason: `madvise(MADV_DONTNEED)` drops every page a region touched before its block is given back, and the test in `tests/reuse.rs` holds that. In a region shared by a heap and a stack, a word can be used twice in one run of a handler: first as a stack slot, then as heap. The other allocation sites already set what they read. `Op::Object` and `Op::Array` fill every slot, `push` reads only items below the length, and `put` sets a new chunk's two leading words. The empty array was the one site that relied on zero.

## Prevention

- When a heap layout gains a word that is read before it is written, set it in the function that makes the value. Do not rely on the memory being zero.
- The test `an_empty_array_made_over_old_stack_words_starts_empty` in `tests/region.rs` holds this case. It runs with `--depth=2000000 --cap=13631488`, recurses 420,000 calls deep, fills the heap past the old stack words, and then checks every fresh array and an earlier row.
- A test for a new layout needs the same three steps: dirty the top of the region with a deep recursion, fill the heap until it reaches those words, and check values made before the suspect allocation.

## Related Issues

- None.
