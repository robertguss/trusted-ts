use std::sync::{Mutex, PoisonError};

use tts_kernel::region::{PIECE, Region, Releases};

static ARENA_TEST: Mutex<()> = Mutex::new(());

#[test]
fn a_block_taken_again_reads_zero_at_both_ends() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    let (cap, words) = (4 << 20, 40_000);
    for paced in [true, false] {
        let mut region = Region::map(cap, 0).unwrap();
        let block = region.pointer(0);
        let heap = region.bump(words).unwrap();
        region.reserve_stack(words).unwrap();
        for word in 0..words {
            region.set(heap + word, u64::MAX);
            region.set_slot(word, u64::MAX);
        }
        let mut releases = Releases::default();
        if paced {
            releases.push(region);
        } else {
            drop(region);
        }
        while !releases.is_empty() {
            releases.step();
        }
        let mut again = Region::map(cap, 0).unwrap();
        assert_eq!(again.pointer(0), block);
        let heap = again.bump(words).unwrap();
        again.reserve_stack(words).unwrap();
        assert!((0..words).all(|word| again.get(heap + word) == 0 && again.slot(word) == 0));
    }
}

#[test]
fn a_wiped_region_reads_zero_at_both_ends_and_keeps_a_heap_that_grows_over_them() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    let words = 4_000;
    let mut region = Region::map(64 << 10, 0).unwrap();
    let heap = region.bump(words).unwrap();
    region.reserve_stack(words).unwrap();
    for word in 0..words {
        region.set(heap + word, u64::MAX);
        region.set_slot(word, u64::MAX);
    }
    assert!(region.wipe());
    assert_eq!(region.heap_bytes(), 0);
    let heap = region.bump(words).unwrap();
    region.reserve_stack(words).unwrap();
    assert!((0..words).all(|word| region.get(heap + word) == 0 && region.slot(word) == 0));
    region.release_stack(0);
    let grown = region.bump(3_000).unwrap();
    for word in 0..3_000 {
        region.set(grown + word, u64::MAX);
    }
    region.cool();
    assert!((0..3_000).all(|word| region.get(grown + word) == u64::MAX));
}

#[test]
fn a_region_with_more_than_a_piece_touched_is_not_wiped() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    let mut region = Region::map(4 << 20, 0).unwrap();
    let heap = region.bump(PIECE / 8 + 1).unwrap();
    region.set(heap, 7);
    assert!(!region.wipe());
    assert_eq!(region.get(heap), 7);
}
