use tts::engine::region::{Region, Releases};

#[test]
fn a_block_taken_again_reads_zero_at_both_ends() {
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
