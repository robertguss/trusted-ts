#![forbid(unsafe_code)]

use std::sync::{Mutex, PoisonError};

use tts_kernel::crypto::ct_eq;
use tts_kernel::object::{Part, STR, header, str_words};
use tts_kernel::region::{MAX_BYTES, MAX_OS_PAGE, PIECE, Region, Release, SPARE, page_bytes};
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

static ARENA_TEST: Mutex<()> = Mutex::new(());

#[test]
fn simulated_os_pages_isolate_neighbours_during_drop_and_release() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    assert!(tts_kernel::region::reserved());
    for page in [16_384, MAX_OS_PAGE]
        .into_iter()
        .filter(|&p| p >= page_bytes())
    {
        let mut small: [Option<Region>; 32] = std::array::from_fn(|i| {
            let mut r = Region::map_with_page(4096, 0, page).unwrap();
            assert!((r.pointer(0) as usize).is_multiple_of(page));
            r.bump(1).unwrap();
            r.set(0, i as u64 + 1);
            r.reserve_stack(1).unwrap();
            r.set_slot(0, i as u64 + 1);
            Some(r)
        });
        let base = small[0].as_ref().unwrap().pointer(0) as usize;
        assert!(base.is_multiple_of(MAX_OS_PAGE));
        for (i, r) in small.iter().enumerate() {
            assert_eq!(r.as_ref().unwrap().pointer(0) as usize, base + i * page);
        }
        for i in (0..small.len()).step_by(2) {
            drop(small[i].take());
        }
        for (i, r) in small
            .iter()
            .enumerate()
            .filter_map(|(i, r)| r.as_ref().map(|r| (i, r)))
        {
            assert_eq!((r.get(0), r.slot(0)), (i as u64 + 1, i as u64 + 1));
        }
        let mut again = Region::map_with_page(4096, 0, page).unwrap();
        assert!(again.bump(page / 8 + 1).is_err());
        again.bump(page / 8).unwrap();
        assert!(again.words(0, page / 8).iter().all(|&word| word == 0));

        let cap = 2 * PIECE;
        let mut retired = Region::map_with_page(cap, 0, page).unwrap();
        let mut neighbour = retired.twin().unwrap();
        let block = retired.pointer(0);
        assert_eq!(neighbour.pointer(0) as usize, block as usize + cap);
        retired.bump(PIECE / 8).unwrap();
        retired.set(0, 9);
        retired.reserve_stack(1).unwrap();
        retired.set_slot(0, 9);
        neighbour.bump(1).unwrap();
        neighbour.set(0, 17);
        let mut release = Release::of(retired).unwrap();
        assert_eq!(release.bytes(), PIECE + page);
        assert_eq!(release.step(0), 0);
        assert_eq!(release.step(1), page);
        while release.bytes() > 0 {
            assert_eq!(release.step(page + 1), page);
            assert_eq!(neighbour.get(0), 17);
        }
        drop(release);
        let mut again = Region::map_with_page(cap, 0, page).unwrap();
        assert_eq!(again.pointer(0), block);
        again.bump(cap / 8).unwrap();
        assert!(again.words(0, cap / 8).iter().all(|&word| word == 0));
    }
}

#[test]
fn cool_and_wipe_zero_the_shared_heap_and_stack_page() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    let page = MAX_OS_PAGE;
    let half = page / 16;
    for cool in [false, true] {
        let mut r = Region::map_with_page(page, 0, page).unwrap();
        r.bump(half).unwrap();
        r.reserve_stack(half).unwrap();
        for i in 0..half {
            r.set(i, u64::MAX);
            r.set_slot(i, u64::MAX);
        }
        if cool {
            r.release_stack(0);
            r.cool();
            assert!(r.words(0, half).iter().all(|&word| word == u64::MAX));
        }
        assert!(r.wipe());
        r.bump(page / 8).unwrap();
        assert!(r.words(0, page / 8).iter().all(|&word| word == 0));
    }
}

#[test]
fn region_capacity_clamps_spare_to_the_word_address_limit() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    for spare in [SPARE, usize::MAX] {
        let mut r = Region::map(MAX_BYTES, spare).unwrap();
        assert_eq!(r.bump(MAX_BYTES / 8 + 1), Err(End::Memory));
        assert_eq!(r.bump(1), Ok(0));
    }
}

#[test]
fn utf16_join_rejects_length_overflow_before_charging() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    let units = 1usize << 31;
    let words = str_words(units);
    let mut r = Region::map(words * 8, 0).unwrap();
    let at = r.bump(words).unwrap();
    r.set(at, header(STR, units));
    let text = Value::reference(Tag::Str, at);
    let mut meter = Meter::new(MAX_BYTES, MAX_BYTES);
    let result = r.join(&mut meter, [Part::Held(text), Part::Held(text)]);
    let heap = r.heap_words();
    drop(r);
    assert_eq!(result, Err(End::Memory));
    assert_eq!(meter.used(), 0);
    assert_eq!(heap, words);
}

#[test]
fn ct_eq_checks_the_entire_secret_and_rejects_matching_prefixes() {
    assert!(ct_eq(b"", b""));
    assert!(ct_eq(b"abcd", b"abcd"));
    for candidate in [b"xbcd".as_slice(), b"abcx", b"abc", b"abcde", b""] {
        assert!(!ct_eq(candidate, b"abcd"));
    }
    assert!(!ct_eq(b"abcd", b""));
}

#[test]
fn utf16_copies_preserve_units_and_zero_padding_on_dirty_words() {
    let _arena = ARENA_TEST.lock().unwrap_or_else(PoisonError::into_inner);
    let mut r = Region::map(4096, 0).unwrap();
    let mut meter = Meter::new(4096, 4096);
    let words = page_bytes() / 8;
    r.reserve_stack(words).unwrap();
    for slot in words - 96..words {
        r.set_slot(slot, u64::MAX);
    }
    r.release_stack(0);

    let units = [0xd800, 0, 0xdfff, 0xffff, 0x7fff];
    for len in 0..=units.len() {
        let prefix = &units[..len];
        let text = r.new_string(&mut meter, prefix).unwrap();
        let joined = r
            .join(&mut meter, [Part::Held(text), Part::Units(&units[len..])])
            .unwrap();
        let doubled = r
            .join(&mut meter, [Part::Held(text), Part::Held(text)])
            .unwrap();
        let sliced = r
            .slice_string(&mut meter, joined, len, units.len() - len)
            .unwrap();
        let repeated = [prefix, prefix].concat();
        for (value, expected) in [
            (text, prefix),
            (joined, units.as_slice()),
            (doubled, repeated.as_slice()),
            (sliced, &units[len..]),
        ] {
            assert_eq!(r.units(value), expected);
            let remainder = expected.len() % 4;
            if remainder != 0 {
                let last = r.get(value.index() + str_words(expected.len()) - 1);
                assert_eq!(last >> (16 * remainder), 0);
            }
        }
    }
}
