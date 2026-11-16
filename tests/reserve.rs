mod common;

use std::process::Command;

use common::{TTS, source};
use tts::engine::region::{MAX_BYTES, RESERVE, Region, SPARE};

#[test]
fn a_region_the_reserved_range_cannot_hold_is_refused() {
    let largest = (MAX_BYTES + SPARE).next_power_of_two();
    let mut regions: Vec<Region> = (0..RESERVE / largest)
        .map(|_| Region::map(MAX_BYTES, SPARE).unwrap())
        .collect();
    assert!(Region::map(1, 0).is_none());
    for region in &mut regions {
        let at = region.bump(1).unwrap();
        region.set(at, 7);
        region.reserve_stack(1).unwrap();
        region.set_slot(0, 9);
        assert_eq!((region.get(at), region.slot(0)), (7, 9));
    }
    drop(regions);
    assert!(Region::map(1, 0).is_some());
}

#[test]
fn run_refuses_to_start_when_the_range_cannot_be_reserved() {
    let program = source(
        "p",
        "export const start = 0;\nexport function handle(state, msg) { return [state, msg]; }",
    );
    let limited = Command::new("sh")
        .args([
            "-c",
            r#"ulimit -v 16777216; exec "$0" run "$1" < /dev/null"#,
            TTS,
        ])
        .arg(program)
        .output()
        .unwrap();
    let said = String::from_utf8_lossy(&limited.stderr);
    assert_eq!(limited.status.code(), Some(2), "{said}");
    assert!(said.contains("reserve"), "{said}");
}
