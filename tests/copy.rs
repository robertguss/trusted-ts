mod common;

use common::{Lab, show};
use tts::engine::copy::{Copier, forward};
use tts::engine::region::Region;
use tts::engine::value::Value;

const SHAPES: &str = r#"
export const start = 0;
export function handle(state, msg: number) {
  if (msg === 0) {
    const shared = { n: 1, text: "kept", list: [1, "two", [3]] };
    const ring = { name: "ring", next: null, also: shared };
    ring.next = ring;
    ring.extra = 5;
    return { a: shared, b: shared, ring, items: [shared, ring, 1.5, true, null, undefined, "s", [], {}] };
  }
  let chain = null;
  let i = 0;
  while (i < msg) {
    chain = { value: i, next: chain };
    i = i + 1;
  }
  return chain;
}
"#;

fn copied(lab: &mut Lab, value: Value, fuel_per_turn: i64) -> (Region, Value) {
    let mut fresh = Region::map(1 << 28, 0).unwrap();
    let (old, meter) = (&mut lab.machine.region, &mut lab.machine.meter);
    let root = forward(old, &mut fresh, meter, &mut 0, value).unwrap();
    let mut copier = Copier::default();
    while !copier
        .scan(old, &mut fresh, meter, &mut fuel_per_turn.clone())
        .unwrap()
    {}
    (fresh, root)
}

#[test]
fn a_copy_keeps_shared_references_and_cycles() {
    let mut lab = Lab::new(SHAPES, 1 << 28);
    let value = lab.run(0.0).unwrap();
    let before = show(&lab.machine.region, &lab.names, value, 4);
    let mut key = |name: &str| lab.names.intern_str(name);
    let (a, b, ring, next, also) = (key("a"), key("b"), key("ring"), key("next"), key("also"));
    let (fresh, root) = copied(&mut lab, value, i64::MAX);
    assert_eq!(show(&fresh, &lab.names, root, 4), before);
    let field = |object: Value, key: u32| fresh.field(object, key, &mut 0);
    assert_eq!(field(root, a), field(root, b));
    assert_eq!(field(field(root, ring), next), field(root, ring));
    assert_eq!(field(field(root, ring), also), field(root, a));
    assert!(fresh.heap_bytes() < lab.machine.region.heap_bytes());
}

#[test]
fn a_copy_paused_by_fuel_gives_the_same_value() {
    let mut whole = Lab::new(SHAPES, 1 << 28);
    let value = whole.run(0.0).unwrap();
    let (fresh, root) = copied(&mut whole, value, i64::MAX);
    let mut paused = Lab::new(SHAPES, 1 << 28);
    let value = paused.run(0.0).unwrap();
    let (stepped, stepped_root) = copied(&mut paused, value, 1);
    assert_eq!(
        show(&stepped, &paused.names, stepped_root, 6),
        show(&fresh, &whole.names, root, 6)
    );
    assert_eq!(stepped.heap_bytes(), fresh.heap_bytes());
}

#[test]
fn a_chain_of_a_million_links_is_copied() {
    let mut lab = Lab::new(SHAPES, 1 << 28);
    let chain = lab.run(1000000.0).unwrap();
    let (fresh, mut link) = copied(&mut lab, chain, 1000);
    let next = lab.names.intern_str("next");
    let mut links = 0;
    while link != Value::NULL {
        link = fresh.field(link, next, &mut 0);
        links += 1;
    }
    assert_eq!(links, 1000000);
    assert_eq!(fresh.heap_bytes(), 1000000 * 48);
}
