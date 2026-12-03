use std::collections::BTreeSet;

#[cfg(verus_keep_ghost)]
#[allow(unused_imports)]
use vstd::prelude::*;

use crate::verus_kernel;

#[derive(Default)]
pub struct PageTree(BTreeSet<usize>);

#[cfg(not(verus_keep_ghost))]
impl OrderSet for PageTree {
    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn pop_first(&mut self) -> Option<usize> {
        self.0.pop_first()
    }

    fn insert(&mut self, at: usize) {
        self.0.insert(at);
    }

    fn remove(&mut self, at: usize) -> bool {
        self.0.remove(&at)
    }
}

#[cfg(verus_keep_ghost)]
vstd::prelude::verus! {
#[verifier::external_type_specification]
#[verifier::external_body]
pub struct ExPageTree(PageTree);

impl OrderSet for PageTree {
    uninterp spec fn set_view(&self) -> Set<usize>;

    #[verifier::external_body]
    fn is_empty(&self) -> (b: bool)
        ensures b == self.set_view().is_empty(),
    {
        self.0.is_empty()
    }

    #[verifier::external_body]
    fn pop_first(&mut self) -> (res: Option<usize>)
        ensures
            match res {
                None => old(self).set_view().is_empty() && final(self).set_view() == old(self).set_view(),
                Some(v) => old(self).set_view().contains(v)
                    && (forall|x: usize| old(self).set_view().contains(x) ==> v <= x)
                    && final(self).set_view() == old(self).set_view().remove(v),
            },
    {
        self.0.pop_first()
    }

    #[verifier::external_body]
    fn insert(&mut self, at: usize)
        ensures final(self).set_view() == old(self).set_view().insert(at),
    {
        self.0.insert(at);
    }

    #[verifier::external_body]
    fn remove(&mut self, at: usize) -> (present: bool)
        ensures
            present == old(self).set_view().contains(at),
            final(self).set_view() == old(self).set_view().remove(at),
    {
        self.0.remove(&at)
    }
}
}

#[cfg(not(verus_keep_ghost))]
pub struct Buddy<S = PageTree, const ORDERS: usize = MAX_ORDERS> {
    len: usize,
    free: [S; ORDERS],
}

#[cfg(verus_keep_ghost)]
vstd::prelude::verus! {
pub struct Buddy<S = PageTree, const ORDERS: usize = MAX_ORDERS> {
    pub len: usize,
    pub free: [S; ORDERS],
}
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl<S: Default, const ORDERS: usize> Default for Buddy<S, ORDERS> {
    fn default() -> Self {
        Buddy {
            len: 0,
            free: std::array::from_fn(|_| S::default()),
        }
    }
}

#[cfg_attr(verus_keep_ghost, verifier::external)]
impl Buddy {
    pub fn new(bytes: usize) -> Buddy {
        Self::with_orders(bytes)
    }
}

verus_kernel! {
#[cfg_attr(verus_keep_ghost, verifier::external_body)]
fn empty_levels<S: OrderSet, const ORDERS: usize>() -> (arr: [S; ORDERS])
    ensures
        forall|i: int| 0 <= i < ORDERS ==> (#[trigger] arr@[i]).set_view().is_empty(),
{
    std::array::from_fn(|_| S::default())
}

pub const PAGE: usize = 4096;
pub const MAX_ORDERS: usize = 52;

pub trait OrderSet: Default {
    spec fn set_view(&self) -> Set<usize>;

    fn is_empty(&self) -> (b: bool)
        ensures b == self.set_view().is_empty();

    fn pop_first(&mut self) -> (res: Option<usize>)
        ensures
            match res {
                None => old(self).set_view().is_empty() && final(self).set_view() == old(self).set_view(),
                Some(v) => old(self).set_view().contains(v)
                    && (forall|x: usize| old(self).set_view().contains(x) ==> v <= x)
                    && final(self).set_view() == old(self).set_view().remove(v),
            };

    fn insert(&mut self, at: usize)
        ensures final(self).set_view() == old(self).set_view().insert(at);

    fn remove(&mut self, at: usize) -> (present: bool)
        ensures
            present == old(self).set_view().contains(at),
            final(self).set_view() == old(self).set_view().remove(at);
}

pub open spec fn block_bytes(s: usize) -> int {
    if s < MAX_ORDERS {
        (4096usize << s) as int
    } else {
        0
    }
}

pub open spec fn is_aligned(at: usize, s: usize) -> bool {
    s < MAX_ORDERS && (at & sub(4096usize << s, 1usize)) == 0usize
}

pub open spec fn valid_block(at: usize, s: usize, len: usize) -> bool {
    &&& 0 < len && len <= MAX_ORDERS
    &&& s < len
    &&& is_aligned(at, s)
    &&& (at as int) + block_bytes(s) <= block_bytes((len - 1) as usize)
}

pub open spec fn in_block(addr: int, at: usize, s: usize) -> bool {
    s < MAX_ORDERS && (at as int) <= addr && addr < (at as int) + block_bytes(s)
}

pub open spec fn disjoint_blocks(b1: (usize, usize), b2: (usize, usize)) -> bool {
    (b1.0 as int) + block_bytes(b1.1) <= (b2.0 as int)
        || (b2.0 as int) + block_bytes(b2.1) <= (b1.0 as int)
}

#[verifier::bit_vector]
proof fn lemma_shift_monotone(s1: usize, s2: usize)
    requires
        s1 < s2,
        s2 < 52usize,
    ensures
        (4096usize << s1) > 0usize,
        (4096usize << s1) < (4096usize << s2),
{
}

#[verifier::bit_vector]
proof fn lemma_shift_double(s: usize)
    requires s < 51usize,
    ensures (4096usize << add(s, 1usize)) == add(4096usize << s, 4096usize << s),
{
}

#[verifier::bit_vector]
proof fn lemma_shift_positive(s: usize)
    requires s < 52usize,
    ensures
        (4096usize << s) >= 4096usize,
        (0usize & sub(4096usize << s, 1usize)) == 0usize,
{
}

#[verifier::bit_vector]
proof fn lemma_align_down(at: usize, s_low: usize, s_high: usize)
    requires
        s_low <= s_high,
        s_high < 52usize,
        (at & sub(4096usize << s_high, 1usize)) == 0usize,
    ensures
        (at & sub(4096usize << s_low, 1usize)) == 0usize,
{
}

#[verifier::bit_vector]
proof fn lemma_split_child(at: usize, s: usize, top: usize)
    requires
        s < top,
        top < 52usize,
        (at & sub(4096usize << add(s, 1usize), 1usize)) == 0usize,
        at <= sub(4096usize << top, 4096usize << add(s, 1usize)),
    ensures
        (at & sub(4096usize << s, 1usize)) == 0usize,
        at <= sub(usize::MAX, 4096usize << s),
        (add(at, 4096usize << s) & sub(4096usize << s, 1usize)) == 0usize,
        add(at, 4096usize << s) <= sub(4096usize << top, 4096usize << s),
        (4096usize << add(s, 1usize)) == add(4096usize << s, 4096usize << s),
        (add(at, 4096usize << s) ^ (4096usize << s)) == at,
        (at ^ (4096usize << s)) == add(at, 4096usize << s),
{
}

#[verifier::bit_vector]
proof fn lemma_buddy_sibling(at: usize, s: usize, top: usize)
    requires
        s < top,
        top < 52usize,
        (at & sub(4096usize << s, 1usize)) == 0usize,
        at <= sub(4096usize << top, 4096usize << s),
    ensures
        ({
            let step = 4096usize << s;
            let next_step = 4096usize << add(s, 1usize);
            let sib = at ^ step;
            let parent = at & !step;
            &&& sib != at
            &&& (sib & sub(step, 1usize)) == 0usize
            &&& sib <= sub(4096usize << top, step)
            &&& (parent & sub(next_step, 1usize)) == 0usize
            &&& parent <= sub(4096usize << top, next_step)
            &&& next_step == add(step, step)
            &&& ((parent == at && sib == add(parent, step)) || (parent == sib && at == add(parent, step)))
        }),
{
}

#[verifier::bit_vector]
proof fn lemma_aligned_containment(a: usize, s: usize, b: usize, k: usize, top: usize)
    requires
        s < k,
        k <= top,
        top < 52usize,
        (a & sub(4096usize << s, 1usize)) == 0usize,
        a <= sub(4096usize << top, 4096usize << s),
        (b & sub(4096usize << k, 1usize)) == 0usize,
        b <= sub(4096usize << top, 4096usize << k),
        b <= (a ^ (4096usize << s)),
        (a ^ (4096usize << s)) < add(b, 4096usize << k),
    ensures
        b <= a,
        a < add(b, 4096usize << k),
{
}

#[verifier::bit_vector]
proof fn lemma_same_order_unique(a: usize, b: usize, addr: usize, s: usize, top: usize)
    requires
        s <= top,
        top < 52usize,
        (a & sub(4096usize << s, 1usize)) == 0usize,
        a <= sub(4096usize << top, 4096usize << s),
        (b & sub(4096usize << s, 1usize)) == 0usize,
        b <= sub(4096usize << top, 4096usize << s),
        a <= addr,
        addr < add(a, 4096usize << s),
        b <= addr,
        addr < add(b, 4096usize << s),
    ensures
        a == b,
{
}

proof fn lemma_valid_split(at: usize, s: usize, len: usize)
    requires
        0 < len && len <= MAX_ORDERS,
        s + 1 < len,
        valid_block(at, (s + 1) as usize, len),
    ensures
        valid_block(at, s, len),
        at <= usize::MAX - (PAGE << s),
        valid_block((at + (PAGE << s)) as usize, s, len),
        block_bytes((s + 1) as usize) == block_bytes(s) + block_bytes(s),
        (((at + (PAGE << s)) as usize) ^ (PAGE << s)) == at,
        (at ^ (PAGE << s)) == ((at + (PAGE << s)) as usize),
{
    let top = (len - 1) as usize;
    lemma_shift_monotone(s, top);
    if s + 1 < top {
        lemma_shift_monotone((s + 1) as usize, top);
    }
    lemma_split_child(at, s, top);
    lemma_shift_double(s);
}

proof fn lemma_valid_sibling(at: usize, s: usize, len: usize)
    requires
        0 < len && len <= MAX_ORDERS,
        s + 1 < len,
        valid_block(at, s, len),
    ensures
        ({
            let sib = at ^ (PAGE << s);
            let parent = at & !(PAGE << s);
            &&& sib != at
            &&& valid_block(sib, s, len)
            &&& valid_block(parent, (s + 1) as usize, len)
            &&& block_bytes((s + 1) as usize) == block_bytes(s) + block_bytes(s)
            &&& ((parent == at && sib as int == (parent as int) + block_bytes(s))
                || (parent == sib && at as int == (parent as int) + block_bytes(s)))
        }),
{
    let top = (len - 1) as usize;
    lemma_shift_monotone(s, top);
    lemma_buddy_sibling(at, s, top);
    lemma_shift_double(s);
}

pub open spec fn spec_order_from(bytes: usize, k: usize) -> usize
    decreases MAX_ORDERS - k,
{
    if k + 1 >= MAX_ORDERS || (PAGE << k) >= bytes {
        k
    } else {
        spec_order_from(bytes, (k + 1) as usize)
    }
}

pub open spec fn spec_order(bytes: usize) -> usize {
    spec_order_from(bytes, 0)
}

proof fn lemma_order_covers(bytes: usize, k: usize)
    requires
        k < MAX_ORDERS,
        bytes <= (1usize << 63),
    ensures
        bytes <= (PAGE << spec_order_from(bytes, k)),
    decreases MAX_ORDERS - k,
{
    if k + 1 == MAX_ORDERS {
        assert((4096usize << k) == (1usize << 63)) by (bit_vector)
            requires k == 51,
        {}
    } else if (PAGE << k) < bytes {
        lemma_order_covers(bytes, (k + 1) as usize);
    }
}

pub proof fn lemma_os_page_block_aligned(bytes: usize, shift: usize, at: usize, len: usize)
    requires
        12 <= shift <= 16,
        (1usize << shift) <= bytes <= (1usize << 63),
        valid_block(at, spec_order(bytes), len),
    ensures
        (at & sub(1usize << shift, 1usize)) == 0usize,
        (PAGE << spec_order(bytes)) >= (1usize << shift),
{
    lemma_order_covers(bytes, 0);
    let s = spec_order(bytes);
    assert((at & sub(1usize << shift, 1usize)) == 0usize) by (bit_vector)
        requires
            shift <= 16,
            s < 52,
            (4096usize << s) >= (1usize << shift),
            (at & sub(4096usize << s, 1usize)) == 0usize,
    {}
}

fn order(bytes: usize) -> (k: usize)
    requires
        bytes <= (PAGE << (MAX_ORDERS - 1)),
    ensures
        k == spec_order(bytes),
        k < MAX_ORDERS,
        bytes <= (PAGE << k),
        k > 0 ==> bytes > (PAGE << ((k - 1) as usize)),
{
    let mut k: usize = 0;
    while (PAGE << k) < bytes
        invariant
            k < MAX_ORDERS,
            bytes <= (PAGE << (MAX_ORDERS - 1)),
            spec_order(bytes) == spec_order_from(bytes, k),
            k > 0 ==> bytes > (PAGE << ((k - 1) as usize)),
        decreases (MAX_ORDERS - 1) - k,
    {
        proof {
            if k + 1 == MAX_ORDERS {
                assert((PAGE << (MAX_ORDERS - 1)) >= bytes);
            }
        }
        k += 1;
    }
    k
}

impl<S: OrderSet, const ORDERS: usize> Buddy<S, ORDERS> {
    pub closed spec fn len_spec(&self) -> usize {
        self.len
    }

    pub open spec fn total_bytes(&self) -> int {
        if 0 < self.len_spec() && self.len_spec() <= MAX_ORDERS {
            block_bytes((self.len_spec() - 1) as usize)
        } else {
            0
        }
    }

    pub closed spec fn level_set(&self, s: int) -> Set<usize> {
        self.free@[s].set_view()
    }

    pub open spec fn free_covers(&self, addr: int) -> bool {
        exists|s: usize, a: usize|
            0 <= s < self.len_spec() && (#[trigger] self.level_set(s as int).contains(a)) && in_block(addr, a, s)
    }

    pub open spec fn free_disjoint(&self) -> bool {
        forall|s1: usize, a1: usize, s2: usize, a2: usize|
            0 <= s1 < self.len_spec()
                && 0 <= s2 < self.len_spec()
                && (#[trigger] self.level_set(s1 as int).contains(a1))
                && (#[trigger] self.level_set(s2 as int).contains(a2))
                && (s1 != s2 || a1 != a2)
                ==> disjoint_blocks((a1, s1), (a2, s2))
    }

    pub open spec fn coalesced(&self) -> bool {
        forall|s: usize, a: usize|
            0 <= s && s + 1 < self.len_spec() && (#[trigger] self.level_set(s as int).contains(a))
                ==> !self.level_set(s as int).contains(a ^ (PAGE << s))
    }

    pub open spec fn wf(&self, allocated: Set<(usize, usize)>) -> bool {
        &&& 0 < self.len_spec() && self.len_spec() <= ORDERS && ORDERS <= MAX_ORDERS
        &&& forall|s: int| self.len_spec() <= s < ORDERS ==> (#[trigger] self.level_set(s)).is_empty()
        &&& forall|s: usize, a: usize|
            0 <= s < self.len_spec() && (#[trigger] self.level_set(s as int).contains(a))
                ==> valid_block(a, s, self.len_spec())
        &&& forall|blk: (usize, usize)|
            (#[trigger] allocated.contains(blk)) ==> valid_block(blk.0, blk.1, self.len_spec())
        &&& forall|b1: (usize, usize), b2: (usize, usize)|
            (#[trigger] allocated.contains(b1)) && (#[trigger] allocated.contains(b2)) && b1 != b2
                ==> disjoint_blocks(b1, b2)
        &&& self.free_disjoint()
        &&& forall|s: usize, a: usize, blk: (usize, usize)|
            0 <= s < self.len_spec()
                && (#[trigger] self.level_set(s as int).contains(a))
                && (#[trigger] allocated.contains(blk))
                ==> disjoint_blocks((a, s), blk)
        &&& forall|addr: int|
            #![trigger self.free_covers(addr)]
            0 <= addr < self.total_bytes() ==> (
                self.free_covers(addr)
                || exists|blk: (usize, usize)|
                    (#[trigger] allocated.contains(blk)) && in_block(addr, blk.0, blk.1)
            )
        &&& self.coalesced()
    }

    proof fn lemma_min_nonempty_level(&self, cur: usize, top: usize) -> (min_s: usize)
        requires
            cur <= top,
            exists|s: usize| cur <= s < top && !self.level_set(s as int).is_empty(),
            forall|k: usize| 0 <= k < cur ==> self.level_set(k as int).is_empty(),
        ensures
            min_s < top,
            !self.level_set(min_s as int).is_empty(),
            forall|k: usize| 0 <= k < min_s ==> self.level_set(k as int).is_empty(),
        decreases top - cur,
    {
        if !self.level_set(cur as int).is_empty() {
            cur
        } else {
            assert(cur < top) by {
                if cur == top {
                    let wit = choose|s: usize| cur <= s < top && !self.level_set(s as int).is_empty();
                    assert(false);
                }
            };
            self.lemma_min_nonempty_level((cur + 1) as usize, top)
        }
    }

    proof fn lemma_find_split_slot(at: usize, want: usize, cur: usize, addr: int) -> (hit: usize)
        requires
            want < cur,
            cur < MAX_ORDERS,
            (at as int) + block_bytes(want) <= addr,
            addr < (at as int) + block_bytes(cur),
        ensures
            want <= hit < cur,
            (at as int) + block_bytes(hit) <= addr,
            addr < (at as int) + block_bytes((hit + 1) as usize),
        decreases cur - want,
    {
        let prev = (cur - 1) as usize;
        if addr >= (at as int) + block_bytes(prev) {
            prev
        } else {
            Self::lemma_find_split_slot(at, want, prev, addr)
        }
    }

    pub proof fn lemma_empty_allocated_coalesces_to_top(&self)
        requires
            self.wf(Set::empty()),
        ensures
            self.level_set((self.len_spec() - 1) as int) =~= set![0usize],
            forall|s: usize| 0 <= s && s + 1 < self.len_spec() ==> (#[trigger] self.level_set(s as int)).is_empty(),
    {
        let top = (self.len - 1) as usize;
        lemma_shift_positive(top);
        if exists|s: usize| 0 <= s < top && !self.level_set(s as int).is_empty() {
            let min_s = self.lemma_min_nonempty_level(0, top);
            let a = choose|a: usize| self.level_set(min_s as int).contains(a);
            assert(valid_block(a, min_s, self.len));
            lemma_valid_sibling(a, min_s, self.len);
            let sib = a ^ (PAGE << min_s);
            lemma_shift_positive(min_s);
            assert(0 <= sib as int && (sib as int) < self.total_bytes());
            assert(self.free_covers(sib as int)) by {
                if exists|blk: (usize, usize)| Set::<(usize, usize)>::empty().contains(blk) && in_block(sib as int, blk.0, blk.1) {
                    let blk = choose|blk: (usize, usize)| Set::<(usize, usize)>::empty().contains(blk) && in_block(sib as int, blk.0, blk.1);
                    assert(false);
                }
            };
            let (ks, ka) = choose|ks: usize, ka: usize|
                0 <= ks < self.len && self.level_set(ks as int).contains(ka) && in_block(sib as int, ka, ks);
            assert(ks >= min_s);
            if ks > min_s {
                assert(valid_block(ka, ks, self.len));
                if ks < top {
                    lemma_shift_monotone(ks, top);
                }
                lemma_shift_monotone(min_s, top);
                lemma_aligned_containment(a, min_s, ka, ks, top);
                assert(in_block(a as int, ka, ks));
                assert(in_block(a as int, a, min_s));
                assert(disjoint_blocks((a, min_s), (ka, ks)));
                assert(false);
            }
            assert(ks == min_s);
            assert(valid_block(ka, min_s, self.len));
            lemma_shift_monotone(min_s, top);
            lemma_same_order_unique(ka, sib, sib, min_s, top);
            assert(ka == sib);
            assert(self.level_set(min_s as int).contains(sib));
            assert(!self.level_set(min_s as int).contains(a ^ (PAGE << min_s)));
            assert(false);
        }
        assert(forall|s: usize| 0 <= s && s + 1 < self.len ==> (#[trigger] self.level_set(s as int)).is_empty());
        assert(0 <= 0int && 0int < self.total_bytes());
        assert(self.free_covers(0int)) by {
            if exists|blk: (usize, usize)| Set::<(usize, usize)>::empty().contains(blk) && in_block(0int, blk.0, blk.1) {
                let blk = choose|blk: (usize, usize)| Set::<(usize, usize)>::empty().contains(blk) && in_block(0int, blk.0, blk.1);
                assert(false);
            }
        };
        let (ts, ta) = choose|ts: usize, ta: usize|
            0 <= ts < self.len && self.level_set(ts as int).contains(ta) && in_block(0int, ta, ts);
        if ts < top {
            assert(self.level_set(ts as int).is_empty());
            assert(false);
        }
        assert(ts == top);
        assert(valid_block(ta, top, self.len));
        assert(ta == 0usize);
        assert(forall|x: usize| self.level_set(top as int).contains(x) ==> x == 0usize) by {
            assert forall|x: usize| self.level_set(top as int).contains(x) implies x == 0usize by {
                assert(valid_block(x, top, self.len));
            }
        };
    }

    pub fn with_orders(bytes: usize) -> (b: Self)
        requires
            ORDERS <= MAX_ORDERS,
            bytes <= (PAGE << (MAX_ORDERS - 1)),
            spec_order(bytes) < ORDERS,
        ensures
            b.wf(Set::empty()),
            b.len_spec() == spec_order(bytes) + 1,
    {
        let top = order(bytes);
        assert!(top < ORDERS);
        let mut free: [S; ORDERS] = empty_levels();
        free[top].insert(0);
        let b = Buddy {
            len: top + 1,
            free,
        };
        proof {
            lemma_shift_positive(top);
            assert(valid_block(0usize, top, b.len));
            assert(b.free_disjoint()) by {
                assert forall|s1: usize, a1: usize, s2: usize, a2: usize|
                    0 <= s1 < b.len
                        && 0 <= s2 < b.len
                        && (#[trigger] b.level_set(s1 as int).contains(a1))
                        && (#[trigger] b.level_set(s2 as int).contains(a2))
                        && (s1 != s2 || a1 != a2)
                    implies disjoint_blocks((a1, s1), (a2, s2)) by {
                    assert(s1 == top && a1 == 0usize);
                    assert(s2 == top && a2 == 0usize);
                }
            };
            assert forall|addr: int| 0 <= addr < b.total_bytes() implies (
                b.free_covers(addr)
                || exists|blk: (usize, usize)|
                    (#[trigger] Set::<(usize, usize)>::empty().contains(blk)) && in_block(addr, blk.0, blk.1)
            ) by {
                assert(b.level_set(top as int).contains(0usize));
                assert(in_block(addr, 0usize, top));
            };
            assert(b.coalesced()) by {
                assert forall|s: usize, a: usize|
                    0 <= s && s + 1 < b.len && (#[trigger] b.level_set(s as int).contains(a))
                    implies !b.level_set(s as int).contains(a ^ (PAGE << s)) by {
                    assert(b.level_set(s as int).is_empty());
                }
            };
        }
        b
    }

    pub fn take(&mut self, bytes: usize) -> (res: Option<usize>)
        requires
            bytes <= (PAGE << (MAX_ORDERS - 1)),
            old(self).len_spec() > 0,
            old(self).len_spec() <= ORDERS,
            ORDERS <= MAX_ORDERS,
            forall|s: usize, a: usize|
                0 <= s < old(self).len_spec() && (#[trigger] old(self).level_set(s as int).contains(a))
                    ==> valid_block(a, s, old(self).len_spec()),
        ensures
            final(self).len_spec() == old(self).len_spec(),
            forall|allocated: Set<(usize, usize)>|
                (#[trigger] old(self).wf(allocated)) ==> match res {
                    None => final(self).wf(allocated)
                        && (forall|s: usize|
                            spec_order(bytes) <= s < old(self).len_spec()
                                ==> (#[trigger] old(self).level_set(s as int)).is_empty()),
                    Some(at) => {
                        let want = spec_order(bytes);
                        &&& valid_block(at, want, old(self).len_spec())
                        &&& forall|blk: (usize, usize)|
                            (#[trigger] allocated.contains(blk)) ==> disjoint_blocks((at, want), blk)
                        &&& final(self).wf(allocated.insert((at, want)))
                    }
                },
    {
        let want = order(bytes);
        if want >= self.len {
            return None;
        }
        let mut from: usize = want;
        while from < self.len && self.free[from].is_empty()
            invariant
                want <= from <= self.len,
                self.len == old(self).len_spec(),
                self.len <= ORDERS && ORDERS <= MAX_ORDERS,
                self.free@ == old(self).free@,
                forall|k: usize| want <= k < from ==> (#[trigger] self.level_set(k as int)).is_empty(),
            decreases self.len - from,
        {
            from += 1;
        }
        if from >= self.len {
            return None;
        }
        let at = self.free[from].pop_first()?;
        proof {
            assert(old(self).level_set(from as int).contains(at));
            assert(valid_block(at, from, self.len));
        }
        let mut split_top: usize = from;
        while split_top > want
            invariant
                want <= split_top <= from,
                from < self.len,
                self.len == old(self).len_spec(),
                self.len <= ORDERS && ORDERS <= MAX_ORDERS,
                valid_block(at, split_top, self.len),
                valid_block(at, from, self.len),
                forall|s: int| 0 <= s < ORDERS ==> (
                    if s == from as int {
                        (#[trigger] self.level_set(s)) == old(self).level_set(from as int).remove(at)
                    } else if (split_top as int) <= s && s < (from as int) {
                        (#[trigger] self.level_set(s)) == set![((at as int) + block_bytes(s as usize)) as usize]
                    } else {
                        (#[trigger] self.level_set(s)) == old(self).level_set(s)
                    }
                ),
                forall|k: usize| want <= k < from ==> (#[trigger] old(self).level_set(k as int)).is_empty(),
            decreases split_top - want,
        {
            let ghost prev_split = split_top;
            let ghost pre_levels = Seq::new(ORDERS as nat, |i: int| self.level_set(i));
            split_top -= 1;
            proof {
                assert(valid_block(at, prev_split, self.len));
                lemma_valid_split(at, split_top, self.len);
                assert(valid_block(at, split_top, self.len));
                assert(old(self).level_set(split_top as int).is_empty());
                assert(pre_levels[split_top as int] == old(self).level_set(split_top as int));
            }
            let right_buddy = at + (PAGE << split_top);
            self.free[split_top].insert(right_buddy);
            proof {
                assert(self.level_set(split_top as int) =~= set![right_buddy]);
                assert(right_buddy == ((at as int) + block_bytes(split_top)) as usize);
                assert forall|s: int| 0 <= s < ORDERS implies (
                    if s == from as int {
                        (#[trigger] self.level_set(s)) == old(self).level_set(from as int).remove(at)
                    } else if (split_top as int) <= s && s < (from as int) {
                        (#[trigger] self.level_set(s)) == set![((at as int) + block_bytes(s as usize)) as usize]
                    } else {
                        (#[trigger] self.level_set(s)) == old(self).level_set(s)
                    }
                ) by {
                    if s != split_top as int {
                        assert(self.level_set(s) == pre_levels[s]);
                    }
                };
            }
        }
        proof {
            Self::lemma_take_post(old(self), self, at, want, from);
        }
        Some(at)
    }

    proof fn lemma_take_post(prev: &Self, post: &Self, at: usize, want: usize, from: usize)
        requires
            want <= from < post.len,
            post.len == prev.len,
            post.len <= ORDERS && ORDERS <= MAX_ORDERS,
            prev.level_set(from as int).contains(at),
            valid_block(at, want, post.len),
            valid_block(at, from, post.len),
            forall|k: usize| want <= k < from ==> (#[trigger] prev.level_set(k as int)).is_empty(),
            forall|s: int| 0 <= s < ORDERS ==> (
                if s == from as int {
                    (#[trigger] post.level_set(s)) == prev.level_set(from as int).remove(at)
                } else if (want as int) <= s && s < (from as int) {
                    (#[trigger] post.level_set(s)) == set![((at as int) + block_bytes(s as usize)) as usize]
                } else {
                    (#[trigger] post.level_set(s)) == prev.level_set(s)
                }
            ),
        ensures
            forall|allocated: Set<(usize, usize)>|
                (#[trigger] prev.wf(allocated)) ==> (
                    valid_block(at, want, prev.len_spec())
                    && (forall|blk: (usize, usize)|
                        (#[trigger] allocated.contains(blk)) ==> disjoint_blocks((at, want), blk))
                    && post.wf(allocated.insert((at, want)))
                ),
    {
        assert forall|allocated: Set<(usize, usize)>| (#[trigger] prev.wf(allocated)) implies (
            valid_block(at, want, prev.len_spec())
            && (forall|blk: (usize, usize)|
                (#[trigger] allocated.contains(blk)) ==> disjoint_blocks((at, want), blk))
            && post.wf(allocated.insert((at, want)))
        ) by {
            if want < from {
                lemma_shift_monotone(want, from);
            }
            assert forall|blk: (usize, usize)| (#[trigger] allocated.contains(blk))
                implies disjoint_blocks((at, want), blk) by {
                assert(disjoint_blocks((at, from), blk));
            };
            let next_alloc = allocated.insert((at, want));
            assert forall|s: usize, a: usize|
                0 <= s < post.len && (#[trigger] post.level_set(s as int).contains(a))
                implies valid_block(a, s, post.len) by {
                if want <= s && s < from {
                    assert(a == ((at as int) + block_bytes(s)) as usize);
                    assert(valid_block(at, (s + 1) as usize, post.len)) by {
                        lemma_align_down(at, (s + 1) as usize, from);
                        if s + 1 < from {
                            lemma_shift_monotone((s + 1) as usize, from);
                        }
                    };
                    lemma_valid_split(at, s, post.len);
                } else {
                    assert(prev.level_set(s as int).contains(a));
                }
            };
            assert(post.free_disjoint()) by {
                assert forall|s1: usize, a1: usize, s2: usize, a2: usize|
                    0 <= s1 < post.len
                        && 0 <= s2 < post.len
                        && (#[trigger] post.level_set(s1 as int).contains(a1))
                        && (#[trigger] post.level_set(s2 as int).contains(a2))
                        && (s1 != s2 || a1 != a2)
                    implies disjoint_blocks((a1, s1), (a2, s2)) by {
                    let in_split1 = want <= s1 && s1 < from;
                    let in_split2 = want <= s2 && s2 < from;
                    if in_split1 && in_split2 {
                        assert(a1 == ((at as int) + block_bytes(s1)) as usize);
                        assert(a2 == ((at as int) + block_bytes(s2)) as usize);
                        if s1 < s2 {
                            lemma_align_down(at, (s1 + 1) as usize, from);
                            if s1 + 1 < from {
                                lemma_shift_monotone((s1 + 1) as usize, from);
                            }
                            lemma_valid_split(at, s1, post.len);
                            lemma_align_down(at, (s2 + 1) as usize, from);
                            if s2 + 1 < from {
                                lemma_shift_monotone((s2 + 1) as usize, from);
                            }
                            lemma_valid_split(at, s2, post.len);
                            if s1 + 1 < s2 {
                                lemma_shift_monotone((s1 + 1) as usize, s2);
                            }
                        } else {
                            assert(s2 < s1);
                            lemma_align_down(at, (s2 + 1) as usize, from);
                            if s2 + 1 < from {
                                lemma_shift_monotone((s2 + 1) as usize, from);
                            }
                            lemma_valid_split(at, s2, post.len);
                            lemma_align_down(at, (s1 + 1) as usize, from);
                            if s1 + 1 < from {
                                lemma_shift_monotone((s1 + 1) as usize, from);
                            }
                            lemma_valid_split(at, s1, post.len);
                            if s2 + 1 < s1 {
                                lemma_shift_monotone((s2 + 1) as usize, s1);
                            }
                        }
                    } else if in_split1 {
                        assert(a1 == ((at as int) + block_bytes(s1)) as usize);
                        assert(prev.level_set(s2 as int).contains(a2));
                        assert(s2 != from || a2 != at);
                        assert(disjoint_blocks((at, from), (a2, s2)));
                        lemma_align_down(at, (s1 + 1) as usize, from);
                        if s1 + 1 < from {
                            lemma_shift_monotone((s1 + 1) as usize, from);
                        }
                        lemma_valid_split(at, s1, post.len);
                    } else if in_split2 {
                        assert(a2 == ((at as int) + block_bytes(s2)) as usize);
                        assert(prev.level_set(s1 as int).contains(a1));
                        assert(s1 != from || a1 != at);
                        assert(disjoint_blocks((a1, s1), (at, from)));
                        lemma_align_down(at, (s2 + 1) as usize, from);
                        if s2 + 1 < from {
                            lemma_shift_monotone((s2 + 1) as usize, from);
                        }
                        lemma_valid_split(at, s2, post.len);
                    } else {
                        assert(prev.level_set(s1 as int).contains(a1));
                        assert(prev.level_set(s2 as int).contains(a2));
                    }
                }
            };
            assert forall|s: usize, a: usize, blk: (usize, usize)|
                0 <= s < post.len
                    && (#[trigger] post.level_set(s as int).contains(a))
                    && (#[trigger] next_alloc.contains(blk))
                implies disjoint_blocks((a, s), blk) by {
                if blk == (at, want) {
                    if want <= s && s < from {
                        assert(a == ((at as int) + block_bytes(s)) as usize);
                        lemma_align_down(at, (s + 1) as usize, from);
                        if s + 1 < from {
                            lemma_shift_monotone((s + 1) as usize, from);
                        }
                        lemma_valid_split(at, s, post.len);
                        if want < s {
                            lemma_shift_monotone(want, s);
                        }
                    } else {
                        assert(prev.level_set(s as int).contains(a));
                        assert(s != from || a != at);
                        assert(disjoint_blocks((a, s), (at, from)));
                        if want < from {
                            lemma_shift_monotone(want, from);
                        }
                    }
                } else {
                    assert(allocated.contains(blk));
                    if want <= s && s < from {
                        assert(a == ((at as int) + block_bytes(s)) as usize);
                        assert(disjoint_blocks((at, from), blk));
                        lemma_align_down(at, (s + 1) as usize, from);
                        if s + 1 < from {
                            lemma_shift_monotone((s + 1) as usize, from);
                        }
                        lemma_valid_split(at, s, post.len);
                    } else {
                        assert(prev.level_set(s as int).contains(a));
                    }
                }
            };
            assert forall|addr: int|
                #![trigger post.free_covers(addr)]
                0 <= addr < post.total_bytes() implies (
                    post.free_covers(addr)
                    || exists|blk: (usize, usize)|
                        (#[trigger] next_alloc.contains(blk)) && in_block(addr, blk.0, blk.1)
                ) by {
                if in_block(addr, at, from) {
                    if addr < (at as int) + block_bytes(want) {
                        assert(next_alloc.contains((at, want)));
                        assert(in_block(addr, at, want));
                    } else {
                        let hit = Self::lemma_find_split_slot(at, want, from, addr);
                        lemma_align_down(at, (hit + 1) as usize, from);
                        if hit + 1 < from {
                            lemma_shift_monotone((hit + 1) as usize, from);
                        }
                        lemma_valid_split(at, hit, post.len);
                        let rb = ((at as int) + block_bytes(hit)) as usize;
                        assert(post.level_set(hit as int).contains(rb));
                        assert(in_block(addr, rb, hit));
                    }
                } else {
                    assert(0 <= addr < prev.total_bytes());
                    if prev.free_covers(addr) {
                        let (os, oa) = choose|os: usize, oa: usize|
                            0 <= os < post.len && prev.level_set(os as int).contains(oa) && in_block(addr, oa, os);
                        assert(os != from || oa != at);
                        assert(post.level_set(os as int).contains(oa));
                    } else {
                        let blk = choose|blk: (usize, usize)| allocated.contains(blk) && in_block(addr, blk.0, blk.1);
                        assert(next_alloc.contains(blk));
                    }
                }
            };
            assert(post.coalesced()) by {
                assert forall|s: usize, a: usize|
                    0 <= s && s + 1 < post.len && (#[trigger] post.level_set(s as int).contains(a))
                    implies !post.level_set(s as int).contains(a ^ (PAGE << s)) by {
                    if want <= s && s < from {
                        lemma_align_down(at, (s + 1) as usize, from);
                        if s + 1 < from {
                            lemma_shift_monotone((s + 1) as usize, from);
                        }
                        lemma_valid_split(at, s, post.len);
                        let rb = ((at as int) + block_bytes(s)) as usize;
                        assert(a == rb);
                        lemma_valid_sibling(rb, s, post.len);
                    } else {
                        assert(prev.level_set(s as int).contains(a));
                        if post.level_set(s as int).contains(a ^ (PAGE << s)) {
                            assert(prev.level_set(s as int).contains(a ^ (PAGE << s)));
                        }
                    }
                }
            };
        };
    }

    spec fn give_inv(&self, rem: Set<(usize, usize)>, at: usize, size: usize) -> bool {
        &&& forall|s: int| self.len_spec() <= s < ORDERS ==> (#[trigger] self.level_set(s)).is_empty()
        &&& forall|s: usize, a: usize|
            0 <= s < self.len_spec() && (#[trigger] self.level_set(s as int).contains(a))
                ==> valid_block(a, s, self.len_spec()) && disjoint_blocks((a, s), (at, size))
        &&& forall|blk: (usize, usize)|
            (#[trigger] rem.contains(blk)) ==> valid_block(blk.0, blk.1, self.len_spec()) && disjoint_blocks(blk, (at, size))
        &&& forall|b1: (usize, usize), b2: (usize, usize)|
            (#[trigger] rem.contains(b1)) && (#[trigger] rem.contains(b2)) && b1 != b2
                ==> disjoint_blocks(b1, b2)
        &&& self.free_disjoint()
        &&& forall|s: usize, a: usize, blk: (usize, usize)|
            0 <= s < self.len_spec()
                && (#[trigger] self.level_set(s as int).contains(a))
                && (#[trigger] rem.contains(blk))
                ==> disjoint_blocks((a, s), blk)
        &&& forall|addr: int|
            #![trigger self.free_covers(addr)]
            0 <= addr < self.total_bytes() && !in_block(addr, at, size) ==> (
                self.free_covers(addr)
                || exists|blk: (usize, usize)|
                    (#[trigger] rem.contains(blk)) && in_block(addr, blk.0, blk.1)
            )
        &&& self.coalesced()
    }

    pub fn give(&mut self, mut at: usize, bytes: usize)
        requires
            bytes <= (PAGE << (MAX_ORDERS - 1)),
            old(self).len_spec() > 0,
            old(self).len_spec() <= ORDERS,
            ORDERS <= MAX_ORDERS,
            valid_block(at, spec_order(bytes), old(self).len_spec()),
        ensures
            final(self).len_spec() == old(self).len_spec(),
            forall|allocated: Set<(usize, usize)>|
                (#[trigger] old(self).wf(allocated))
                    && allocated.contains((at, spec_order(bytes)))
                    ==> final(self).wf(allocated.remove((at, spec_order(bytes)))),
    {
        let ghost orig_at = at;
        let mut size = order(bytes);
        proof {
            assert(size == spec_order(bytes));
            assert forall|allocated: Set<(usize, usize)>|
                (#[trigger] old(self).wf(allocated)) && allocated.contains((orig_at, spec_order(bytes)))
                implies self.give_inv(allocated.remove((orig_at, spec_order(bytes))), at, size) by {
                let rem = allocated.remove((orig_at, spec_order(bytes)));
                assert forall|s: usize, a: usize|
                    0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a))
                    implies valid_block(a, s, self.len) && disjoint_blocks((a, s), (at, size)) by {
                    assert(old(self).level_set(s as int).contains(a));
                    assert(allocated.contains((at, size)));
                };
                assert forall|blk: (usize, usize)| (#[trigger] rem.contains(blk))
                    implies valid_block(blk.0, blk.1, self.len) && disjoint_blocks(blk, (at, size)) by {
                    assert(allocated.contains(blk));
                    assert(blk != (at, size));
                };
                assert forall|addr: int|
                    #![trigger self.free_covers(addr)]
                    0 <= addr < self.total_bytes() && !in_block(addr, at, size) implies (
                        self.free_covers(addr)
                        || exists|blk: (usize, usize)|
                            (#[trigger] rem.contains(blk)) && in_block(addr, blk.0, blk.1)
                    ) by {
                    if !old(self).free_covers(addr) {
                        let blk = choose|blk: (usize, usize)| allocated.contains(blk) && in_block(addr, blk.0, blk.1);
                        assert(blk != (at, size));
                        assert(rem.contains(blk));
                    } else {
                        let (os, oa) = choose|os: usize, oa: usize|
                            0 <= os < self.len && old(self).level_set(os as int).contains(oa) && in_block(addr, oa, os);
                        assert(self.level_set(os as int).contains(oa));
                    }
                };
            };
        }
        let mut coalescing = true;
        while coalescing && size + 1 < self.len
            invariant
                spec_order(bytes) <= size < self.len,
                self.len == old(self).len_spec(),
                self.len <= ORDERS && ORDERS <= MAX_ORDERS,
                valid_block(at, size, self.len),
                !coalescing ==> size + 1 < self.len && !self.level_set(size as int).contains(at ^ (PAGE << size)),
                forall|allocated: Set<(usize, usize)>|
                    (#[trigger] old(self).wf(allocated)) && allocated.contains((orig_at, spec_order(bytes)))
                        ==> self.give_inv(allocated.remove((orig_at, spec_order(bytes))), at, size),
            decreases (if coalescing { 1int } else { 0int }) + (self.len - size),
        {
            let prev_at = at;
            let prev_size = size;
            proof {
                lemma_valid_sibling(prev_at, prev_size, self.len);
            }
            let sib = prev_at ^ (PAGE << prev_size);
            let ghost pre_self = *self;
            if !self.free[size].remove(sib) {
                coalescing = false;
                proof {
                    assert(!pre_self.level_set(size as int).contains(sib));
                    assert(self.level_set(size as int) =~= pre_self.level_set(size as int));
                    assert(!self.level_set(size as int).contains(sib));
                    assert forall|allocated: Set<(usize, usize)>|
                        (#[trigger] old(self).wf(allocated)) && allocated.contains((orig_at, spec_order(bytes)))
                        implies self.give_inv(allocated.remove((orig_at, spec_order(bytes))), at, size) by {
                        let rem = allocated.remove((orig_at, spec_order(bytes)));
                        assert(pre_self.give_inv(rem, at, size));
                        assert forall|s: int| self.len <= s < ORDERS implies (#[trigger] self.level_set(s)).is_empty() by {
                            assert(pre_self.level_set(s).is_empty());
                        };
                        assert forall|s: usize, a: usize|
                            0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a))
                            implies valid_block(a, s, self.len) && disjoint_blocks((a, s), (at, size)) by {
                            assert(pre_self.level_set(s as int).contains(a));
                        };
                        assert(self.free_disjoint()) by {
                            assert forall|s1: usize, a1: usize, s2: usize, a2: usize|
                                0 <= s1 < self.len && 0 <= s2 < self.len
                                    && (#[trigger] self.level_set(s1 as int).contains(a1))
                                    && (#[trigger] self.level_set(s2 as int).contains(a2))
                                    && (s1 != s2 || a1 != a2)
                                implies disjoint_blocks((a1, s1), (a2, s2)) by {
                                assert(pre_self.level_set(s1 as int).contains(a1));
                                assert(pre_self.level_set(s2 as int).contains(a2));
                            }
                        };
                        assert forall|s: usize, a: usize, blk: (usize, usize)|
                            0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a)) && (#[trigger] rem.contains(blk))
                            implies disjoint_blocks((a, s), blk) by {
                            assert(pre_self.level_set(s as int).contains(a));
                        };
                        assert forall|addr: int|
                            #![trigger self.free_covers(addr)]
                            0 <= addr < self.total_bytes() && !in_block(addr, at, size) implies (
                                self.free_covers(addr)
                                || exists|blk: (usize, usize)|
                                    (#[trigger] rem.contains(blk)) && in_block(addr, blk.0, blk.1)
                            ) by {
                            if pre_self.free_covers(addr) {
                                let (os, oa) = choose|os: usize, oa: usize|
                                    0 <= os < self.len && pre_self.level_set(os as int).contains(oa) && in_block(addr, oa, os);
                                assert(self.level_set(os as int).contains(oa));
                            }
                        };
                        assert(self.coalesced()) by {
                            assert forall|s: usize, a: usize|
                                0 <= s && s + 1 < self.len && (#[trigger] self.level_set(s as int).contains(a))
                                implies !self.level_set(s as int).contains(a ^ (PAGE << s)) by {
                                assert(pre_self.level_set(s as int).contains(a));
                                if self.level_set(s as int).contains(a ^ (PAGE << s)) {
                                    assert(pre_self.level_set(s as int).contains(a ^ (PAGE << s)));
                                }
                            }
                        };
                    };
                }
            } else {
                at &= !(PAGE << size);
                size += 1;
                proof {
                    lemma_valid_sibling(prev_at, prev_size, self.len);
                    lemma_shift_positive(prev_size);
                    lemma_shift_double(prev_size);
                    assert forall|allocated: Set<(usize, usize)>|
                        (#[trigger] old(self).wf(allocated)) && allocated.contains((orig_at, spec_order(bytes)))
                        implies self.give_inv(allocated.remove((orig_at, spec_order(bytes))), at, size) by {
                        let rem = allocated.remove((orig_at, spec_order(bytes)));
                        assert(pre_self.give_inv(rem, prev_at, prev_size));
                        assert(pre_self.level_set(prev_size as int).contains(sib));
                        assert forall|s: int| self.len <= s < ORDERS implies (#[trigger] self.level_set(s)).is_empty() by {
                            assert(pre_self.level_set(s).is_empty());
                        };
                        assert forall|s: usize, a: usize|
                            0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a))
                            implies valid_block(a, s, self.len) && disjoint_blocks((a, s), (at, size)) by {
                            lemma_shift_positive(s);
                            assert(pre_self.level_set(s as int).contains(a));
                            assert(s != prev_size || a != sib);
                            assert(disjoint_blocks((a, s), (prev_at, prev_size)));
                            assert(disjoint_blocks((a, s), (sib, prev_size)));
                        };
                        assert forall|blk: (usize, usize)| (#[trigger] rem.contains(blk))
                            implies valid_block(blk.0, blk.1, self.len) && disjoint_blocks(blk, (at, size)) by {
                            lemma_shift_positive(blk.1);
                            assert(disjoint_blocks(blk, (prev_at, prev_size)));
                            assert(disjoint_blocks(blk, (sib, prev_size)));
                        };
                        assert(self.free_disjoint()) by {
                            assert forall|s1: usize, a1: usize, s2: usize, a2: usize|
                                0 <= s1 < self.len && 0 <= s2 < self.len
                                    && (#[trigger] self.level_set(s1 as int).contains(a1))
                                    && (#[trigger] self.level_set(s2 as int).contains(a2))
                                    && (s1 != s2 || a1 != a2)
                                implies disjoint_blocks((a1, s1), (a2, s2)) by {
                                assert(pre_self.level_set(s1 as int).contains(a1));
                                assert(pre_self.level_set(s2 as int).contains(a2));
                            }
                        };
                        assert forall|s: usize, a: usize, blk: (usize, usize)|
                            0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a)) && (#[trigger] rem.contains(blk))
                            implies disjoint_blocks((a, s), blk) by {
                            assert(pre_self.level_set(s as int).contains(a));
                        };
                        assert forall|addr: int|
                            #![trigger self.free_covers(addr)]
                            0 <= addr < self.total_bytes() && !in_block(addr, at, size) implies (
                                self.free_covers(addr)
                                || exists|blk: (usize, usize)|
                                    (#[trigger] rem.contains(blk)) && in_block(addr, blk.0, blk.1)
                            ) by {
                            assert(!in_block(addr, prev_at, prev_size));
                            assert(!in_block(addr, sib, prev_size));
                            if pre_self.free_covers(addr) {
                                let (os, oa) = choose|os: usize, oa: usize|
                                    0 <= os < self.len && pre_self.level_set(os as int).contains(oa) && in_block(addr, oa, os);
                                assert(os != prev_size || oa != sib);
                                assert(self.level_set(os as int).contains(oa));
                            }
                        };
                        assert(self.coalesced()) by {
                            assert forall|s: usize, a: usize|
                                0 <= s && s + 1 < self.len && (#[trigger] self.level_set(s as int).contains(a))
                                implies !self.level_set(s as int).contains(a ^ (PAGE << s)) by {
                                assert(pre_self.level_set(s as int).contains(a));
                                if self.level_set(s as int).contains(a ^ (PAGE << s)) {
                                    assert(pre_self.level_set(s as int).contains(a ^ (PAGE << s)));
                                }
                            }
                        };
                    };
                }
            }
        }
        let ghost before_insert = *self;
        self.free[size].insert(at);
        proof {
            lemma_shift_positive(size);
            if size + 1 < self.len {
                lemma_valid_sibling(at, size, self.len);
                assert(!before_insert.level_set(size as int).contains(at ^ (PAGE << size)));
            }
            assert forall|allocated: Set<(usize, usize)>|
                (#[trigger] old(self).wf(allocated)) && allocated.contains((orig_at, spec_order(bytes)))
                implies self.wf(allocated.remove((orig_at, spec_order(bytes)))) by {
                let rem = allocated.remove((orig_at, spec_order(bytes)));
                assert(before_insert.give_inv(rem, at, size));
                assert forall|s: int| self.len <= s < ORDERS implies (#[trigger] self.level_set(s)).is_empty() by {
                    assert(before_insert.level_set(s).is_empty());
                };
                assert forall|s: usize, a: usize|
                    0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a))
                    implies valid_block(a, s, self.len) by {
                    if s != size || a != at {
                        assert(before_insert.level_set(s as int).contains(a));
                    }
                };
                assert(self.free_disjoint()) by {
                    assert forall|s1: usize, a1: usize, s2: usize, a2: usize|
                        0 <= s1 < self.len && 0 <= s2 < self.len
                            && (#[trigger] self.level_set(s1 as int).contains(a1))
                            && (#[trigger] self.level_set(s2 as int).contains(a2))
                            && (s1 != s2 || a1 != a2)
                        implies disjoint_blocks((a1, s1), (a2, s2)) by {
                        if s1 == size && a1 == at {
                            assert(before_insert.level_set(s2 as int).contains(a2));
                        } else if s2 == size && a2 == at {
                            assert(before_insert.level_set(s1 as int).contains(a1));
                        } else {
                            assert(before_insert.level_set(s1 as int).contains(a1));
                            assert(before_insert.level_set(s2 as int).contains(a2));
                        }
                    }
                };
                assert forall|s: usize, a: usize, blk: (usize, usize)|
                    0 <= s < self.len && (#[trigger] self.level_set(s as int).contains(a)) && (#[trigger] rem.contains(blk))
                    implies disjoint_blocks((a, s), blk) by {
                    if s != size || a != at {
                        assert(before_insert.level_set(s as int).contains(a));
                    }
                };
                assert forall|addr: int|
                    #![trigger self.free_covers(addr)]
                    0 <= addr < self.total_bytes() implies (
                    self.free_covers(addr)
                    || exists|blk: (usize, usize)|
                        (#[trigger] rem.contains(blk)) && in_block(addr, blk.0, blk.1)
                ) by {
                    if in_block(addr, at, size) {
                        assert(self.level_set(size as int).contains(at));
                    } else if before_insert.free_covers(addr) {
                        let (os, oa) = choose|os: usize, oa: usize|
                            0 <= os < self.len && before_insert.level_set(os as int).contains(oa) && in_block(addr, oa, os);
                        assert(self.level_set(os as int).contains(oa));
                    }
                };
                assert(self.coalesced()) by {
                    assert forall|s: usize, a: usize|
                        0 <= s && s + 1 < self.len && (#[trigger] self.level_set(s as int).contains(a))
                        implies !self.level_set(s as int).contains(a ^ (PAGE << s)) by {
                        if s == size {
                            lemma_valid_sibling(at, size, self.len);
                            let sib = at ^ (PAGE << size);
                            if a == at {
                                assert(!before_insert.level_set(size as int).contains(sib));
                            } else {
                                assert(before_insert.level_set(size as int).contains(a));
                                if a ^ (PAGE << size) == at {
                                    lemma_valid_sibling(a, size, self.len);
                                    assert((a ^ (4096usize << size) ^ (4096usize << size)) == a) by (bit_vector);
                                    assert(a == sib);
                                    assert(false);
                                } else {
                                    assert(!before_insert.level_set(size as int).contains(a ^ (PAGE << size)));
                                }
                            }
                        } else {
                            assert(before_insert.level_set(s as int).contains(a));
                            if self.level_set(s as int).contains(a ^ (PAGE << s)) {
                                assert(before_insert.level_set(s as int).contains(a ^ (PAGE << s)));
                            }
                        }
                    }
                };
            };
        }
    }
}
}

#[cfg(kani)]
mod proofs {
    use super::{Buddy, OrderSet, PAGE, order};

    #[derive(Clone, Copy, Default)]
    struct PageBits(u64);

    impl OrderSet for PageBits {
        fn is_empty(&self) -> bool {
            self.0 == 0
        }
        fn pop_first(&mut self) -> Option<usize> {
            (self.0 != 0).then(|| {
                let bit = self.0.trailing_zeros() as usize;
                self.0 &= self.0 - 1;
                bit * PAGE
            })
        }
        fn insert(&mut self, at: usize) {
            assert!(at / PAGE < 64);
            self.0 |= 1u64 << (at / PAGE);
        }
        fn remove(&mut self, at: usize) -> bool {
            assert!(at / PAGE < 64);
            let m = 1u64 << (at / PAGE);
            let had = (self.0 & m) != 0;
            self.0 &= !m;
            had
        }
    }

    #[kani::proof]
    fn page_bits_refines_ordered_set() {
        let (p1, p2): (usize, usize) = (kani::any(), kani::any());
        kani::assume(p1 < 64 && p2 < 64 && p1 != p2);
        let (a1, a2) = (p1 * PAGE, p2 * PAGE);
        let mut set = PageBits::default();
        assert!(set.is_empty());
        set.insert(a1);
        set.insert(a2);
        let (low, high) = (a1.min(a2), a1.max(a2));
        assert!(!set.is_empty() && set.pop_first() == Some(low));
        assert!(
            !set.remove(low) && set.remove(high) && set.is_empty() && set.pop_first().is_none()
        );
    }

    #[kani::proof]
    #[kani::unwind(6)]
    fn bounded_buddy_never_overlaps_and_coalesces() {
        let total = 16 * PAGE;
        let (s1, s2, rev): (usize, usize, bool) = (kani::any(), kani::any(), kani::any());
        kani::assume((1..=8 * PAGE).contains(&s1) && (1..=8 * PAGE).contains(&s2));
        let mut buddy: Buddy<PageBits, 5> = Buddy::with_orders(total);
        let (a1, a2) = (buddy.take(s1).expect("fits"), buddy.take(s2).expect("fits"));
        let (b1, b2) = (PAGE << order(s1), PAGE << order(s2));
        assert!(a1 % b1 == 0 && a2 % b2 == 0 && a1 + b1 <= total && a2 + b2 <= total);
        assert!(a1 + b1 <= a2 || a2 + b2 <= a1);
        if rev {
            buddy.give(a2, s2);
            buddy.give(a1, s1);
        } else {
            buddy.give(a1, s1);
            buddy.give(a2, s2);
        }
        assert_eq!(buddy.take(total), Some(0));
    }
}
