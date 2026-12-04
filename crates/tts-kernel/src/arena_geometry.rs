#[cfg(verus_keep_ghost)]
use vstd::prelude::*;

verus_kernel! {
pub const PAGE: usize = 4096;
pub const MAX_ORDERS: usize = 52;
}

#[cfg(verus_keep_ghost)]
verus! {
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
pub(super) proof fn lemma_shift_monotone(s1: usize, s2: usize)
    requires
        s1 < s2,
        s2 < 52usize,
    ensures
        (4096usize << s1) > 0usize,
        (4096usize << s1) < (4096usize << s2),
{
}

#[verifier::bit_vector]
pub(super) proof fn lemma_shift_double(s: usize)
    requires s < 51usize,
    ensures (4096usize << add(s, 1usize)) == add(4096usize << s, 4096usize << s),
{
}

#[verifier::bit_vector]
pub(super) proof fn lemma_shift_positive(s: usize)
    requires s < 52usize,
    ensures
        (4096usize << s) >= 4096usize,
        (0usize & sub(4096usize << s, 1usize)) == 0usize,
{
}

#[verifier::bit_vector]
pub(super) proof fn lemma_align_down(at: usize, s_low: usize, s_high: usize)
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
pub(super) proof fn lemma_aligned_containment(a: usize, s: usize, b: usize, k: usize, top: usize)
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
pub(super) proof fn lemma_same_order_unique(a: usize, b: usize, addr: usize, s: usize, top: usize)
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

pub(super) proof fn lemma_valid_split(at: usize, s: usize, len: usize)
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

pub(super) proof fn lemma_valid_sibling(at: usize, s: usize, len: usize)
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
}
