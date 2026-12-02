//! Per-listener and bounded per-IP monotonic token-bucket rate limiter (`contract/boxes.md` §5, §6.7).

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::Instant;

use super::cidr::normalize_ip;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RateLimitKey {
    Global,
    Ip { max_keys: usize },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RateLimitSpec {
    pub(crate) requests_per_second: u64,
    pub(crate) burst: u64,
    pub(crate) key: RateLimitKey,
}

#[derive(Clone, Copy, Debug)]
struct Bucket {
    tokens: f64,
    last_refill: Instant,
}

impl Bucket {
    fn new(burst: f64, now: Instant) -> Self {
        Self {
            tokens: burst,
            last_refill: now,
        }
    }

    fn take(&mut self, rate: f64, burst: f64, now: Instant) -> Result<(), u64> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * rate).min(burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            return Ok(());
        }
        let secs = ((1.0 - self.tokens).max(0.0) / rate).ceil();
        Err(if secs.is_finite() && secs >= 1.0 {
            (secs as u64).max(1)
        } else {
            1
        })
    }
}

struct LruSlot {
    ip: IpAddr,
    bucket: Bucket,
    prev: Option<usize>,
    next: Option<usize>,
}

enum LimiterState {
    Global(Bucket),
    PerIp {
        map: HashMap<IpAddr, usize>,
        slots: Vec<LruSlot>,
        head: Option<usize>,
        tail: Option<usize>,
        max_keys: usize,
    },
}

fn touch_mru(
    slots: &mut [LruSlot],
    head: &mut Option<usize>,
    tail: &mut Option<usize>,
    idx: usize,
) {
    if *head == Some(idx) {
        return;
    }
    let (prev, next) = (slots[idx].prev, slots[idx].next);
    if let Some(p) = prev {
        slots[p].next = next;
    }
    if let Some(n) = next {
        slots[n].prev = prev;
    } else {
        *tail = prev;
    }
    slots[idx].prev = None;
    slots[idx].next = *head;
    if let Some(h) = *head {
        slots[h].prev = Some(idx);
    }
    *head = Some(idx);
    if tail.is_none() {
        *tail = Some(idx);
    }
}

pub(crate) struct RateLimiter {
    rate: f64,
    burst: f64,
    state: LimiterState,
}

impl RateLimiter {
    pub(crate) fn new(spec: RateLimitSpec, now: Instant) -> Self {
        let burst = spec.burst as f64;
        let state = match spec.key {
            RateLimitKey::Global => LimiterState::Global(Bucket::new(burst, now)),
            RateLimitKey::Ip { max_keys } => LimiterState::PerIp {
                map: HashMap::new(),
                slots: Vec::with_capacity(max_keys.min(4096)),
                head: None,
                tail: None,
                max_keys,
            },
        };
        Self {
            rate: spec.requests_per_second as f64,
            burst,
            state,
        }
    }

    pub(crate) fn check_and_take(&mut self, peer_ip: IpAddr, now: Instant) -> Result<(), u64> {
        match &mut self.state {
            LimiterState::Global(b) => b.take(self.rate, self.burst, now),
            LimiterState::PerIp {
                map,
                slots,
                head,
                tail,
                max_keys,
            } => {
                if *max_keys == 0 {
                    return Ok(());
                }
                let ip = normalize_ip(peer_ip);
                if let Some(&idx) = map.get(&ip) {
                    let res = slots[idx].bucket.take(self.rate, self.burst, now);
                    touch_mru(slots, head, tail, idx);
                    return res;
                }
                let mut bucket = Bucket::new(self.burst, now);
                let res = bucket.take(self.rate, self.burst, now);
                if slots.len() < *max_keys {
                    let idx = slots.len();
                    slots.push(LruSlot {
                        ip,
                        bucket,
                        prev: None,
                        next: *head,
                    });
                    if let Some(h) = *head {
                        slots[h].prev = Some(idx);
                    }
                    *head = Some(idx);
                    if tail.is_none() {
                        *tail = Some(idx);
                    }
                    map.insert(ip, idx);
                } else if let Some(lru) = *tail {
                    let evicted_ip = slots[lru].ip;
                    map.remove(&evicted_ip);
                    slots[lru].ip = ip;
                    slots[lru].bucket = bucket;
                    map.insert(ip, lru);
                    touch_mru(slots, head, tail, lru);
                }
                res
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::{Duration, Instant};

    use super::{RateLimitKey, RateLimitSpec, RateLimiter};

    #[test]
    fn token_bucket_enforces_burst_refills_and_caps_at_burst() {
        let t0 = Instant::now();
        let ip: IpAddr = "127.0.0.1".parse().unwrap();
        let mut limiter = RateLimiter::new(
            RateLimitSpec {
                requests_per_second: 2,
                burst: 3,
                key: RateLimitKey::Global,
            },
            t0,
        );
        assert_eq!(limiter.check_and_take(ip, t0), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t0), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t0), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t0), Err(1));

        let t1 = t0 + Duration::from_millis(400);
        assert_eq!(limiter.check_and_take(ip, t1), Err(1));

        let t2 = t1 + Duration::from_millis(150);
        assert_eq!(limiter.check_and_take(ip, t2), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t2), Err(1));

        let t3 = t2 + Duration::from_secs(10);
        assert_eq!(limiter.check_and_take(ip, t3), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t3), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t3), Ok(()));
        assert_eq!(limiter.check_and_take(ip, t3), Err(1));
    }

    #[test]
    fn per_ip_rate_limiter_isolates_buckets_normalizes_v4_mapped_and_evicts_oldest_idle() {
        let t0 = Instant::now();
        let mut limiter = RateLimiter::new(
            RateLimitSpec {
                requests_per_second: 1,
                burst: 2,
                key: RateLimitKey::Ip { max_keys: 16 },
            },
            t0,
        );

        // IPv4 and IPv4-mapped IPv6 share the same bucket, while a distinct IP gets its own burst.
        let ip1 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let ip1_mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(limiter.check_and_take(ip1, t0), Ok(()));
        assert_eq!(limiter.check_and_take(ip1_mapped, t0), Ok(()));
        assert_eq!(limiter.check_and_take(ip1, t0), Err(1));

        // Fill remaining 15 slots (`10.0.0.2` ..= `10.0.0.16`) at increasing timestamps.
        for host in 2..=16u8 {
            let ip = IpAddr::V4(Ipv4Addr::new(10, 0, 0, host));
            let ti = t0 + Duration::from_millis(u64::from(host));
            assert_eq!(limiter.check_and_take(ip, ti), Ok(()));
            assert_eq!(limiter.check_and_take(ip, ti), Ok(()));
        }

        // Refresh `10.0.0.1` at t0 + 20ms (still rate-limited, < 1s elapsed) so `10.0.0.2` is oldest-idle!
        let t_touch = t0 + Duration::from_millis(20);
        assert_eq!(limiter.check_and_take(ip1, t_touch), Err(1));

        // Inserting a 17th distinct IP (`10.0.0.17`) evicts `10.0.0.2` (oldest-idle at t0 + 2ms), NOT `10.0.0.1`!
        let ip17 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 17));
        let t_evict = t0 + Duration::from_millis(25);
        assert_eq!(limiter.check_and_take(ip17, t_evict), Ok(()));

        // `10.0.0.1` remains depleted, whereas evicted `10.0.0.2` gets a fresh bucket on re-arrival!
        assert_eq!(limiter.check_and_take(ip1, t_evict), Err(1));
        let ip2 = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
        assert_eq!(limiter.check_and_take(ip2, t_evict), Ok(()));
    }
}
