//! Per-listener monotonic token-bucket rate limiter (`contract/boxes.md` §5, §6.7).

use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RateLimitSpec {
    pub(crate) requests_per_second: u64,
    pub(crate) burst: u64,
}

pub(crate) struct RateLimiter {
    rate: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,
}

impl RateLimiter {
    pub(crate) fn new(spec: RateLimitSpec, now: Instant) -> Self {
        let burst = spec.burst as f64;
        Self {
            rate: spec.requests_per_second as f64,
            burst,
            tokens: burst,
            last_refill: now,
        }
    }

    pub(crate) fn check_and_take(&mut self, now: Instant) -> Result<(), u64> {
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.last_refill = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            Ok(())
        } else {
            let deficit = (1.0 - self.tokens).max(0.0);
            let secs = (deficit / self.rate).ceil();
            let retry_after = if secs.is_finite() && secs >= 1.0 {
                (secs as u64).max(1)
            } else {
                1
            };
            Err(retry_after)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{RateLimitSpec, RateLimiter};

    #[test]
    fn token_bucket_enforces_burst_refills_and_caps_at_burst() {
        let t0 = Instant::now();
        let mut limiter = RateLimiter::new(
            RateLimitSpec {
                requests_per_second: 2,
                burst: 3,
            },
            t0,
        );
        assert_eq!(limiter.check_and_take(t0), Ok(()));
        assert_eq!(limiter.check_and_take(t0), Ok(()));
        assert_eq!(limiter.check_and_take(t0), Ok(()));
        assert_eq!(limiter.check_and_take(t0), Err(1));

        // After 400ms at 2 req/s, 0.8 tokens < 1.0 -> still rate limited with Retry-After >= 1.
        let t1 = t0 + Duration::from_millis(400);
        assert_eq!(limiter.check_and_take(t1), Err(1));

        // After another 150ms (550ms total -> 1.1 tokens), 1 request succeeds and next fails.
        let t2 = t1 + Duration::from_millis(150);
        assert_eq!(limiter.check_and_take(t2), Ok(()));
        assert_eq!(limiter.check_and_take(t2), Err(1));

        // Idle for 10 seconds caps tokens back at `burst` (3), never exceeding it.
        let t3 = t2 + Duration::from_secs(10);
        assert_eq!(limiter.check_and_take(t3), Ok(()));
        assert_eq!(limiter.check_and_take(t3), Ok(()));
        assert_eq!(limiter.check_and_take(t3), Ok(()));
        assert_eq!(limiter.check_and_take(t3), Err(1));
    }
}
