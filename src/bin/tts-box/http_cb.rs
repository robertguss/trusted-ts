//! Per-origin outbound HTTP circuit breaker state machine (`contract/boxes.md` §5, §6.5, §7.3).

use std::time::{Duration, Instant};

use super::http::HttpResult;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CircuitBreakerSpec {
    pub(crate) failure_threshold: u32,
    pub(crate) reset_timeout: Duration,
    pub(crate) half_open_max_calls: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CircuitTransition {
    Opened,
    Closed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Closed { consecutive_failures: u32 },
    Open { opened_at: Instant },
    HalfOpen { in_flight: u32 },
}

#[derive(Debug)]
pub(crate) struct CircuitBreaker {
    spec: CircuitBreakerSpec,
    state: State,
}

impl CircuitBreaker {
    pub(crate) fn new(spec: CircuitBreakerSpec) -> Self {
        Self {
            spec,
            state: State::Closed {
                consecutive_failures: 0,
            },
        }
    }

    pub(crate) fn is_open(&self) -> bool {
        matches!(self.state, State::Open { .. })
    }

    pub(crate) fn allow(&mut self, now: Instant) -> bool {
        match self.state {
            State::Closed { .. } => true,
            State::Open { opened_at } => {
                if now.saturating_duration_since(opened_at) >= self.spec.reset_timeout {
                    self.state = State::HalfOpen { in_flight: 1 };
                    true
                } else {
                    false
                }
            }
            State::HalfOpen { in_flight } => {
                if in_flight < self.spec.half_open_max_calls {
                    self.state = State::HalfOpen {
                        in_flight: in_flight + 1,
                    };
                    true
                } else {
                    false
                }
            }
        }
    }

    pub(crate) fn on_result(
        &mut self,
        result: &HttpResult,
        now: Instant,
    ) -> Option<CircuitTransition> {
        match result {
            HttpResult::Err("network_error" | "timeout") => self.on_failure(now),
            HttpResult::Ok { status, .. } if (500..=599).contains(status) => self.on_failure(now),
            HttpResult::Ok { .. } => self.on_success(),
            HttpResult::Err(_) => self.on_neutral(),
        }
    }

    pub(crate) fn on_failure(&mut self, now: Instant) -> Option<CircuitTransition> {
        match self.state {
            State::Closed {
                consecutive_failures,
            } => {
                let next = consecutive_failures + 1;
                if next >= self.spec.failure_threshold {
                    self.state = State::Open { opened_at: now };
                    Some(CircuitTransition::Opened)
                } else {
                    self.state = State::Closed {
                        consecutive_failures: next,
                    };
                    None
                }
            }
            State::HalfOpen { .. } => {
                self.state = State::Open { opened_at: now };
                Some(CircuitTransition::Opened)
            }
            State::Open { .. } => None,
        }
    }

    fn on_success(&mut self) -> Option<CircuitTransition> {
        match self.state {
            State::Closed { .. } => {
                self.state = State::Closed {
                    consecutive_failures: 0,
                };
                None
            }
            State::HalfOpen { .. } => {
                self.state = State::Closed {
                    consecutive_failures: 0,
                };
                Some(CircuitTransition::Closed)
            }
            State::Open { .. } => None,
        }
    }

    fn on_neutral(&mut self) -> Option<CircuitTransition> {
        if let State::HalfOpen { in_flight } = self.state {
            self.state = State::HalfOpen {
                in_flight: in_flight.saturating_sub(1),
            };
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{CircuitBreaker, CircuitBreakerSpec, CircuitTransition};
    use crate::http::HttpResult;

    fn ok_status(status: u16) -> HttpResult {
        HttpResult::Ok {
            status,
            headers: Vec::new(),
            body: String::new(),
        }
    }

    #[test]
    fn circuit_breaker_transitions_closed_open_half_open_and_handles_max_probes() {
        let t0 = Instant::now();
        let mut cb = CircuitBreaker::new(CircuitBreakerSpec {
            failure_threshold: 2,
            reset_timeout: Duration::from_millis(250),
            half_open_max_calls: 2,
        });
        assert!(!cb.is_open());

        // 1st failure followed by 404 resets consecutive failure count to 0.
        assert!(cb.allow(t0));
        assert_eq!(cb.on_result(&ok_status(503), t0), None);
        assert!(cb.allow(t0));
        assert_eq!(cb.on_result(&ok_status(404), t0), None);

        // Now 2 consecutive failures (`network_error` + `500`) trip Closed -> Open.
        assert!(cb.allow(t0));
        assert_eq!(cb.on_result(&HttpResult::Err("network_error"), t0), None);
        assert!(cb.allow(t0));
        assert_eq!(
            cb.on_result(&ok_status(500), t0),
            Some(CircuitTransition::Opened)
        );
        assert!(cb.is_open());

        // Fast-fail while Open before reset_timeout.
        assert!(!cb.allow(t0 + Duration::from_millis(100)));
        assert!(!cb.allow(t0 + Duration::from_millis(249)));

        // At reset_timeout, transitions to HalfOpen and admits at most 2 concurrent probes.
        let t1 = t0 + Duration::from_millis(250);
        assert!(cb.allow(t1));
        assert!(!cb.is_open());
        assert!(cb.allow(t1));
        assert!(!cb.allow(t1));

        // Non-outage local error releases HalfOpen slot without opening or closing.
        assert_eq!(cb.on_result(&HttpResult::Err("blocked_address"), t1), None);
        assert!(cb.allow(t1));

        // Probe failure (`timeout`) immediately re-opens for a fresh reset_timeout!
        let t2 = t1 + Duration::from_millis(10);
        assert_eq!(
            cb.on_result(&HttpResult::Err("timeout"), t2),
            Some(CircuitTransition::Opened)
        );
        assert!(cb.is_open());
        assert!(!cb.allow(t2 + Duration::from_millis(200)));

        // After second reset_timeout, successful 200 probe closes circuit.
        let t3 = t2 + Duration::from_millis(250);
        assert!(cb.allow(t3));
        assert_eq!(
            cb.on_result(&ok_status(200), t3),
            Some(CircuitTransition::Closed)
        );
        assert!(!cb.is_open());
        assert!(cb.allow(t3));
    }
}
