//! Per-origin outbound HTTP/1.1 keep-alive connection pool with SIGHUP generation flush (`contract/boxes.md` §5, §6.5, §6.7).

use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct KeepAliveSpec {
    pub(crate) max_idle: usize,
    pub(crate) idle_timeout: Duration,
}

pub(crate) enum PooledStream {
    Plain(TcpStream),
    Tls(Box<rustls::StreamOwned<rustls::ClientConnection, TcpStream>>),
}

impl PooledStream {
    pub(crate) fn set_timeouts(&self, wait: Duration) {
        let tcp = match self {
            Self::Plain(tcp) => tcp,
            Self::Tls(tls) => tls.get_ref(),
        };
        let _ = tcp.set_read_timeout(Some(wait));
        let _ = tcp.set_write_timeout(Some(wait));
    }
}

impl Read for PooledStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.read(buf),
            Self::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for PooledStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(tcp) => tcp.write(buf),
            Self::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(tcp) => tcp.flush(),
            Self::Tls(tls) => tls.flush(),
        }
    }
}

struct IdleConn {
    stream: PooledStream,
    last_used: Instant,
}

#[derive(Default)]
struct PoolState {
    generation: u64,
    queues: HashMap<usize, VecDeque<IdleConn>>,
}

#[derive(Default)]
pub(crate) struct HttpPool(Mutex<PoolState>);

impl HttpPool {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn generation(&self) -> u64 {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .generation
    }

    pub(crate) fn take(
        &self,
        origin: usize,
        spec: KeepAliveSpec,
        now: Instant,
    ) -> (u64, Option<PooledStream>) {
        let mut evicted = Vec::new();
        let out = {
            let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            let generation = guard.generation;
            let popped = guard.queues.get_mut(&origin).and_then(|queue| {
                while let Some(front) = queue.front() {
                    if now.saturating_duration_since(front.last_used) >= spec.idle_timeout {
                        if let Some(old) = queue.pop_front() {
                            evicted.push(old);
                        }
                    } else {
                        break;
                    }
                }
                while let Some(cand) = queue.pop_back() {
                    if now.saturating_duration_since(cand.last_used) < spec.idle_timeout {
                        return Some(cand.stream);
                    }
                    evicted.push(cand);
                }
                None
            });
            (generation, popped)
        };
        drop(evicted);
        out
    }

    pub(crate) fn put(
        &self,
        origin: usize,
        start_gen: u64,
        spec: KeepAliveSpec,
        stream: PooledStream,
        now: Instant,
    ) {
        let mut evicted = Vec::new();
        let mut rejected: Option<PooledStream> = None;
        {
            let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.generation != start_gen || spec.max_idle == 0 {
                rejected = Some(stream);
            } else {
                let queue = guard.queues.entry(origin).or_default();
                while let Some(front) = queue.front() {
                    if now.saturating_duration_since(front.last_used) >= spec.idle_timeout {
                        if let Some(old) = queue.pop_front() {
                            evicted.push(old);
                        }
                    } else {
                        break;
                    }
                }
                while queue.len() >= spec.max_idle {
                    if let Some(old) = queue.pop_front() {
                        evicted.push(old);
                    }
                }
                queue.push_back(IdleConn {
                    stream,
                    last_used: now,
                });
            }
        }
        drop(rejected);
        drop(evicted);
    }

    pub(crate) fn clear_all(&self) {
        let drained = {
            let mut guard = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            guard.generation = guard.generation.wrapping_add(1);
            std::mem::take(&mut guard.queues)
        };
        drop(drained);
    }
}

#[cfg(test)]
mod tests {
    use std::net::{TcpListener, TcpStream};
    use std::time::{Duration, Instant};

    use super::{HttpPool, KeepAliveSpec, PooledStream};

    fn dummy_stream(listener: &TcpListener) -> PooledStream {
        let addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(addr).unwrap();
        let _accepted = listener.accept().unwrap();
        PooledStream::Plain(client)
    }

    #[test]
    fn pool_enforces_max_idle_expiry_and_generation_flush() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let pool = HttpPool::new();
        let spec = KeepAliveSpec {
            max_idle: 2,
            idle_timeout: Duration::from_secs(5),
        };
        let t0 = Instant::now();

        assert_eq!(pool.generation(), 0);
        pool.put(0, 0, spec, dummy_stream(&listener), t0);
        pool.put(
            0,
            0,
            spec,
            dummy_stream(&listener),
            t0 + Duration::from_secs(1),
        );
        pool.put(
            0,
            0,
            spec,
            dummy_stream(&listener),
            t0 + Duration::from_secs(2),
        );

        let (g1, s1) = pool.take(0, spec, t0 + Duration::from_secs(3));
        assert_eq!(g1, 0);
        assert!(s1.is_some());
        let (_, s2) = pool.take(0, spec, t0 + Duration::from_secs(3));
        assert!(s2.is_some());
        let (_, s3) = pool.take(0, spec, t0 + Duration::from_secs(3));
        assert!(s3.is_none(), "third stream should have been capped at 2");

        // Expired past idle_timeout
        pool.put(0, 0, spec, s1.unwrap(), t0);
        let (_, expired) = pool.take(0, spec, t0 + Duration::from_secs(5));
        assert!(expired.is_none(), "idle connection past timeout evicted");

        // Generation flush drops idle sockets and rejects pre-flush in-flight returns
        let pre_gen = pool.generation();
        pool.put(0, pre_gen, spec, s2.unwrap(), t0);
        pool.clear_all();
        assert_eq!(pool.generation(), 1);
        let (_, after_flush) = pool.take(0, spec, t0);
        assert!(after_flush.is_none());

        pool.put(0, pre_gen, spec, dummy_stream(&listener), t0);
        let (_, stale_return) = pool.take(0, spec, t0);
        assert!(
            stale_return.is_none(),
            "in-flight socket from old generation must not enter pool"
        );
    }
}
