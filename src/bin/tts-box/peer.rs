use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, OwnedFd};

const CHUNK: usize = 65536;

pub fn unblock(fd: &OwnedFd) {
    // SAFETY: `fd` is a live `OwnedFd`; `F_GETFL` and `F_SETFL` take scalar flag arguments.
    unsafe {
        let flags = libc::fcntl(fd.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK);
    }
}

pub fn read(fd: &OwnedFd, chunk: &mut [u8]) -> Option<usize> {
    // SAFETY: `fd` is a live `OwnedFd` and `chunk` is a valid mutable byte slice for `chunk.len()` bytes.
    let count = unsafe { libc::read(fd.as_raw_fd(), chunk.as_mut_ptr().cast(), chunk.len()) };
    match usize::try_from(count) {
        Ok(0) => None,
        Ok(count) => Some(count),
        Err(_) => match Error::last_os_error().kind() {
            ErrorKind::WouldBlock | ErrorKind::Interrupted => Some(0),
            _ => None,
        },
    }
}

pub fn empty_poll_fd() -> libc::pollfd {
    libc::pollfd {
        fd: -1,
        events: 0,
        revents: 0,
    }
}

pub fn poll_fd_opt(fd: Option<&OwnedFd>, events: i16) -> libc::pollfd {
    match fd {
        Some(fd) => libc::pollfd {
            fd: fd.as_raw_fd(),
            events,
            revents: 0,
        },
        None => empty_poll_fd(),
    }
}

pub struct Lines {
    fd: OwnedFd,
    chunk: Vec<u8>,
    data: Vec<u8>,
    skipping: bool,
    limit: usize,
}

impl Lines {
    pub fn new(fd: OwnedFd, limit: usize) -> Lines {
        Lines {
            fd,
            chunk: vec![0; CHUNK],
            data: Vec::new(),
            skipping: false,
            limit,
        }
    }

    pub fn unblock(&self) {
        unblock(&self.fd);
    }

    pub fn poll_fd(&self, events: i16) -> libc::pollfd {
        poll_fd_opt(Some(&self.fd), events)
    }

    pub fn pull(&mut self) -> (Vec<Option<Vec<u8>>>, bool) {
        let count = read(&self.fd, &mut self.chunk);
        let mut searched = self.data.len();
        self.data
            .extend_from_slice(&self.chunk[..count.unwrap_or(0)]);
        let mut lines = Vec::new();
        let mut start = 0;
        while let Some(found) = self.data[searched..].iter().position(|&byte| byte == b'\n') {
            let end = searched + found;
            if self.skipping {
                self.skipping = false;
            } else if end - start > self.limit {
                lines.push(None);
            } else {
                lines.push(Some(self.data[start..end].to_vec()));
            }
            start = end + 1;
            searched = start;
        }
        self.data.drain(..start);
        if !self.skipping && self.data.len() > self.limit {
            self.skipping = true;
            lines.push(None);
        }
        if self.skipping {
            self.data.clear();
        }
        (lines, count.is_some())
    }
}

pub struct Writer {
    fd: OwnedFd,
    queue: Vec<u8>,
    sent: usize,
}

impl Writer {
    pub fn new(fd: OwnedFd) -> Writer {
        Writer {
            fd,
            queue: Vec::new(),
            sent: 0,
        }
    }

    pub fn unblock(&self) {
        unblock(&self.fd);
    }

    pub fn poll_fd_if_pending(&self) -> libc::pollfd {
        if self.pending() > 0 {
            poll_fd_opt(Some(&self.fd), libc::POLLOUT)
        } else {
            empty_poll_fd()
        }
    }

    pub fn push(&mut self, line: &str) {
        self.queue.extend_from_slice(line.as_bytes());
        self.queue.push(b'\n');
    }

    pub fn pending(&self) -> usize {
        self.queue.len() - self.sent
    }

    pub fn flush(&mut self) -> bool {
        while self.sent < self.queue.len() {
            let rest = &self.queue[self.sent..];
            // SAFETY: `self.fd` is a live `OwnedFd` and `rest` is a valid byte slice for `rest.len()` bytes.
            let count =
                unsafe { libc::write(self.fd.as_raw_fd(), rest.as_ptr().cast(), rest.len()) };
            match usize::try_from(count) {
                Ok(count) => self.sent += count,
                Err(_) => match Error::last_os_error().kind() {
                    ErrorKind::WouldBlock => {
                        self.queue.drain(..self.sent);
                        self.sent = 0;
                        return true;
                    }
                    ErrorKind::Interrupted => {}
                    _ => return false,
                },
            }
        }
        self.queue.clear();
        self.sent = 0;
        true
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::FromRawFd;

    use super::*;

    #[test]
    fn a_writer_holds_only_what_it_has_not_sent() {
        let mut ends = [0; 2];
        // SAFETY: `ends` is a valid 2-element `c_int` array; on `0` return both fds are newly owned.
        let (reader, writer) = unsafe {
            assert_eq!(libc::pipe(ends.as_mut_ptr()), 0);
            (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1]))
        };
        unblock(&reader);
        unblock(&writer);
        let mut writer = Writer::new(writer);
        let line = "x".repeat(1000);
        let mut taken = vec![0; line.len() + 1];
        for round in 0..20000 {
            writer.push(&line);
            if round >= 200 {
                assert_eq!(read(&reader, &mut taken), Some(taken.len()));
            }
            assert!(writer.flush());
        }
        assert!(writer.pending() > 100_000);
        assert!(writer.queue.len() < 400_000, "{}", writer.queue.len());
    }
}
