use std::io::{Error, ErrorKind};
use std::os::fd::{AsRawFd, OwnedFd};

const CHUNK: usize = 65536;

pub fn unblock(fd: &OwnedFd) {
    let flags = unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_GETFL) };
    unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) };
}

pub fn read(fd: &OwnedFd, chunk: &mut [u8]) -> Option<usize> {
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

pub struct Lines {
    pub fd: OwnedFd,
    data: Vec<u8>,
    skipping: bool,
    limit: usize,
}

impl Lines {
    pub fn new(fd: OwnedFd, limit: usize) -> Lines {
        Lines {
            fd,
            data: Vec::new(),
            skipping: false,
            limit,
        }
    }

    pub fn pull(&mut self) -> (Vec<Option<Vec<u8>>>, bool) {
        let held = self.data.len();
        self.data.resize(held + CHUNK, 0);
        let count = read(&self.fd, &mut self.data[held..]);
        self.data.truncate(held + count.unwrap_or(0));
        let mut lines = Vec::new();
        let mut start = 0;
        while let Some(length) = self.data[start..].iter().position(|&byte| byte == b'\n') {
            if self.skipping {
                self.skipping = false;
            } else if length > self.limit {
                lines.push(None);
            } else {
                lines.push(Some(self.data[start..start + length].to_vec()));
            }
            start += length + 1;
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
    pub fd: OwnedFd,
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
            let count =
                unsafe { libc::write(self.fd.as_raw_fd(), rest.as_ptr().cast(), rest.len()) };
            match usize::try_from(count) {
                Ok(count) => self.sent += count,
                Err(_) => match Error::last_os_error().kind() {
                    ErrorKind::WouldBlock => return true,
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
