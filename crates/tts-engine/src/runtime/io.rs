use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::mem::ManuallyDrop;
use std::os::fd::FromRawFd;
use std::process::exit;

fn standard(fd: i32) -> ManuallyDrop<File> {
    // SAFETY: Callers pass process-lifetime standard descriptors (`0` or `1`), and `ManuallyDrop`
    // prevents closing stdin/stdout if `Input` or `Output` is dropped.
    ManuallyDrop::new(unsafe { File::from_raw_fd(fd) })
}

pub enum Output {
    Stdout(ManuallyDrop<File>),
    Buffered(Vec<Vec<u8>>),
}

impl Default for Output {
    fn default() -> Output {
        Output::Stdout(standard(1))
    }
}

impl Output {
    pub fn buffered() -> Output {
        Output::Buffered(Vec::new())
    }

    pub fn extend(&mut self, lines: impl IntoIterator<Item = Vec<u8>>) {
        match self {
            Output::Stdout(file) => {
                for mut line in lines {
                    line.push(b'\n');
                    if file.write_all(&line).is_err() {
                        exit(1);
                    }
                }
            }
            Output::Buffered(buf) => {
                buf.extend(lines);
            }
        }
    }

    pub fn take_buffered(&mut self) -> Vec<Vec<u8>> {
        match self {
            Output::Stdout(_) => Vec::new(),
            Output::Buffered(buf) => std::mem::take(buf),
        }
    }
}

pub enum Line<'a> {
    Request(&'a [u8]),
    TooLong,
}

pub struct Input {
    file: ManuallyDrop<File>,
    data: Vec<u8>,
    start: usize,
    end: usize,
    skipping: bool,
    line: usize,
    chunk: usize,
}

impl Input {
    pub fn new(line: usize, chunk: usize) -> Input {
        let chunk = chunk.max(1);
        Input {
            file: standard(0),
            data: vec![0; line + 1 + chunk],
            start: 0,
            end: 0,
            skipping: false,
            line,
            chunk,
        }
    }

    fn newline(&self) -> Option<usize> {
        self.data[self.start..self.end]
            .iter()
            .position(|&byte| byte == b'\n')
    }

    pub fn fill(&mut self, block: bool) {
        if self.newline().is_some() {
            return;
        }
        let mut ready = libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `ready` is a valid single-element `pollfd` on the stack for the duration of `poll`.
        if !block && unsafe { libc::poll(&mut ready, 1, 0) } <= 0 {
            return;
        }
        if self.skipping || self.end - self.start > self.line {
            (self.skipping, self.start, self.end) = (true, 0, 0);
        }
        self.data.copy_within(self.start..self.end, 0);
        (self.start, self.end) = (0, self.end - self.start);
        match self
            .file
            .read(&mut self.data[self.end..self.end + self.chunk])
        {
            Ok(0) => exit(0),
            Ok(bytes) => self.end += bytes,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(_) => exit(1),
        }
    }

    pub fn next(&mut self) -> Option<Line<'_>> {
        let length = self.newline()?;
        let from = self.start;
        self.start += length + 1;
        if std::mem::take(&mut self.skipping) || length > self.line {
            return Some(Line::TooLong);
        }
        Some(Line::Request(&self.data[from..from + length]))
    }
}
