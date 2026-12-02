//! Non-blocking inbound TLS 1.2 / 1.3 socket read/write driver (`contract/boxes.md` §6.7).

use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
use std::sync::Arc;

pub(super) fn new_server_conn(cfg: &Arc<rustls::ServerConfig>) -> Option<rustls::ServerConnection> {
    rustls::ServerConnection::new(Arc::clone(cfg)).ok()
}

fn retry_eintr(mut op: impl FnMut() -> isize) -> io::Result<usize> {
    loop {
        let n = op();
        if n >= 0 {
            return Ok(n as usize);
        }
        let err = io::Error::last_os_error();
        if err.kind() != ErrorKind::Interrupted {
            return Err(err);
        }
    }
}

struct FdIo<'a>(&'a OwnedFd);

impl Read for FdIo<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        // SAFETY: `self.0` is a live `OwnedFd` and `buf` is a valid mutable slice of `buf.len()` bytes.
        retry_eintr(|| unsafe {
            libc::read(self.0.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len())
        })
    }
}

impl Write for FdIo<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // SAFETY: `self.0` is a live `OwnedFd` and `buf` is a valid shared slice of `buf.len()` bytes.
        retry_eintr(|| unsafe { libc::write(self.0.as_raw_fd(), buf.as_ptr().cast(), buf.len()) })
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn flush_tls_socket(tls: &mut rustls::ServerConnection, fd: &OwnedFd) -> Result<(), ()> {
    let mut io = FdIo(fd);
    while tls.wants_write() {
        match tls.write_tls(&mut io) {
            Ok(0) => return Err(()),
            Ok(_) => {}
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => return Err(()),
        }
    }
    Ok(())
}

fn read_tls_packets(
    tls: &mut rustls::ServerConnection,
    fd: &OwnedFd,
    eof_is_fatal: bool,
) -> Result<bool, ()> {
    let mut io = FdIo(fd);
    while tls.wants_read() {
        match tls.read_tls(&mut io) {
            Ok(0) => return if eof_is_fatal { Err(()) } else { Ok(true) },
            Ok(_) => {
                if tls.process_new_packets().is_err() {
                    let _ = flush_tls_socket(tls, fd);
                    return Err(());
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
            Err(_) => return Err(()),
        }
    }
    Ok(false)
}

pub(super) enum TlsReadStep {
    Ok { saw_eof: bool },
    Fatal,
}

pub(super) fn pump_tls_read(
    tls: &mut rustls::ServerConnection,
    fd: &OwnedFd,
    out: &mut Vec<u8>,
    max_line: usize,
) -> TlsReadStep {
    let mut io = FdIo(fd);
    let (mut saw_eof, mut scratch) = (false, [0u8; 4096]);
    loop {
        // Drain decrypted plaintext first so rustls's 64 KiB buffer never fills and stalls reads.
        loop {
            match tls.reader().read(&mut scratch) {
                Ok(n) if n > 0 => {
                    out.extend_from_slice(&scratch[..n]);
                    if out.len() > max_line {
                        let _ = flush_tls_socket(tls, fd);
                        return TlsReadStep::Ok { saw_eof: false };
                    }
                }
                Ok(_) => {
                    saw_eof = true;
                    break;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return TlsReadStep::Fatal,
            }
        }
        if saw_eof || !tls.wants_read() {
            break;
        }
        match tls.read_tls(&mut io) {
            Ok(0) => {
                saw_eof = true;
                break;
            }
            Ok(_) => {
                if tls.process_new_packets().is_err() || flush_tls_socket(tls, fd).is_err() {
                    let _ = flush_tls_socket(tls, fd);
                    return TlsReadStep::Fatal;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => break,
            Err(_) => return TlsReadStep::Fatal,
        }
    }
    if flush_tls_socket(tls, fd).is_err() {
        return TlsReadStep::Fatal;
    }
    TlsReadStep::Ok { saw_eof }
}

pub(super) fn write_tls_interim(
    tls: &mut rustls::ServerConnection,
    fd: &OwnedFd,
    bytes: &[u8],
) -> Result<(), ()> {
    tls.writer().write_all(bytes).map_err(|_| ())?;
    flush_tls_socket(tls, fd)
}

pub(super) fn advance_tls_write(
    tls: &mut rustls::ServerConnection,
    fd: &OwnedFd,
    buf: &[u8],
    pos: &mut usize,
    close_after: bool,
    close_notified: &mut bool,
) -> Result<bool, ()> {
    if tls.is_handshaking() && tls.wants_read() {
        let _ = read_tls_packets(tls, fd, true)?;
    }
    flush_tls_socket(tls, fd)?;
    while *pos < buf.len() {
        match tls.writer().write(&buf[*pos..]) {
            Ok(0) => break,
            Ok(n) => *pos += n,
            Err(_) => return Err(()),
        }
        flush_tls_socket(tls, fd)?;
    }
    if *pos >= buf.len() && close_after && !*close_notified && !tls.is_handshaking() {
        *close_notified = true;
        tls.send_close_notify();
        flush_tls_socket(tls, fd)?;
    }
    Ok(*pos >= buf.len() && !tls.is_handshaking() && !tls.wants_write())
}

pub(super) fn has_buffered_plaintext(tls: &mut rustls::ServerConnection) -> bool {
    matches!(tls.reader().fill_buf(), Ok(chunk) if !chunk.is_empty())
}
