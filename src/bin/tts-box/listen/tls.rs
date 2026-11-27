//! Native inbound and outbound TLS 1.2 / 1.3 loaders, key permission guards, and non-blocking socket driver (`contract/boxes.md` §5, §6.1, §6.5, §6.7).

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls_pki_types::pem::{Error as PemError, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::super::http::load_default_roots;

#[derive(Clone)]
pub(crate) struct TlsSpec {
    pub(crate) cert: PathBuf,
    pub(crate) key: PathBuf,
    pub(crate) client_ca: Option<PathBuf>,
}

#[derive(Clone)]
pub(crate) struct LoadedTls {
    pub(crate) spec: TlsSpec,
    pub(crate) config: Arc<rustls::ServerConfig>,
}

#[derive(Clone)]
pub(crate) struct OutboundTlsSpec {
    pub(crate) ca: Option<PathBuf>,
    pub(crate) identity: Option<(PathBuf, PathBuf)>,
}

#[derive(Clone)]
pub(crate) struct LoadedOutboundTls {
    pub(crate) spec: OutboundTlsSpec,
    pub(crate) config: Arc<rustls::ClientConfig>,
}

fn describe_pem_error(err: &PemError) -> String {
    match err {
        PemError::Io(io_err) => format!("I/O error: {io_err}"),
        PemError::NoItemsFound => "no PEM items found".to_string(),
        PemError::Base64Decode(_) => "invalid PEM base64 encoding".to_string(),
        PemError::MissingSectionEnd { .. } | PemError::IllegalSectionStart { .. } => {
            "malformed PEM section framing".to_string()
        }
        PemError::SectionTooLarge => "PEM section exceeds maximum size".to_string(),
        _ => "invalid PEM data".to_string(),
    }
}

fn open_regular_nofollow(
    path: &Path,
    scope: &str,
    role: &str,
    forbid_world_read: bool,
) -> Result<File, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("{scope}: TLS {role} {}: {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "{scope}: TLS {role} {} must be a regular non-symlink file",
            path.display()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts
        .open(path)
        .map_err(|e| format!("{scope}: TLS {role} {}: {e}", path.display()))?;
    let fmeta = file
        .metadata()
        .map_err(|e| format!("{scope}: TLS {role} {}: {e}", path.display()))?;
    if !fmeta.file_type().is_file() {
        return Err(format!(
            "{scope}: TLS {role} {} must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    if forbid_world_read {
        let mode = fmeta.mode();
        if mode & 0o004 != 0 {
            return Err(format!(
                "{scope}: TLS private key {} must not be world-readable (mode {:04o})",
                path.display(),
                mode & 0o7777
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = forbid_world_read;
    Ok(file)
}

fn load_ca_roots(ca_path: &Path, scope: &str, role: &str) -> Result<rustls::RootCertStore, String> {
    let ca_file = open_regular_nofollow(ca_path, scope, role, false)?;
    let mut roots = rustls::RootCertStore::empty();
    let mut parsed_any = false;
    for item in CertificateDer::pem_reader_iter(ca_file) {
        let cert = item.map_err(|e| {
            format!(
                "{scope}: TLS {role} {}: {}",
                ca_path.display(),
                describe_pem_error(&e)
            )
        })?;
        roots.add(cert).map_err(|e| {
            format!(
                "{scope}: TLS {role} {}: invalid CA certificate: {e}",
                ca_path.display()
            )
        })?;
        parsed_any = true;
    }
    if !parsed_any || roots.is_empty() {
        return Err(format!(
            "{scope}: TLS {role} {}: no CA certificates found",
            ca_path.display()
        ));
    }
    Ok(roots)
}

fn load_cert_and_key(
    cert_path: &Path,
    key_path: &Path,
    scope: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let cert_file = open_regular_nofollow(cert_path, scope, "cert", false)?;
    let key_file = open_regular_nofollow(key_path, scope, "key", true)?;

    let mut certs = Vec::new();
    for item in CertificateDer::pem_reader_iter(cert_file) {
        let cert = item.map_err(|e| {
            format!(
                "{scope}: TLS cert {}: {}",
                cert_path.display(),
                describe_pem_error(&e)
            )
        })?;
        certs.push(cert);
    }
    if certs.is_empty() {
        return Err(format!(
            "{scope}: TLS cert {}: no X.509 certificates found",
            cert_path.display()
        ));
    }

    let key = PrivateKeyDer::from_pem_reader(key_file).map_err(|e| {
        format!(
            "{scope}: TLS key {}: {}",
            key_path.display(),
            describe_pem_error(&e)
        )
    })?;
    Ok((certs, key))
}

pub(crate) fn load_server_config(
    spec: &TlsSpec,
    listener: &str,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let scope = format!("listen {listener}");
    let (certs, key) = load_cert_and_key(&spec.cert, &spec.key, &scope)?;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{scope}: TLS protocol setup failed: {e}"))?;
    let want_cert = match &spec.client_ca {
        Some(ca_path) => {
            let roots = load_ca_roots(ca_path, &scope, "clientCa")?;
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                Arc::clone(&provider),
            )
            .build()
            .map_err(|e| format!("{scope}: TLS clientCa {}: {e}", ca_path.display()))?;
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let cfg = want_cert.with_single_cert(certs, key).map_err(|e| {
        format!(
            "{scope}: TLS cert {} / key {}: {e}",
            spec.cert.display(),
            spec.key.display()
        )
    })?;
    Ok(Arc::new(cfg))
}

pub(crate) fn load_client_config(
    spec: &OutboundTlsSpec,
    origin: &str,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let scope = format!("http {origin}");
    let roots = match &spec.ca {
        Some(ca_path) => load_ca_roots(ca_path, &scope, "ca")?,
        None => load_default_roots()?,
    };
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{scope}: TLS protocol setup failed: {e}"))?
        .with_root_certificates(roots);
    let cfg = match &spec.identity {
        Some((cert_path, key_path)) => {
            let (certs, key) = load_cert_and_key(cert_path, key_path, &scope)?;
            builder.with_client_auth_cert(certs, key).map_err(|e| {
                format!(
                    "{scope}: TLS cert {} / key {}: {e}",
                    cert_path.display(),
                    key_path.display()
                )
            })?
        }
        None => builder.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}

pub(crate) fn new_server_conn(cfg: &Arc<rustls::ServerConfig>) -> Option<rustls::ServerConnection> {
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

pub(crate) struct FdIo<'a>(pub(crate) &'a OwnedFd);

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

pub(crate) fn flush_tls_socket(tls: &mut rustls::ServerConnection, fd: &OwnedFd) -> Result<(), ()> {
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

pub(crate) enum TlsReadStep {
    Ok { saw_eof: bool },
    Fatal,
}

pub(crate) fn pump_tls_read(
    tls: &mut rustls::ServerConnection,
    fd: &OwnedFd,
    out: &mut Vec<u8>,
    max_line: usize,
) -> TlsReadStep {
    let mut tcp_eof = false;
    {
        let mut io = FdIo(fd);
        loop {
            match tls.read_tls(&mut io) {
                Ok(0) => {
                    tcp_eof = true;
                    break;
                }
                Ok(_) => {
                    if tls.process_new_packets().is_err() {
                        let _ = flush_tls_socket(tls, fd);
                        return TlsReadStep::Fatal;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return TlsReadStep::Fatal,
            }
        }
    }
    if flush_tls_socket(tls, fd).is_err() {
        return TlsReadStep::Fatal;
    }
    let mut saw_eof = false;
    let mut scratch = [0u8; 4096];
    loop {
        match tls.reader().read(&mut scratch) {
            Ok(0) => {
                saw_eof = true;
                break;
            }
            Ok(n) => {
                out.extend_from_slice(&scratch[..n]);
                if out.len() > max_line {
                    break;
                }
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                if tcp_eof {
                    saw_eof = true;
                }
                break;
            }
            Err(_) => {
                saw_eof = true;
                break;
            }
        }
    }
    TlsReadStep::Ok { saw_eof }
}

pub(crate) fn advance_tls_write(
    tls: &mut rustls::ServerConnection,
    fd: &OwnedFd,
    buf: &[u8],
    pos: &mut usize,
    close_after: bool,
    close_notified: &mut bool,
) -> Result<bool, ()> {
    if tls.is_handshaking() && tls.wants_read() {
        let mut io = FdIo(fd);
        loop {
            match tls.read_tls(&mut io) {
                Ok(0) => return Err(()),
                Ok(_) => {
                    if tls.process_new_packets().is_err() {
                        let _ = flush_tls_socket(tls, fd);
                        return Err(());
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return Err(()),
            }
        }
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

pub(crate) fn has_buffered_plaintext(tls: &mut rustls::ServerConnection) -> bool {
    matches!(tls.reader().fill_buf(), Ok(chunk) if !chunk.is_empty())
}

impl super::ListenHub {
    pub(crate) fn listener_names(&self) -> Vec<&str> {
        self.listeners.iter().map(|b| b.name.as_str()).collect()
    }

    pub(crate) fn stage_tls_reload(
        &self,
    ) -> Result<Vec<(usize, Arc<rustls::ServerConfig>)>, String> {
        let mut staged = Vec::new();
        for (idx, bound) in self.listeners.iter().enumerate() {
            if let Some(spec) = &bound.tls_spec {
                staged.push((idx, load_server_config(spec, &bound.name)?));
            }
        }
        Ok(staged)
    }

    pub(crate) fn commit_tls_reload(&mut self, staged: Vec<(usize, Arc<rustls::ServerConfig>)>) {
        for (idx, cfg) in staged {
            self.listeners[idx].tls = Some(cfg);
        }
    }

    pub(crate) fn commit_net_policies(
        &mut self,
        staged: Vec<super::super::manifest::ListenerNetPolicy>,
    ) {
        for (bound, (allow_cidrs, trusted_proxies)) in self.listeners.iter_mut().zip(staged) {
            bound.allow_cidrs = allow_cidrs;
            bound.trusted_proxies = trusted_proxies;
        }
    }

    pub(crate) fn stop_accepting(&mut self) {
        use super::{ConnPhase, ListenerKind};
        self.draining = true;
        for bound in &mut self.listeners {
            if !matches!(bound.kind, ListenerKind::Admin) {
                bound.listener = None;
            }
        }
        let idle: Vec<u64> = self
            .conns
            .iter()
            .filter_map(|(&id, c)| {
                let is_admin = matches!(self.listeners[c.listener_idx].kind, ListenerKind::Admin);
                let idle_read = matches!(&c.phase, ConnPhase::Reading { buf } if buf.is_empty())
                    && (!is_admin || c.requests_handled > 0);
                idle_read.then_some(id)
            })
            .collect();
        for id in idle {
            self.close_conn(id);
        }
    }

    pub(crate) fn close_all(&mut self) {
        for bound in &mut self.listeners {
            bound.listener = None;
        }
    }

    pub(crate) fn active_traffic_conns(&self) -> usize {
        use super::{ConnPhase, ListenerKind};
        self.conns
            .values()
            .filter(|c| match self.listeners[c.listener_idx].kind {
                ListenerKind::Http { .. } | ListenerKind::Mcp(_) => true,
                ListenerKind::Admin => matches!(
                    c.phase,
                    ConnPhase::WaitingActor { .. } | ConnPhase::Writing { .. }
                ),
            })
            .count()
    }

    pub(crate) fn push_pollfds(&self, fds: &mut Vec<libc::pollfd>) {
        use super::ConnPhase;
        for bound in &self.listeners {
            fds.push(libc::pollfd {
                fd: bound.listener.as_ref().map_or(-1, AsRawFd::as_raw_fd),
                events: if bound.listener.is_some() {
                    libc::POLLIN
                } else {
                    0
                },
                revents: 0,
            });
        }
        for conn in self.conns.values() {
            let events = match (&conn.phase, &conn.tls) {
                (ConnPhase::Reading { .. }, Some(t)) => {
                    libc::POLLIN | if t.wants_write() { libc::POLLOUT } else { 0 }
                }
                (ConnPhase::Writing { .. }, Some(t)) => {
                    libc::POLLOUT
                        | if t.is_handshaking() && t.wants_read() {
                            libc::POLLIN
                        } else {
                            0
                        }
                }
                (ConnPhase::WaitingActor { .. }, Some(t)) if t.wants_write() => libc::POLLOUT,
                (ConnPhase::Reading { .. } | ConnPhase::Draining, _) => libc::POLLIN,
                (ConnPhase::Writing { .. }, None) => libc::POLLOUT,
                (ConnPhase::WaitingActor { .. }, _) => 0,
            };
            fds.push(libc::pollfd {
                fd: if events == 0 { -1 } else { conn.fd.as_raw_fd() },
                events,
                revents: 0,
            });
        }
    }
}
