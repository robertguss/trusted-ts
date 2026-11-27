//! Shared PEM/CA/key TLS 1.2/1.3 configuration loaders with symlink and permission guards.

use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rustls_pki_types::pem::{Error as PemError, PemObject};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use super::http_util::load_default_roots;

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

fn tls_err(scope: &str, role: &str, path: &Path, detail: impl std::fmt::Display) -> String {
    format!("{scope}: TLS {role} {}: {detail}", path.display())
}

fn open_regular_nofollow(
    path: &Path,
    scope: &str,
    role: &str,
    forbid_world_read: bool,
) -> Result<File, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| tls_err(scope, role, path, e))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(tls_err(
            scope,
            role,
            path,
            "must be a regular non-symlink file",
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(path).map_err(|e| tls_err(scope, role, path, e))?;
    let fmeta = file.metadata().map_err(|e| tls_err(scope, role, path, e))?;
    if !fmeta.file_type().is_file() {
        return Err(tls_err(
            scope,
            role,
            path,
            "must be a regular non-symlink file",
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
        let cert = item.map_err(|e| tls_err(scope, role, ca_path, describe_pem_error(&e)))?;
        roots
            .add(cert)
            .map_err(|e| tls_err(scope, role, ca_path, format!("invalid CA certificate: {e}")))?;
        parsed_any = true;
    }
    if !parsed_any || roots.is_empty() {
        return Err(tls_err(scope, role, ca_path, "no CA certificates found"));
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
        certs.push(item.map_err(|e| tls_err(scope, "cert", cert_path, describe_pem_error(&e)))?);
    }
    if certs.is_empty() {
        return Err(tls_err(
            scope,
            "cert",
            cert_path,
            "no X.509 certificates found",
        ));
    }
    let key = PrivateKeyDer::from_pem_reader(key_file)
        .map_err(|e| tls_err(scope, "key", key_path, describe_pem_error(&e)))?;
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
            .map_err(|e| tls_err(&scope, "clientCa", ca_path, e))?;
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
