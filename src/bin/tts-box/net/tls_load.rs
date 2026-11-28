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

fn pem_err(err: &PemError) -> String {
    match err {
        PemError::Io(e) => format!("I/O error: {e}"),
        PemError::NoItemsFound => "no PEM items found".into(),
        PemError::Base64Decode(_) => "invalid PEM base64 encoding".into(),
        PemError::MissingSectionEnd { .. } | PemError::IllegalSectionStart { .. } => {
            "malformed PEM section framing".into()
        }
        PemError::SectionTooLarge => "PEM section exceeds maximum size".into(),
        _ => "invalid PEM data".into(),
    }
}

fn tls_err(scope: &str, role: &str, path: &Path, detail: impl std::fmt::Display) -> String {
    format!("{scope}: TLS {role} {}: {detail}", path.display())
}

fn open_nofollow(path: &Path, scope: &str, role: &str, no_world: bool) -> Result<File, String> {
    let not_reg = || tls_err(scope, role, path, "must be a regular non-symlink file");
    let ft = fs::symlink_metadata(path)
        .map_err(|e| tls_err(scope, role, path, e))?
        .file_type();
    if ft.is_symlink() || !ft.is_file() {
        return Err(not_reg());
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(libc::O_NOFOLLOW);
    let file = opts.open(path).map_err(|e| tls_err(scope, role, path, e))?;
    let fmeta = file.metadata().map_err(|e| tls_err(scope, role, path, e))?;
    if !fmeta.file_type().is_file() {
        return Err(not_reg());
    }
    #[cfg(unix)]
    if no_world && (fmeta.mode() & 0o004 != 0) {
        return Err(format!(
            "{scope}: TLS private key {} must not be world-readable (mode {:04o})",
            path.display(),
            fmeta.mode() & 0o7777
        ));
    }
    #[cfg(not(unix))]
    let _ = no_world;
    Ok(file)
}

fn load_ca_roots(ca: &Path, scope: &str, role: &str) -> Result<rustls::RootCertStore, String> {
    let mut roots = rustls::RootCertStore::empty();
    for item in CertificateDer::pem_reader_iter(open_nofollow(ca, scope, role, false)?) {
        let cert = item.map_err(|e| tls_err(scope, role, ca, pem_err(&e)))?;
        roots
            .add(cert)
            .map_err(|e| tls_err(scope, role, ca, format!("invalid CA certificate: {e}")))?;
    }
    if roots.is_empty() {
        return Err(tls_err(scope, role, ca, "no CA certificates found"));
    }
    Ok(roots)
}

fn load_cert_and_key(
    cert: &Path,
    key: &Path,
    scope: &str,
) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), String> {
    let certs: Vec<_> = CertificateDer::pem_reader_iter(open_nofollow(cert, scope, "cert", false)?)
        .collect::<Result<_, _>>()
        .map_err(|e| tls_err(scope, "cert", cert, pem_err(&e)))?;
    if certs.is_empty() {
        return Err(tls_err(scope, "cert", cert, "no X.509 certificates found"));
    }
    let k = PrivateKeyDer::from_pem_reader(open_nofollow(key, scope, "key", true)?)
        .map_err(|e| tls_err(scope, "key", key, pem_err(&e)))?;
    Ok((certs, k))
}

fn pair_err(scope: &str, cert: &Path, key: &Path, e: impl std::fmt::Display) -> String {
    format!(
        "{scope}: TLS cert {} / key {}: {e}",
        cert.display(),
        key.display()
    )
}

pub(crate) fn load_server_config(
    spec: &TlsSpec,
    listener: &str,
) -> Result<Arc<rustls::ServerConfig>, String> {
    let scope = format!("listen {listener}");
    let (certs, key) = load_cert_and_key(&spec.cert, &spec.key, &scope)?;
    let prov = Arc::new(rustls::crypto::ring::default_provider());
    let b = rustls::ServerConfig::builder_with_provider(Arc::clone(&prov))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("{scope}: TLS protocol setup failed: {e}"))?;
    let wc = match &spec.client_ca {
        Some(ca) => {
            let roots = Arc::new(load_ca_roots(ca, &scope, "clientCa")?);
            let v = rustls::server::WebPkiClientVerifier::builder_with_provider(roots, prov)
                .build()
                .map_err(|e| tls_err(&scope, "clientCa", ca, e))?;
            b.with_client_cert_verifier(v)
        }
        None => b.with_no_client_auth(),
    };
    Ok(Arc::new(
        wc.with_single_cert(certs, key)
            .map_err(|e| pair_err(&scope, &spec.cert, &spec.key, e))?,
    ))
}

pub(crate) fn load_client_config(
    spec: &OutboundTlsSpec,
    origin: &str,
) -> Result<Arc<rustls::ClientConfig>, String> {
    let scope = format!("http {origin}");
    let roots = match &spec.ca {
        Some(ca) => load_ca_roots(ca, &scope, "ca")?,
        None => load_default_roots()?,
    };
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("{scope}: TLS protocol setup failed: {e}"))?
    .with_root_certificates(roots);
    let cfg = match &spec.identity {
        Some((c, k)) => {
            let (certs, key) = load_cert_and_key(c, k, &scope)?;
            b.with_client_auth_cert(certs, key)
                .map_err(|e| pair_err(&scope, c, k, e))?
        }
        None => b.with_no_client_auth(),
    };
    Ok(Arc::new(cfg))
}
