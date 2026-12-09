//! Host actor runtime, box supervision, inbound listeners, and MCP/line/serve modes (`contract/boxes.md` §6, §7).

mod calls;
mod codemode;
mod core;
mod framed;
mod http_call;
mod kv_crypto;
mod kv_overlay;
mod kv_seal;
mod mcp_rpc;
mod recovery;
mod timer;

use std::convert::Infallible;
use std::path::Path;

use self::core::StartMode;
use super::attest::AttestConfig;
use super::listen::log::LogFormat;

fn start(
    file: &Path,
    db_file: Option<&Path>,
    mode: StartMode,
    log_format: LogFormat,
    attest: Option<&AttestConfig>,
) -> Result<Infallible, String> {
    let (mut host, caller) = recovery::build_host(file, db_file, mode, log_format, attest)?;
    host.serve(caller)
}

pub(crate) fn run(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
    attest: Option<&AttestConfig>,
) -> Result<Infallible, String> {
    start(file, db_file, StartMode::Line, log_format, attest)
}

pub(crate) fn run_serve(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
    attest: Option<&AttestConfig>,
) -> Result<Infallible, String> {
    start(file, db_file, StartMode::Serve, log_format, attest)
}

pub(crate) fn run_mcp(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
    attest: Option<&AttestConfig>,
) -> Result<Infallible, String> {
    start(file, db_file, StartMode::Mcp, log_format, attest)
}

pub(crate) fn run_codemode(
    file: &Path,
    db_file: Option<&Path>,
    log_format: LogFormat,
    attest: Option<&AttestConfig>,
) -> Result<Infallible, String> {
    start(file, db_file, StartMode::Code, log_format, attest)
}
