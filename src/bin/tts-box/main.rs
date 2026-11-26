#[cfg(target_os = "linux")]
mod add;
mod audit;
mod doctor;
#[cfg(target_os = "linux")]
mod filter;
#[cfg(target_os = "linux")]
mod grant;
#[cfg(target_os = "linux")]
mod group;
mod host;
mod http;
mod http_cb;
mod http_pool;
mod init;
#[cfg(target_os = "linux")]
mod install;
mod json;
mod listen;
#[cfg(target_os = "linux")]
mod lock;
mod lockfile;
mod manifest;
mod manifest_net;
mod mcp;
mod path;
mod peer;
mod replay;
mod router;
mod supervise;
mod timer;
mod wal;
mod wal_verify;

#[cfg(target_os = "linux")]
use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::io::{Write, stderr};
#[cfg(target_os = "linux")]
use std::path::Path;
use std::path::PathBuf;
use std::process::exit;

#[cfg(target_os = "linux")]
use grant::Grant;
use listen::log::LogFormat;
#[cfg(target_os = "linux")]
use lockfile::Failed;

const HELP: &str = "\
usage: tts-box <command> [flags] [args]

Commands:
  tts-box init <dir> [--template=basic|webhook|mcp]  Scaffold a strict TypeScript project
  tts-box doctor [--json] [<manifest>]               Run host and manifest preflight checks
  tts-box add <source> <spec> [flags]                Resolve a npm package under the install lock
  tts-box install <source> <folder>                  Build a locked box folder from a lockfile
  tts-box audit <source> [flags]                     Audit lockfile packages against OSV advisories
  tts-box host [--db=<file>] [--log-format=plain|json] <manifest>
                                                     Run strict actors and boxes over JSON lines
  tts-box serve [--db=<file>] [--log-format=plain|json] <manifest>
                                                     Serve inbound HTTP/HTTPS/MCP/admin listeners
  tts-box mcp [--db=<file>] [--log-format=plain|json] <manifest>
                                                     Serve stdio JSON-RPC 2.0 MCP tools
  tts-box replay <manifest> <db> [flags]             Reconstruct actor state offline from WAL
  tts-box wal status <db>                            Inspect WAL turns, snapshots, and pending workflows
  tts-box wal compact <manifest> <db> [flags]        Snapshot live actors and compact WAL
  tts-box wal backup <db> <dest>                     Create an online atomic SQLite WAL backup
  tts-box wal verify <manifest> <db> [--json]        Verify WAL integrity, sequence, and snapshots
  tts-box run <parent pid> <folder> [grants] -- ...  Enter Landlock + seccomp box sandbox
  tts-box status                                     Report Landlock ABI and system read paths
  tts-box --help | -h                                Print this subcommand help summary
  tts-box --version                                  Print the 40-character build commit hash";

const USAGE: &str = "usage: tts-box run <parent pid> <folder> [--read=<path>]... [--write=<path>]... [--env=<NAME>]... [--memory=<bytes> [--tasks=<count>] [--cpu-weight=<weight>]] [--address-space=<bytes>] [--descriptors=<count>] [--net [--listen] | --install | [--connect-tcp=<port>]... [--bind-tcp=<port>]... [--listen]] -- <program> [argument]... | tts-box add <source> <spec> [--before=<cutoff>] [--adapter=<file>] | tts-box install <source> <folder> | tts-box audit <source> [--offline] [--osv-file=<path> | --osv-url=<url>] | tts-box init <dir> [--template=basic|webhook|mcp] | tts-box doctor [--json] [<manifest>] | tts-box host [--db=<file>] [--log-format=plain|json] <manifest> | tts-box serve [--db=<file>] [--log-format=plain|json] <manifest> | tts-box mcp [--db=<file>] [--log-format=plain|json] <manifest> | tts-box replay <manifest> <db> [--process=<name>] [--to-seq=<n>] | tts-box wal status <db> | tts-box wal compact <manifest> <db> [--keep-snapshots=<n>] | tts-box wal backup <db> <dest> | tts-box wal verify [--json] <manifest> <db> | tts-box status | tts-box --help | tts-box --version";

fn parse_host_args(
    args: &[OsString],
) -> Result<(PathBuf, Option<PathBuf>, LogFormat), &'static str> {
    let mut db: Option<PathBuf> = None;
    let mut log_fmt: Option<LogFormat> = None;
    let mut manifest: Option<PathBuf> = None;
    for arg in args {
        let s = arg.to_str().ok_or(USAGE)?;
        if let Some(db_str) = s.strip_prefix("--db=") {
            if db_str.is_empty() || db.is_some() {
                return Err(USAGE);
            }
            db = Some(PathBuf::from(db_str));
        } else if let Some(fmt_str) = s.strip_prefix("--log-format=") {
            if log_fmt.is_some() {
                return Err(USAGE);
            }
            log_fmt = Some(LogFormat::from_flag(fmt_str).ok_or(USAGE)?);
        } else if s.starts_with("--") || manifest.is_some() {
            return Err(USAGE);
        } else {
            manifest = Some(PathBuf::from(s));
        }
    }
    let resolved_fmt = log_fmt.unwrap_or_else(LogFormat::default_from_env);
    Ok((manifest.ok_or(USAGE)?, db, resolved_fmt))
}

#[cfg(target_os = "linux")]
fn run(arguments: &[OsString]) -> Result<Infallible, String> {
    let split = arguments
        .iter()
        .position(|argument| argument == "--")
        .ok_or(USAGE)?;
    let grant = Grant::parse(&arguments[..split])?;
    let (program, rest) = arguments[split + 1..].split_first().ok_or(USAGE)?;
    lock::enter(&grant, Path::new(program), rest)
}

fn main() {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let status = match arguments.first().and_then(|command| command.to_str()) {
        #[cfg(target_os = "linux")]
        Some("run") => {
            let Err(message) = run(&arguments[1..]);
            eprintln!("tts-box: {message}");
            2
        }
        Some("host") => match parse_host_args(&arguments[1..]) {
            Ok((manifest, db, log_fmt)) => {
                let Err(message) = host::run(&manifest, db.as_deref(), log_fmt);
                eprintln!("tts-box: {message}");
                2
            }
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("serve") => match parse_host_args(&arguments[1..]) {
            Ok((manifest, db, log_fmt)) => {
                let Err(message) = host::run_serve(&manifest, db.as_deref(), log_fmt);
                eprintln!("tts-box: {message}");
                2
            }
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("mcp") => match parse_host_args(&arguments[1..]) {
            Ok((manifest, db, log_fmt)) => {
                let Err(message) = host::run_mcp(&manifest, db.as_deref(), log_fmt);
                eprintln!("tts-box: {message}");
                2
            }
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("replay") => match replay::run_cli(&arguments[1..], USAGE) {
            Ok(()) => 0,
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("wal") => match replay::run_wal_cli(&arguments[1..], USAGE) {
            Ok(code) => code,
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        #[cfg(target_os = "linux")]
        Some("add") => match add::add(&arguments[1..], USAGE) {
            Ok(stamp) => {
                println!("{stamp}");
                0
            }
            Err(Failed::Refused(message)) => {
                eprintln!("tts-box: {message}");
                2
            }
            Err(Failed::Npm(error)) => {
                let _ = stderr().write_all(&error);
                1
            }
        },
        #[cfg(target_os = "linux")]
        Some("install") if arguments.len() == 3 => {
            match install::install(Path::new(&arguments[1]), Path::new(&arguments[2])) {
                Ok(()) => 0,
                Err(Failed::Refused(message)) => {
                    eprintln!("tts-box: {message}");
                    2
                }
                Err(Failed::Npm(error)) => {
                    let _ = stderr().write_all(&error);
                    1
                }
            }
        }
        Some("audit") => audit::cli(&arguments[1..], USAGE),
        Some("doctor") => doctor::cli(&arguments[1..]),
        Some("init") => match init::run_cli(&arguments[1..]) {
            Ok(summary) => {
                println!("{summary}");
                0
            }
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("--help" | "-h") if arguments.len() == 1 => {
            println!("{HELP}");
            0
        }
        Some("--version") => {
            println!("{}", env!("TTS_COMMIT"));
            0
        }
        #[cfg(target_os = "linux")]
        Some("status") => {
            println!("landlock {}", lock::abi());
            for path in lock::always() {
                println!("read {}", path.display());
            }
            0
        }
        #[cfg(not(target_os = "linux"))]
        Some(cmd @ ("run" | "add" | "install" | "status")) => {
            eprintln!("tts-box: {}", lockfile::linux_only_refusal(cmd));
            2
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    exit(status);
}
