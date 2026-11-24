#[cfg(target_os = "linux")]
mod add;
#[cfg(target_os = "linux")]
mod audit;
#[cfg(target_os = "linux")]
mod filter;
#[cfg(target_os = "linux")]
mod grant;
#[cfg(target_os = "linux")]
mod group;
#[cfg(target_os = "linux")]
mod host;
#[cfg(target_os = "linux")]
mod http;
#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod install;
#[cfg(target_os = "linux")]
mod json;
#[cfg(target_os = "linux")]
mod listen;
#[cfg(target_os = "linux")]
mod lock;
#[cfg(target_os = "linux")]
mod manifest;
#[cfg(target_os = "linux")]
mod mcp;
#[cfg(target_os = "linux")]
mod path;
#[cfg(target_os = "linux")]
mod peer;
#[cfg(target_os = "linux")]
mod replay;
#[cfg(target_os = "linux")]
mod router;
#[cfg(target_os = "linux")]
mod supervise;
#[cfg(target_os = "linux")]
mod timer;
#[cfg(target_os = "linux")]
mod wal;

#[cfg(target_os = "linux")]
use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
#[cfg(target_os = "linux")]
use std::io::{Write, stderr};
#[cfg(target_os = "linux")]
use std::path::{Path, PathBuf};
use std::process::exit;

#[cfg(target_os = "linux")]
use grant::Grant;
#[cfg(target_os = "linux")]
use install::Failed;

const HELP: &str = "\
usage: tts-box <command> [flags] [args]

Commands:
  tts-box init <dir> [--template=basic|webhook|mcp]  Scaffold a strict TypeScript project
  tts-box add <source> <spec> [flags]                Resolve a npm package under the install lock
  tts-box install <source> <folder>                  Build a locked box folder from a lockfile
  tts-box audit <source> [flags]                     Audit lockfile packages against OSV advisories
  tts-box host [--db=<file>] <manifest>              Run strict actors and boxes over JSON lines
  tts-box serve [--db=<file>] <manifest>             Serve inbound HTTP/MCP/admin listeners
  tts-box mcp [--db=<file>] <manifest>               Serve stdio JSON-RPC 2.0 MCP tools
  tts-box replay <manifest> <db> [flags]             Reconstruct actor state offline from WAL
  tts-box wal status <db>                            Inspect WAL turns, snapshots, and pending workflows
  tts-box wal compact <manifest> <db> [flags]        Snapshot live actors and compact WAL
  tts-box run <parent pid> <folder> [grants] -- ...  Enter Landlock + seccomp box sandbox
  tts-box status                                     Report Landlock ABI and system read paths
  tts-box --help | -h                                Print this subcommand help summary
  tts-box --version                                  Print the 40-character build commit hash";

#[cfg(target_os = "linux")]
const USAGE: &str = "usage: tts-box run <parent pid> <folder> [--read=<path>]... [--write=<path>]... [--env=<NAME>]... [--memory=<bytes> [--tasks=<count>] [--cpu-weight=<weight>]] [--address-space=<bytes>] [--descriptors=<count>] [--net [--listen] | --install | [--connect-tcp=<port>]... [--bind-tcp=<port>]... [--listen]] -- <program> [argument]... | tts-box add <source> <spec> [--before=<cutoff>] [--adapter=<file>] | tts-box install <source> <folder> | tts-box audit <source> [--offline] [--osv-file=<path> | --osv-url=<url>] | tts-box init <dir> [--template=basic|webhook|mcp] | tts-box host [--db=<file>] <manifest> | tts-box serve [--db=<file>] <manifest> | tts-box mcp [--db=<file>] <manifest> | tts-box replay <manifest> <db> [--process=<name>] [--to-seq=<n>] | tts-box wal status <db> | tts-box wal compact <manifest> <db> [--keep-snapshots=<n>] | tts-box status | tts-box --help | tts-box --version";

#[cfg(target_os = "linux")]
fn parse_host_args(args: &[OsString]) -> Result<(PathBuf, Option<PathBuf>), &'static str> {
    let mut db: Option<PathBuf> = None;
    let mut manifest: Option<PathBuf> = None;
    for arg in args {
        let s = arg.to_str().ok_or(USAGE)?;
        if let Some(db_str) = s.strip_prefix("--db=") {
            if db_str.is_empty() || db.is_some() {
                return Err(USAGE);
            }
            db = Some(PathBuf::from(db_str));
        } else if s.starts_with("--") || manifest.is_some() {
            return Err(USAGE);
        } else {
            manifest = Some(PathBuf::from(s));
        }
    }
    Ok((manifest.ok_or(USAGE)?, db))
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

#[cfg(not(target_os = "linux"))]
fn main() {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    match arguments.first().and_then(|command| command.to_str()) {
        Some("--help" | "-h") if arguments.len() == 1 => {
            println!("{HELP}");
            exit(0);
        }
        Some("--version") => {
            println!("{}", env!("TTS_COMMIT"));
            exit(0);
        }
        _ => {
            eprintln!("tts-box requires Linux (Landlock + seccomp)");
            exit(2);
        }
    }
}

#[cfg(target_os = "linux")]
fn main() {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let status = match arguments.first().and_then(|command| command.to_str()) {
        Some("run") => {
            let Err(message) = run(&arguments[1..]);
            eprintln!("tts-box: {message}");
            2
        }
        Some("host") => match parse_host_args(&arguments[1..]) {
            Ok((manifest, db)) => {
                let Err(message) = host::run(&manifest, db.as_deref());
                eprintln!("tts-box: {message}");
                2
            }
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("serve") => match parse_host_args(&arguments[1..]) {
            Ok((manifest, db)) => {
                let Err(message) = host::run_serve(&manifest, db.as_deref());
                eprintln!("tts-box: {message}");
                2
            }
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
        Some("mcp") => match parse_host_args(&arguments[1..]) {
            Ok((manifest, db)) => {
                let Err(message) = host::run_mcp(&manifest, db.as_deref());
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
            Ok(()) => 0,
            Err(message) => {
                eprintln!("tts-box: {message}");
                2
            }
        },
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
        Some("status") => {
            println!("landlock {}", lock::abi());
            for path in lock::always() {
                println!("read {}", path.display());
            }
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    exit(status);
}
