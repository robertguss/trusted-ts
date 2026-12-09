mod attest;
mod cli;
mod config;
mod host;
mod json;
mod listen;
mod net;
mod peer;
mod pkg;
mod replay;
mod router;
mod sandbox;
mod supervise;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::io::{Write, stderr};
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::path::Path;
use std::process::exit;

#[cfg(any(target_os = "linux", target_os = "macos"))]
use pkg::lockfile::Failed;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use sandbox::grant::Grant;
#[cfg(target_os = "linux")]
use sandbox::lock;
#[cfg(target_os = "macos")]
use sandbox::seatbelt_darwin;

const HELP: &str = "\
usage: tts-box <command> [flags] [args]

Commands:
  tts-box init <dir> [--template=basic|webhook|mcp|hono|express]
                                                     Scaffold a strict TypeScript project
  tts-box cage <dir> [--out=<dir>] [--name=<name>] [--port=<n>] [--no-install]
                                                     Wrap an existing web app in a verified box
  tts-box dev [--sync] [--db=<file>] [--log-format=plain|json] [--box-src=<name>=<dir>]... <manifest>
                                                     Watch, check, and reload actors and boxes
  tts-box doctor [--json] [<manifest>]               Run host and manifest preflight checks
  tts-box sync [--check] [--out=<path>] <manifest>   Generate typed .tts/caps.ts capabilities
  tts-box shadow [flags] <manifest> <db>             Offline counterfactual replay of WAL turns
  tts-box bisect [flags] <pred> <manifest> <db>      Binary-search WAL history for a culprit turn
  tts-box repro --seq=<n> [flags] <manifest> <db>    Emit a standalone tts test reproducer
  tts-box studio [--listen=<addr:port>] [--allow-remote] <manifest> <db>
                                                     Serve the loopback Time-Travel Debugger
  tts-box add <source> <spec> [<spec>...] [flags]    Resolve npm packages under the install lock
  tts-box install <source> <folder>                  Build a locked box folder from a lockfile
  tts-box audit <source> [flags]                     Audit lockfile packages against OSV advisories
  tts-box attest --keygen | <manifest> --out=<file> [flags]
                                                     Generate Ed25519 keys or signed proof attestations
  tts-box host [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest>
                                                     Run strict actors and boxes over JSON lines
  tts-box serve [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest>
                                                     Serve inbound HTTP/HTTPS/MCP/admin listeners
  tts-box mcp [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest>
                                                     Serve stdio JSON-RPC 2.0 MCP tools
  tts-box codemode [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest>
                                                     Run verified LLM Code Mode over stdio/HTTP/MCP
  tts-box replay <manifest> <db> [flags]             Reconstruct actor state offline from WAL
  tts-box wal status <db>                            Inspect WAL turns, snapshots, and pending workflows
  tts-box wal compact <manifest> <db> [flags]        Snapshot live actors and compact WAL
  tts-box wal backup <db> <dest>                     Create an online atomic SQLite WAL backup
  tts-box wal verify <manifest> <db> [--json]        Verify WAL integrity, sequence, and snapshots
  tts-box run <parent pid> <folder> [grants] -- ...  Enter the platform box sandbox
  tts-box status                                     Report the sandbox and system read paths
  tts-box --help | -h                                Print this subcommand help summary
  tts-box --version                                  Print the 40-character build commit hash";

const USAGE: &str = "usage: tts-box run <parent pid> <folder> [--read=<path>]... [--write=<path>]... [--env=<NAME>]... [--memory=<bytes> [--tasks=<count>] [--cpu-weight=<weight>]] [--address-space=<bytes>] [--descriptors=<count>] [--min-landlock-abi=<1..=6>] [--net [--listen] | --install | [--connect-tcp=<port>]... [--bind-tcp=<port>]... [--listen]] -- <program> [argument]... | tts-box add <source> <spec> [<spec>...] [--before=<cutoff>] [--adapter=<file>] [--manifest=<path> --box=<name>] | tts-box install <source> <folder> | tts-box audit <source> [--offline] [--osv-file=<path> | --osv-url=<url>] | tts-box attest --keygen | tts-box attest <manifest> --out=<file> [--osv-file=<path> | --osv-url=<url>] [--offline] [--attest-key-env=<ENV>] [--unwind=<k>] [--timeout=<ms>] | tts-box init <dir> [--template=basic|webhook|mcp|hono|express] | tts-box cage <dir> [--out=<dir>] [--name=<name>] [--port=<n>] [--no-install] | tts-box dev [--sync] [--db=<file>] [--log-format=plain|json] [--box-src=<name>=<dir>]... <manifest> | tts-box sync [--check] [--out=<path>] <manifest> | tts-box shadow [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--fail-on-diff] [--json] <candidate-manifest> <db> | tts-box bisect [--process=<name>] [--from-seq=<n>] [--to-seq=<n>] [--json] (<predicate>) <manifest> <db> | tts-box repro --seq=<n> [--workflow] [--out=<file.test.ts>] <manifest> <db> | tts-box studio [--listen=<addr:port>] [--allow-remote] <manifest> <db> | tts-box doctor [--json] [<manifest>] | tts-box host [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest> | tts-box serve [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest> | tts-box mcp [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest> | tts-box codemode [--db=<file>] [--log-format=plain|json] [--require-attest=<file>] <manifest> | tts-box replay <manifest> <db> [--process=<name>] [--to-seq=<n>] | tts-box wal status <db> | tts-box wal compact <manifest> <db> [--keep-snapshots=<n>] | tts-box wal backup <db> <dest> | tts-box wal verify <manifest> <db> [--json] | tts-box status | tts-box --help | -h | tts-box --version";

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn run(arguments: &[OsString]) -> Result<Infallible, String> {
    let split = arguments
        .iter()
        .position(|argument| argument == "--")
        .ok_or(USAGE)?;
    let grant = Grant::parse(&arguments[..split])?;
    let (program, rest) = arguments[split + 1..].split_first().ok_or(USAGE)?;
    #[cfg(target_os = "linux")]
    let enter = lock::enter;
    #[cfg(target_os = "macos")]
    let enter = seatbelt_darwin::enter;
    enter(&grant, Path::new(program), rest)
}

fn err_exit(message: impl std::fmt::Display) -> i32 {
    eprintln!("tts-box: {message}");
    2
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn exit_failed(failed: Failed) -> i32 {
    match failed {
        Failed::Refused(message) => err_exit(message),
        Failed::Npm(error) => {
            let _ = stderr().write_all(&error);
            1
        }
    }
}

fn main() {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let status = match arguments.first().and_then(|command| command.to_str()) {
        #[cfg(target_os = "linux")]
        Some("--own-cgroup-leaf") if arguments.len() == 2 => {
            sandbox::cgroup::own_leaf(Path::new(&arguments[1])).map_or_else(
                |err| {
                    let _ = writeln!(std::io::stdout(), "{err}");
                    2
                },
                |()| 0,
            )
        }
        #[cfg(target_os = "linux")]
        Some("--probe-seccomp") if arguments.len() == 1 => lock::no_new_privileges()
            .and_then(|()| {
                sandbox::filter::install(
                    tts_kernel::seccomp::SocketMode::Off,
                    false,
                    lock::effective_abi(lock::abi()),
                )
            })
            .map_or_else(err_exit, |()| 0),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some("run") => {
            let Err(message) = run(&arguments[1..]);
            err_exit(message)
        }
        Some(cmd @ ("host" | "serve" | "mcp" | "codemode")) => {
            match attest::parse_host_args(&arguments[1..], USAGE) {
                Ok(parsed) => {
                    let res = match cmd {
                        "host" => host::run(
                            &parsed.manifest,
                            parsed.db.as_deref(),
                            parsed.log_fmt,
                            parsed.attest.as_ref(),
                        ),
                        "serve" => host::run_serve(
                            &parsed.manifest,
                            parsed.db.as_deref(),
                            parsed.log_fmt,
                            parsed.attest.as_ref(),
                        ),
                        "codemode" => host::run_codemode(
                            &parsed.manifest,
                            parsed.db.as_deref(),
                            parsed.log_fmt,
                            parsed.attest.as_ref(),
                        ),
                        _ => host::run_mcp(
                            &parsed.manifest,
                            parsed.db.as_deref(),
                            parsed.log_fmt,
                            parsed.attest.as_ref(),
                        ),
                    };
                    let Err(message) = res;
                    err_exit(message)
                }
                Err(message) => err_exit(message),
            }
        }
        Some("attest") => attest::cli(&arguments[1..]),
        Some("replay") => replay::run_cli(&arguments[1..], USAGE).map_or_else(err_exit, |()| 0),
        Some("wal") => cli::run_wal_cli(&arguments[1..], USAGE).unwrap_or_else(err_exit),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some("add") => pkg::add::add(&arguments[1..], USAGE).map_or_else(exit_failed, |stamp| {
            println!("{stamp}");
            0
        }),
        #[cfg(any(target_os = "linux", target_os = "macos"))]
        Some("install") if arguments.len() == 3 => {
            pkg::install::install(Path::new(&arguments[1]), Path::new(&arguments[2]))
                .map_or_else(exit_failed, |()| 0)
        }
        Some("sync") => tts_dx::sync::cli(&arguments[1..]),
        Some("shadow") => tts_dx::shadow::cli(&arguments[1..]),
        Some("bisect") => tts_dx::bisect::cli(&arguments[1..]),
        Some("repro") => tts_dx::repro::cli(&arguments[1..]),
        Some("studio") => tts_studio::cli(&arguments[1..]),
        Some("audit") => pkg::audit::cli(&arguments[1..], USAGE),
        Some("dev") => cli::dev::run_cli(&arguments[1..]).unwrap_or_else(err_exit),
        Some("doctor") => cli::doctor::cli(&arguments[1..]),
        Some("init") => cli::init::run_cli(&arguments[1..]).map_or_else(err_exit, |summary| {
            println!("{summary}");
            0
        }),
        Some("cage") => cli::cage::run_cli(&arguments[1..]).map_or_else(err_exit, |summary| {
            println!("{summary}");
            0
        }),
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
        #[cfg(target_os = "macos")]
        Some("--probe-seatbelt") if arguments.len() == 1 => {
            seatbelt_darwin::probe_child().map_or_else(err_exit, |()| 0)
        }
        #[cfg(target_os = "macos")]
        Some("status") => {
            println!("sandbox macos-seatbelt");
            for path in seatbelt_darwin::always() {
                println!("read {}", path.display());
            }
            0
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        Some(cmd @ ("run" | "add" | "install" | "status")) => {
            err_exit(pkg::lockfile::unsupported_sandbox(cmd))
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    exit(status);
}
