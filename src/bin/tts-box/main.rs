mod add;
mod filter;
mod grant;
mod group;
mod host;
mod http;
mod install;
mod json;
mod listen;
mod lock;
mod manifest;
mod mcp;
mod path;
mod peer;
mod replay;
mod router;
mod supervise;
mod timer;
mod wal;

use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::io::{Write, stderr};
use std::path::{Path, PathBuf};
use std::process::exit;

use grant::Grant;
use install::Failed;

const USAGE: &str = "usage: tts-box run <parent pid> <folder> [--read=<path>]... [--write=<path>]... [--env=<NAME>]... [--memory=<bytes> [--tasks=<count>] [--cpu-weight=<weight>]] [--address-space=<bytes>] [--descriptors=<count>] [--net [--listen] | --install | [--connect-tcp=<port>]... [--bind-tcp=<port>]... [--listen]] -- <program> [argument]... | tts-box add <source> <spec> [--before=<cutoff>] [--adapter=<file>] | tts-box install <source> <folder> | tts-box host [--db=<file>] <manifest> | tts-box serve [--db=<file>] <manifest> | tts-box mcp [--db=<file>] <manifest> | tts-box replay <manifest> <db> [--process=<name>] [--to-seq=<n>] | tts-box status | tts-box --version";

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
                stderr().write_all(&error).unwrap();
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
                    stderr().write_all(&error).unwrap();
                    1
                }
            }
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
