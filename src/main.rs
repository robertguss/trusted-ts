use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::path::Path;
use std::process::exit;

use tts::compiler::check_diag::check_files_json;
use tts::compiler::{compile_file, compile_test_file, typecheck_files};
use tts::prove;
use tts::runtime::{Config, Kind, serve};
use tts::sim;
use tts::test_runner;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::region::{self, RESERVE};

fn load(file: &OsString, names: &mut Names) -> Result<Program, String> {
    compile_file(Path::new(file), names)
}

fn run(arguments: &[OsString]) -> Result<Infallible, String> {
    let mut config = Config::default();
    let flags = arguments
        .iter()
        .take_while(|argument| argument.to_string_lossy().starts_with("--"))
        .count();
    for flag in &arguments[..flags] {
        let flag = flag.to_string_lossy();
        config
            .set(&flag)
            .ok_or_else(|| format!("{flag}: not a flag of tts run"))?;
    }
    if !region::reserved() {
        return Err(format!(
            "cannot reserve {RESERVE} bytes of address space for process memory"
        ));
    }
    let mut names = Names::default();
    let mut kinds: Vec<Kind> = Vec::new();
    for file in &arguments[flags..] {
        let stem = Path::new(file)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy();
        let name: Vec<u16> = stem
            .strip_suffix(".ts")
            .unwrap_or(&stem)
            .encode_utf16()
            .collect();
        if kinds.iter().any(|kind| kind.name == name) {
            return Err(format!(
                "{}: the kind {stem} is defined twice",
                file.to_string_lossy()
            ));
        }
        kinds.push(Kind {
            name,
            program: load(file, &mut names)?,
        });
    }
    serve(config, kinds, names)
}

fn check(files: &[OsString]) -> bool {
    let typed = typecheck_files(files);
    let refused = files
        .iter()
        .filter_map(|file| {
            let path = Path::new(file);
            let is_test = path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".test.ts"));
            if is_test {
                compile_test_file(path, &mut Names::default()).err()
            } else {
                load(file, &mut Names::default()).err()
            }
        })
        .inspect(|message| eprintln!("{message}"))
        .count();
    typed && refused == 0
}

fn check_cli(arguments: &[OsString]) -> i32 {
    let mut json = false;
    let mut files: Vec<OsString> = Vec::new();
    for arg in arguments {
        if let Some(s) = arg.to_str()
            && s.starts_with("--")
        {
            if s == "--json" {
                json = true;
            } else {
                eprintln!("{s}: not a flag of tts check");
                return 2;
            }
        } else {
            files.push(arg.clone());
        }
    }
    if files.is_empty() {
        eprintln!("usage: tts check [--json] <file.ts>...");
        return 2;
    }
    if json {
        return match check_files_json(&files) {
            Ok((ok, out)) => {
                println!("{out}");
                i32::from(!ok)
            }
            Err(msg) => {
                eprintln!("{msg}");
                2
            }
        };
    }
    for file in &files {
        let path = Path::new(file);
        match std::fs::metadata(path) {
            Ok(meta) if meta.is_file() => {
                if let Err(e) = std::fs::File::open(path) {
                    eprintln!("{}: {e}", path.display());
                    return 2;
                }
            }
            Ok(_) => {
                eprintln!("{}: not a regular file", path.display());
                return 2;
            }
            Err(e) => {
                eprintln!("{}: {e}", path.display());
                return 2;
            }
        }
    }
    i32::from(!check(&files))
}

const HELP: &str = "\
usage: tts <command> [flags] [args]

Commands:
  tts run [--flag=value]... <file.ts>...       Run strict TypeScript actors over JSON lines
  tts check [--json] <file.ts>...              Type-check and validate strict TypeScript files
  tts test [--jobs=<n>] [flags] <file.ts | dir>...  Run native unit tests in isolated VM regions
  tts sim [flags] <file.ts | manifest.json>    Run deterministic simulation and fault schedules
  tts prove [--jobs=<n>] [--sarif=<file>] [flags] <file.ts | manifest.json>  Verify invariants and taint flows in Z3
  tts --help | -h                              Print this subcommand help summary
  tts --version                                Print the 40-character build commit hash";

fn main() {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let status = match arguments.first().and_then(|command| command.to_str()) {
        Some("--help" | "-h") if arguments.len() == 1 => {
            println!("{HELP}");
            0
        }
        Some("--version") => {
            println!("{}", env!("TTS_COMMIT"));
            0
        }
        Some("run") => {
            let Err(message) = run(&arguments[1..]);
            eprintln!("{message}");
            2
        }
        Some("check") => check_cli(&arguments[1..]),
        Some("test") => test_runner::cli(&arguments[1..]),
        Some("sim") => sim::cli(&arguments[1..]),
        Some("prove") => prove::cli(&arguments[1..]),
        _ => {
            eprintln!(
                "usage: tts run [--flag=value]... <file.ts>... | tts check [--json] <file.ts>... | tts test [flags] <file.ts | dir>... | tts sim [flags] <file.ts | manifest.json> | tts prove [flags] <file.ts | manifest.json> | tts --help | tts --version"
            );
            2
        }
    };
    exit(status);
}
