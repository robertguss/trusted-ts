mod overflow;

use std::convert::Infallible;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, exit};

use tts::compiler::bytecode::Program;
use tts::compiler::compile;
use tts::engine::names::Names;
use tts::engine::region::{self, RESERVE};
use tts::runtime::{Config, Kind, serve};

const TSC_FLAGS: [&str; 11] = [
    "--noEmit",
    "--strict",
    "--noUncheckedIndexedAccess",
    "--exactOptionalPropertyTypes",
    "--erasableSyntaxOnly",
    "--types",
    "",
    "--target",
    "esnext",
    "--module",
    "nodenext",
];

fn load(file: &OsString, names: &mut Names) -> Result<Program, String> {
    let shown = file.to_string_lossy();
    overflow::watch(&shown);
    let source = fs::read_to_string(file).map_err(|error| format!("{shown}: {error}"))?;
    compile(&source, names).map_err(|refusal| {
        format!(
            "{shown}:{}:{}: {}",
            refusal.line, refusal.column, refusal.message
        )
    })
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
    overflow::arm(2);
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
    overflow::disarm();
    serve(config, kinds, names)
}

fn tsc() -> PathBuf {
    let beside = env::current_exe().ok();
    let starts = [env::current_dir().ok(), beside];
    let found = starts
        .iter()
        .flatten()
        .flat_map(|start| start.ancestors())
        .map(|folder| folder.join("node_modules/.bin/tsc"));
    found
        .into_iter()
        .find(|candidate| candidate.is_file())
        .unwrap_or_else(|| PathBuf::from("tsc"))
}

fn check(files: &[OsString]) -> bool {
    let typed = match Command::new(tsc()).args(TSC_FLAGS).args(files).status() {
        Ok(status) => status.success(),
        Err(error) => {
            eprintln!("tsc could not be run: {error}");
            false
        }
    };
    overflow::arm(1);
    let refused = files
        .iter()
        .filter_map(|file| load(file, &mut Names::default()).err())
        .inspect(|message| eprintln!("{message}"))
        .count();
    typed && refused == 0
}

fn main() {
    let arguments: Vec<OsString> = env::args_os().skip(1).collect();
    let status = match arguments.first().and_then(|command| command.to_str()) {
        Some("--version") => {
            println!("{}", env!("TTS_COMMIT"));
            0
        }
        Some("run") => {
            let Err(message) = run(&arguments[1..]);
            eprintln!("{message}");
            2
        }
        Some("check") if arguments.len() > 1 => i32::from(!check(&arguments[1..])),
        _ => {
            eprintln!(
                "usage: tts run [--flag=value]... <file.ts>... | tts check <file.ts>... | tts --version"
            );
            2
        }
    };
    exit(status);
}
