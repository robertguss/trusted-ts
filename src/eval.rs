//! Single-shot `tts eval` subcommand (`contract/contract.md` §10.4).

use std::ffi::OsString;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use tts_vm::{EvalOptions, Vm, format_eval_outcome};

const USAGE: &str = "usage: tts eval [--input=<json>] [--prelude=<file.ts>] [--allow-reply-labels=<csv>] [--cap=<bytes>] [--alloc=<bytes>] [--depth=<n>] [--fuel=<n>] [--no-typecheck] <file.ts | ->";

enum Target {
    Stdin,
    File(PathBuf),
}

struct CliArgs {
    opts: EvalOptions,
    input: String,
    prelude: Option<PathBuf>,
    target: Target,
}

fn parse_pos_u64(raw: &str, flag: &str) -> Result<u64, String> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("{flag}: expected a positive whole number"));
    }
    let val: u64 = raw
        .parse()
        .map_err(|_| format!("{flag}: number out of range"))?;
    if val == 0 {
        return Err(format!("{flag}: expected a positive whole number"));
    }
    Ok(val)
}

fn parse_int_flag<T: TryFrom<u64>>(raw: &str, flag: &str, name: &str) -> Result<T, String> {
    T::try_from(parse_pos_u64(raw, flag)?).map_err(|_| format!("{flag}: {name} out of range"))
}

fn parse_args(arguments: &[OsString]) -> Result<CliArgs, String> {
    let mut opts = EvalOptions::default();
    let mut input = "null".to_string();
    let mut prelude: Option<PathBuf> = None;
    let mut target: Option<Target> = None;

    for arg in arguments {
        let s = arg
            .to_str()
            .ok_or_else(|| "invalid non-UTF-8 argument to tts eval".to_string())?;
        if let Some(v) = s.strip_prefix("--input=") {
            input = v.to_string();
        } else if let Some(v) = s.strip_prefix("--prelude=") {
            if v.is_empty() {
                return Err(format!("{s}: prelude path cannot be empty"));
            }
            prelude = Some(PathBuf::from(v));
        } else if let Some(v) = s.strip_prefix("--allow-reply-labels=") {
            for label in v.split(',').map(str::trim).filter(|l| !l.is_empty()) {
                opts.taint_policy
                    .allow_reply_labels
                    .insert(label.to_string());
            }
        } else if let Some(v) = s.strip_prefix("--cap=") {
            opts.cap_bytes = parse_int_flag(v, s, "cap")?;
            opts.max_result_bytes = opts.cap_bytes;
        } else if let Some(v) = s.strip_prefix("--alloc=") {
            opts.alloc_limit = parse_int_flag(v, s, "alloc")?;
        } else if let Some(v) = s.strip_prefix("--depth=") {
            opts.depth_limit = parse_int_flag(v, s, "depth")?;
        } else if let Some(v) = s.strip_prefix("--fuel=") {
            let fuel = parse_pos_u64(v, s)?;
            if fuel > i64::MAX as u64 {
                return Err(format!("{s}: fuel out of range"));
            }
            opts.fuel_limit = fuel;
        } else if s == "--no-typecheck" {
            opts.typecheck = false;
        } else if s == "-" {
            if target.is_some() {
                return Err("tts eval accepts exactly one target".to_string());
            }
            target = Some(Target::Stdin);
        } else if s.starts_with('-') {
            return Err(format!("{s}: not a flag of tts eval"));
        } else {
            if target.is_some() {
                return Err("tts eval accepts exactly one target".to_string());
            }
            target = Some(Target::File(PathBuf::from(arg)));
        }
    }

    let Some(target) = target else {
        return Err(USAGE.to_string());
    };
    Ok(CliArgs {
        opts,
        input,
        prelude,
        target,
    })
}

fn read_regular_file(path: &Path) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{}: not a regular file", path.display()));
    }
    fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))
}

fn read_source(args: &CliArgs) -> Result<String, String> {
    let body = match &args.target {
        Target::File(path) => read_regular_file(path)?,
        Target::Stdin => {
            let mut buf = String::new();
            io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("stdin: {e}"))?;
            buf
        }
    };
    if let Some(prelude_path) = &args.prelude {
        let prelude = read_regular_file(prelude_path)?;
        if prelude.ends_with('\n') {
            Ok(format!("{prelude}{body}"))
        } else {
            Ok(format!("{prelude}\n{body}"))
        }
    } else {
        Ok(body)
    }
}

pub(crate) fn cli(arguments: &[OsString]) -> i32 {
    let args = match parse_args(arguments) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    let source = match read_source(&args) {
        Ok(s) => s,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    let outcome = Vm::new().eval(&source, &args.input, &args.opts);
    println!("{}", format_eval_outcome(&outcome));
    i32::from(outcome.is_err())
}
