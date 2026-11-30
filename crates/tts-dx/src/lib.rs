//! Companion developer-experience command line outside the verified core.

use std::ffi::OsString;

use tts_engine as _;
use tts_kernel as _;

pub mod sync;

const HELP: &str = "\
usage: tts-dx <command> [flags] [args]

Commands:
  tts-dx sync [--check] [--out=<path>] <manifest>
                          Generate typed .tts/caps.ts capability definitions
  tts-dx --help | -h    Print this subcommand help summary
  tts-dx --version      Print the 40-character build commit hash";

const USAGE: &str =
    "usage: tts-dx sync [--check] [--out=<path>] <manifest> | tts-dx --help | tts-dx --version";

pub fn cli(arguments: &[OsString]) -> i32 {
    match arguments.first().and_then(|command| command.to_str()) {
        Some("sync") => sync::cli(&arguments[1..]),
        Some("--help" | "-h") if arguments.len() == 1 => {
            println!("{HELP}");
            0
        }
        Some("--version") if arguments.len() == 1 => {
            println!("{}", env!("TTS_COMMIT"));
            0
        }
        _ => {
            eprintln!("{USAGE}");
            2
        }
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use tts_engine as _;
    use tts_kernel as _;

    use super::cli;

    fn args(items: &[&str]) -> Vec<OsString> {
        items.iter().map(OsString::from).collect()
    }

    #[test]
    fn version_and_help_exit_zero() {
        assert_eq!(cli(&args(&["--version"])), 0);
        assert_eq!(cli(&args(&["--help"])), 0);
        assert_eq!(cli(&args(&["-h"])), 0);
    }

    #[test]
    fn missing_unknown_and_extra_arguments_exit_two() {
        assert_eq!(cli(&[]), 2);
        assert_eq!(cli(&args(&["sync"])), 2);
        assert_eq!(cli(&args(&["--bogus"])), 2);
        assert_eq!(cli(&args(&["--version", "extra"])), 2);
        assert_eq!(cli(&args(&["--help", "extra"])), 2);
    }
}
