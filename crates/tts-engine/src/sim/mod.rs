//! User-facing `tts sim` CLI and library interface (`contract.md` §1, §10.1).

mod json_doc;
pub mod manifest_spec;
pub mod runner;
pub mod synth;

use std::ffi::OsString;
use std::path::Path;

pub use self::runner::{SimFailure, SimOptions, SimSummary, run_simulation};

fn parse_args(arguments: &[OsString]) -> Result<(SimOptions, &Path), String> {
    let mut options = SimOptions::default();
    let mut target: Option<&Path> = None;

    for arg in arguments {
        let s = arg
            .to_str()
            .ok_or_else(|| "invalid non-UTF-8 argument to tts sim".to_string())?;
        if let Some(range) = s.strip_prefix("--seeds=") {
            let (a, b) = range
                .split_once("..")
                .ok_or_else(|| format!("{s}: expected --seeds=<start>..<end>"))?;
            let start: u64 = a.parse().map_err(|_| format!("{s}: invalid start seed"))?;
            let end: u64 = b.parse().map_err(|_| format!("{s}: invalid end seed"))?;
            if start > end {
                return Err(format!("{s}: start seed must be <= end seed"));
            }
            options.seed_start = start;
            options.seed_end = end;
        } else if let Some(single) = s.strip_prefix("--seed=") {
            let seed: u64 = single
                .parse()
                .map_err(|_| format!("{s}: invalid seed number"))?;
            options.seed_start = seed;
            options.seed_end = seed;
        } else if let Some(steps_str) = s.strip_prefix("--steps=") {
            let steps: usize = steps_str
                .parse()
                .ok()
                .filter(|&n| n >= 1)
                .ok_or_else(|| format!("{s}: --steps must be a whole number >= 1"))?;
            options.steps = steps;
        } else if s.starts_with("--") {
            return Err(format!("{s}: not a flag of tts sim"));
        } else if target.is_some() {
            return Err("tts sim takes exactly one <file.ts | manifest.json> target".to_string());
        } else {
            target = Some(Path::new(arg));
        }
    }

    let Some(target) = target else {
        return Err(
            "usage: tts sim [--seeds=<start>..<end> | --seed=<n>] [--steps=<n>] <file.ts | manifest.json>"
                .to_string(),
        );
    };
    Ok((options, target))
}

pub fn cli(arguments: &[OsString]) -> i32 {
    let (options, target) = match parse_args(arguments) {
        Ok(parsed) => parsed,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };

    match run_simulation(target, &options, true) {
        Err(refusal) => {
            eprintln!("{refusal}");
            2
        }
        Ok(Ok(summary)) => {
            println!(
                "tts sim: PASS ({} seeds, {} turns, {} misfits rejected, 0 violations)",
                summary.seeds_run, summary.turns_run, summary.misfits_rejected
            );
            0
        }
        Ok(Err(fail)) => {
            eprintln!(
                "tts sim: FAIL at seed {}, step {} on actor {} (fuel={}): {}",
                fail.seed, fail.step, fail.actor, fail.fuel, fail.reason
            );
            eprintln!(
                "reproduce: tts sim --seed={} --steps={} {}",
                fail.seed,
                fail.step.max(1),
                target.display()
            );
            eprintln!("trace ({} lines):", fail.trace.len());
            for line in &fail.trace {
                eprintln!("  {line}");
            }
            1
        }
    }
}
