//! Native `tts test` unit test runner (`contract/contract.md` §1, §10.3).

use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::region::{self, Region};
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

use crate::compiler::bundle::display_path_from;
use crate::compiler::{compile_test_file, typecheck_files};
use crate::engine::interp::{Machine, Step};

const DEFAULT_CAP: usize = 4_194_304;
const DEFAULT_ALLOC: usize = 1_048_576;
const DEFAULT_DEPTH: u32 = 10_000;
const DEFAULT_FUEL: i64 = 100_000_000;

struct TestOptions {
    cap: usize,
    alloc: usize,
    depth: u32,
    fuel: i64,
    jobs: usize,
    filter: Option<String>,
    typecheck: bool,
    compare_node: bool,
    json: bool,
    targets: Vec<PathBuf>,
}

impl Default for TestOptions {
    fn default() -> Self {
        Self {
            cap: DEFAULT_CAP,
            alloc: DEFAULT_ALLOC,
            depth: DEFAULT_DEPTH,
            fuel: DEFAULT_FUEL,
            jobs: 1,
            filter: None,
            typecheck: true,
            compare_node: false,
            json: false,
            targets: Vec::new(),
        }
    }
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

fn parse_args(arguments: &[OsString]) -> Result<TestOptions, String> {
    let mut opts = TestOptions::default();
    let mut seen_jobs = false;
    for arg in arguments {
        let s = arg
            .to_str()
            .ok_or_else(|| "invalid non-UTF-8 argument to tts test".to_string())?;
        if let Some(v) = s.strip_prefix("--cap=") {
            let n = parse_pos_u64(v, s)?;
            opts.cap = usize::try_from(n).map_err(|_| format!("{s}: cap out of range"))?;
        } else if let Some(v) = s.strip_prefix("--alloc=") {
            let n = parse_pos_u64(v, s)?;
            opts.alloc = usize::try_from(n).map_err(|_| format!("{s}: alloc out of range"))?;
        } else if let Some(v) = s.strip_prefix("--depth=") {
            let n = parse_pos_u64(v, s)?;
            opts.depth = u32::try_from(n).map_err(|_| format!("{s}: depth out of range"))?;
        } else if let Some(v) = s.strip_prefix("--fuel=") {
            let n = parse_pos_u64(v, s)?;
            opts.fuel = i64::try_from(n).map_err(|_| format!("{s}: fuel out of range"))?;
        } else if let Some(v) = s.strip_prefix("--jobs=") {
            if seen_jobs {
                return Err(format!("{s}: --jobs specified more than once"));
            }
            seen_jobs = true;
            opts.jobs = v
                .parse::<usize>()
                .ok()
                .filter(|&n| {
                    !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()) && (1..=64).contains(&n)
                })
                .ok_or_else(|| format!("{s}: --jobs must be an integer from 1 to 64"))?;
        } else if let Some(v) = s.strip_prefix("--filter=") {
            opts.filter = Some(v.to_string());
        } else if s == "--no-typecheck" {
            opts.typecheck = false;
        } else if s == "--compare-node" {
            opts.compare_node = true;
        } else if s == "--json" {
            opts.json = true;
        } else if s.starts_with('-') {
            return Err(format!("{s}: not a flag of tts test"));
        } else {
            opts.targets.push(PathBuf::from(arg));
        }
    }
    if opts.targets.is_empty() {
        return Err(
            "usage: tts test [--cap=<bytes>] [--alloc=<bytes>] [--depth=<n>] [--fuel=<n>] [--jobs=<n>] [--filter=<substr>] [--no-typecheck] [--compare-node] [--json] <file.ts | dir>..."
                .to_string(),
        );
    }
    Ok(opts)
}

fn walk_dir_sorted(
    dir: &Path,
    seen: &mut HashSet<PathBuf>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| format!("{}: {e}", dir.display()))?;
        entries.push(entry.path());
    }
    entries.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    for path in entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if name == ".git" || name == "node_modules" {
            continue;
        }
        let meta = fs::metadata(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        if meta.is_dir() {
            walk_dir_sorted(&path, seen, out)?;
        } else if meta.is_file() && name.ends_with(".test.ts") {
            let key = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if seen.insert(key) {
                out.push(path);
            }
        }
    }
    Ok(())
}

fn discover_files(targets: &[PathBuf]) -> Result<Vec<PathBuf>, String> {
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut out: Vec<PathBuf> = Vec::new();
    for target in targets {
        let meta = fs::metadata(target).map_err(|e| format!("{}: {e}", target.display()))?;
        if meta.is_dir() {
            walk_dir_sorted(target, &mut seen, &mut out)?;
        } else if meta.is_file() {
            let is_ts = target
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(".ts"));
            if !is_ts {
                return Err(format!(
                    "{}: test target must be a .ts file or directory",
                    target.display()
                ));
            }
            let key = fs::canonicalize(target).unwrap_or_else(|_| target.clone());
            if seen.insert(key) {
                out.push(target.clone());
            }
        } else {
            return Err(format!(
                "{}: not a regular file or directory",
                target.display()
            ));
        }
    }
    Ok(out)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PassKind {
    True,
    Null,
    Undefined,
}

enum VmOutcome {
    Pass(PassKind),
    FailFalse,
    FailStr(Vec<u16>),
    FailOther(&'static str),
    Fault(End, String),
    Fuel(String),
}

struct CaseResult {
    file: String,
    name: String,
    ok: bool,
    duration_ms: u128,
    error: Option<String>,
}

fn end_name(end: End) -> &'static str {
    match end {
        End::Error => "error",
        End::Memory => "memory",
        End::Stack => "stack",
        End::Unsupported => "unsupported",
        End::Stopped => "stopped",
    }
}

fn value_kind(v: Value) -> &'static str {
    if v.as_number().is_some() {
        return "number";
    }
    match v.tag() {
        Tag::Number => "number",
        Tag::Undefined => "undefined",
        Tag::Null => "null",
        Tag::False | Tag::True => "boolean",
        Tag::Str => "string",
        Tag::Arr => "array",
        Tag::Obj => "object",
        Tag::Map => "Map",
    }
}

fn format_fault_loc(machine: &Machine, program: &Program, fallback_file: &str) -> String {
    if let Some((file, line, col)) = machine.fault_location(program) {
        format!("{file}:{line}:{col}")
    } else {
        format!("{fallback_file}:1:1")
    }
}

fn execute_vm_case(
    program: &Program,
    names: &Names,
    fn_idx: u32,
    norm_file: &str,
    opts: &TestOptions,
    deferred: &mut Vec<Machine>,
) -> (VmOutcome, u128) {
    let spare = program.spare(opts.depth);
    let Some(region) = Region::map(opts.cap, spare) else {
        return (
            VmOutcome::Fault(
                End::Memory,
                format!("{norm_file}:1:1: runtime fault (memory)"),
            ),
            0,
        );
    };
    let meter = Meter::new(opts.cap, opts.alloc);
    let mut machine = Machine::new(region, meter, opts.depth);
    if let Err(end) = machine.start_fn(program, fn_idx, &[]) {
        let loc = format_fault_loc(&machine, program, norm_file);
        if deferred.len() < 128 {
            deferred.push(machine);
        }
        return (
            VmOutcome::Fault(end, format!("{loc}: runtime fault ({})", end_name(end))),
            0,
        );
    }
    let mut fuel = opts.fuel;
    let started = Instant::now();
    let step = machine.run_with_names(program, names, &mut fuel);
    let elapsed = started.elapsed().as_millis();
    let outcome = match step {
        Step::Returned(v) => {
            if v == Value::boolean(true) {
                VmOutcome::Pass(PassKind::True)
            } else if v == Value::NULL {
                VmOutcome::Pass(PassKind::Null)
            } else if v == Value::UNDEFINED {
                VmOutcome::Pass(PassKind::Undefined)
            } else if v == Value::boolean(false) {
                VmOutcome::FailFalse
            } else if v.tag() == Tag::Str {
                VmOutcome::FailStr(machine.region.units(v).to_vec())
            } else {
                VmOutcome::FailOther(value_kind(v))
            }
        }
        Step::Ended(end) => {
            let loc = format_fault_loc(&machine, program, norm_file);
            VmOutcome::Fault(end, format!("{loc}: runtime fault ({})", end_name(end)))
        }
        Step::Paused => {
            let loc = format_fault_loc(&machine, program, norm_file);
            VmOutcome::Fuel(format!("{loc}: exceeded --fuel={} limit", opts.fuel))
        }
    };
    if deferred.len() < 128 {
        deferred.push(machine);
    }
    (outcome, elapsed)
}

const NODE_COMPARE_SCRIPT: &str = r#"
import { pathToFileURL } from "node:url";
const mod = await import(pathToFileURL(process.env.TTS_TEST_FILE).href);
const fn = mod[process.env.TTS_TEST_FN];
let out;
try {
  const v = fn();
  if (v === true) out = "true";
  else if (v === null) out = "null";
  else if (v === undefined) out = "undefined";
  else if (v === false) out = "false";
  else if (typeof v === "string") {
    const units = [];
    for (let i = 0; i < v.length; i += 1) units.push(v.charCodeAt(i));
    out = "str:" + units.join(",");
  } else {
    out = "other:" + typeof v;
  }
} catch (e) {
  const isStack = e instanceof RangeError && /call stack/i.test(String(e.message));
  out = isStack ? "throw:stack" : "throw:error";
}
process.stdout.write(out);
"#;

fn compare_with_node(abs_file: &Path, fn_name: &str, vm: &VmOutcome) -> Result<(), String> {
    let output = Command::new("node")
        .args(["--input-type=module", "-e", NODE_COMPARE_SCRIPT])
        .env("TTS_TEST_FILE", abs_file)
        .env("TTS_TEST_FN", fn_name)
        .output()
        .map_err(|e| format!("failed to run node for --compare-node: {e}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "Node 24 runner failed ({}): {}",
            output.status,
            stderr.trim()
        ));
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let matched = match vm {
        VmOutcome::Pass(PassKind::True) => raw == "true",
        VmOutcome::Pass(PassKind::Null) => raw == "null",
        VmOutcome::Pass(PassKind::Undefined) => raw == "undefined",
        VmOutcome::FailFalse => raw == "false",
        VmOutcome::FailStr(units) => {
            if let Some(rest) = raw.strip_prefix("str:") {
                if rest.is_empty() {
                    units.is_empty()
                } else {
                    let parsed: Option<Vec<u16>> =
                        rest.split(',').map(|p| p.parse::<u16>().ok()).collect();
                    parsed.as_deref() == Some(units.as_slice())
                }
            } else {
                false
            }
        }
        VmOutcome::FailOther(_) => raw.starts_with("other:"),
        VmOutcome::Fault(End::Error, _) => raw == "throw:error",
        VmOutcome::Fault(End::Stack, _) => raw == "throw:stack",
        VmOutcome::Fault(End::Memory | End::Unsupported | End::Stopped, _) | VmOutcome::Fuel(_) => {
            false
        }
    };
    if matched {
        Ok(())
    } else {
        let vm_desc = match vm {
            VmOutcome::Pass(PassKind::True) => "true".to_string(),
            VmOutcome::Pass(PassKind::Null) => "null".to_string(),
            VmOutcome::Pass(PassKind::Undefined) => "undefined".to_string(),
            VmOutcome::FailFalse => "false".to_string(),
            VmOutcome::FailStr(u) => format!("string({:?})", String::from_utf16_lossy(u)),
            VmOutcome::FailOther(k) => format!("other({k})"),
            VmOutcome::Fault(e, _) => format!("fault({})", end_name(*e)),
            VmOutcome::Fuel(_) => "fuel".to_string(),
        };
        Err(format!(
            "Node 24 parity mismatch: tts={vm_desc}, node={raw}"
        ))
    }
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{0008}' => out.push_str("\\b"),
            '\u{000C}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn emit_summary(results: &[CaseResult], suite_ok: bool, json: bool) -> (usize, usize) {
    let passed = results.iter().filter(|r| r.ok).count();
    let failed = results.len() - passed;
    let ok = suite_ok && failed == 0;
    if json {
        let mut line = String::with_capacity(128 + results.len() * 96);
        let _ = write!(
            line,
            "{{\"ok\":{ok},\"passed\":{passed},\"failed\":{failed},\"results\":["
        );
        for (idx, r) in results.iter().enumerate() {
            if idx > 0 {
                line.push(',');
            }
            line.push_str("{\"file\":");
            push_json_str(&mut line, &r.file);
            line.push_str(",\"name\":");
            push_json_str(&mut line, &r.name);
            let _ = write!(line, ",\"ok\":{},\"durationMs\":{}", r.ok, r.duration_ms);
            if !r.ok {
                let err_msg = r
                    .error
                    .as_deref()
                    .filter(|m| !m.is_empty())
                    .unwrap_or("test failed");
                line.push_str(",\"error\":");
                push_json_str(&mut line, err_msg);
            }
            line.push('}');
        }
        line.push_str("]}");
        println!("{line}");
    } else {
        for r in results {
            if r.ok {
                println!("PASS {} :: {} ({}ms)", r.file, r.name, r.duration_ms);
            } else {
                let msg = r.error.as_deref().unwrap_or("test failed");
                println!("FAIL {} :: {} ({}ms): {msg}", r.file, r.name, r.duration_ms);
            }
        }
        println!("tts test: {passed} passed, {failed} failed");
    }
    (passed, failed)
}

struct CompiledSuite {
    abs_path: PathBuf,
    norm_file: String,
    program: Program,
    name_table: Vec<Box<[u16]>>,
    test_fns: Vec<(String, u32)>,
}

fn rebuild_names(table: &[Box<[u16]>]) -> Names {
    let mut names = Names::default();
    for units in table {
        names.intern(units);
    }
    names
}

fn run_single_case(
    suite: &CompiledSuite,
    names: &Names,
    fn_name: &str,
    fn_idx: u32,
    opts: &TestOptions,
    deferred: &mut Vec<Machine>,
) -> CaseResult {
    let (vm_out, mut duration_ms) = execute_vm_case(
        &suite.program,
        names,
        fn_idx,
        &suite.norm_file,
        opts,
        deferred,
    );
    let (mut ok, mut error) = match &vm_out {
        VmOutcome::Pass(_) => (true, None),
        VmOutcome::FailFalse => (false, Some("test returned false".to_string())),
        VmOutcome::FailStr(units) => {
            let s = String::from_utf16_lossy(units);
            let msg = if s.is_empty() {
                "test returned empty failure string".to_string()
            } else {
                s
            };
            (false, Some(msg))
        }
        VmOutcome::FailOther(kind) => (
            false,
            Some(format!(
                "test returned invalid verdict ({kind}); expected boolean, string, null, or void"
            )),
        ),
        VmOutcome::Fault(_, msg) | VmOutcome::Fuel(msg) => (false, Some(msg.clone())),
    };
    if opts.compare_node {
        let node_started = Instant::now();
        let cmp_res = compare_with_node(&suite.abs_path, fn_name, &vm_out);
        duration_ms += node_started.elapsed().as_millis();
        if let Err(parity_err) = cmp_res {
            ok = false;
            error = Some(parity_err);
        }
    }
    CaseResult {
        file: suite.norm_file.clone(),
        name: fn_name.to_string(),
        ok,
        duration_ms,
        error,
    }
}

/// CLI entrypoint for `tts test` (`contract/contract.md` §10.3).
pub fn cli(arguments: &[OsString]) -> i32 {
    let opts = match parse_args(arguments) {
        Ok(o) => o,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    let files = match discover_files(&opts.targets) {
        Ok(f) => f,
        Err(msg) => {
            eprintln!("{msg}");
            return 2;
        }
    };
    if files.is_empty() {
        let _ = emit_summary(&[], false, opts.json);
        if !opts.json {
            eprintln!("tts test: no test files discovered");
        }
        return 1;
    }
    if opts.typecheck && !typecheck_files(&files) {
        return 1;
    }
    if !region::reserved() {
        eprintln!(
            "cannot reserve {} bytes of address space for process memory",
            region::RESERVE
        );
        return 2;
    }
    let cwd = env::current_dir().ok();
    let mut suites: Vec<CompiledSuite> = Vec::with_capacity(files.len());
    let mut main_names: Vec<Names> = Vec::with_capacity(files.len());
    let mut total_tests = 0usize;
    for path in &files {
        let mut names = Names::default();
        let (program, test_fns) = match compile_test_file(path, &mut names) {
            Ok(res) => res,
            Err(msg) => {
                eprintln!("{msg}");
                return 2;
            }
        };
        total_tests += test_fns.len();
        let name_table: Vec<Box<[u16]>> = (0..names.count())
            .map(|id| Box::from(names.units(id)))
            .collect();
        let norm_file = display_path_from(path, cwd.as_deref());
        let abs_path = fs::canonicalize(path).unwrap_or_else(|_| path.clone());
        main_names.push(names);
        suites.push(CompiledSuite {
            abs_path,
            norm_file,
            program,
            name_table,
            test_fns,
        });
    }
    if total_tests == 0 {
        let _ = emit_summary(&[], false, opts.json);
        if !opts.json {
            eprintln!("tts test: no test_* functions found");
        }
        return 1;
    }

    let mut cases: Vec<(usize, usize)> = Vec::with_capacity(total_tests);
    for (si, suite) in suites.iter().enumerate() {
        for (ti, (fn_name, _)) in suite.test_fns.iter().enumerate() {
            if let Some(sub) = &opts.filter
                && !fn_name.contains(sub.as_str())
            {
                continue;
            }
            cases.push((si, ti));
        }
    }

    let workers = opts.jobs.clamp(1, 64).min(cases.len());
    let results: Vec<CaseResult> = if workers <= 1 {
        let mut out = Vec::with_capacity(cases.len());
        let mut single_slot = Vec::new();
        for &(si, ti) in &cases {
            let (ref fn_name, fn_idx) = suites[si].test_fns[ti];
            out.push(run_single_case(
                &suites[si],
                &main_names[si],
                fn_name,
                fn_idx,
                &opts,
                &mut single_slot,
            ));
            single_slot.clear();
        }
        out
    } else {
        let next_idx = AtomicUsize::new(0);
        let barrier = std::sync::Barrier::new(workers);
        let suites_ref = &suites;
        let cases_ref = &cases;
        let opts_ref = &opts;
        let batches: Vec<Vec<(usize, CaseResult)>> = std::thread::scope(|scope| {
            let mut handles = Vec::with_capacity(workers);
            for _ in 0..workers {
                let next_ref = &next_idx;
                let bar_ref = &barrier;
                handles.push(scope.spawn(move || {
                    let local_names: Vec<Names> = suites_ref
                        .iter()
                        .map(|s| rebuild_names(&s.name_table))
                        .collect();
                    let mut local_out = Vec::new();
                    let mut deferred = Vec::new();
                    loop {
                        let c_idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if c_idx >= cases_ref.len() {
                            break;
                        }
                        let (si, ti) = cases_ref[c_idx];
                        let (ref fn_name, fn_idx) = suites_ref[si].test_fns[ti];
                        let res = run_single_case(
                            &suites_ref[si],
                            &local_names[si],
                            fn_name,
                            fn_idx,
                            opts_ref,
                            &mut deferred,
                        );
                        local_out.push((c_idx, res));
                    }
                    bar_ref.wait();
                    drop(deferred);
                    local_out
                }));
            }
            handles
                .into_iter()
                .map(|h| h.join().unwrap_or_default())
                .collect()
        });
        let mut ordered: Vec<Option<CaseResult>> = (0..cases.len()).map(|_| None).collect();
        for batch in batches {
            for (c_idx, res) in batch {
                ordered[c_idx] = Some(res);
            }
        }
        ordered.into_iter().flatten().collect()
    };

    let (_, failed) = emit_summary(&results, true, opts.json);
    i32::from(failed > 0)
}
