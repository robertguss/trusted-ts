use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tts::compiler::{TSC_FLAGS, typecheck_files};
use tts_kernel::crypto::sha256_hex;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const TTS: &str = env!("CARGO_BIN_EXE_tts");

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tts-phase2-4-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).expect("create isolated fixture directory");
        Self(path)
    }

    fn write(&self, name: &str, content: &str) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, content).expect("write fixture");
        path
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn reference(files: &[PathBuf]) -> Output {
    run(Command::new(Path::new(ROOT).join("node_modules/.bin/tsc"))
        .args(TSC_FLAGS)
        .args(files)
        .current_dir(ROOT))
}

fn run(command: &mut Command) -> Output {
    command
        .output()
        .unwrap_or_else(|error| panic!("{command:?}: {error}"))
}

fn assert_code(output: &Output, expected: i32, case: &str) {
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{case}\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

fn native(files: &[PathBuf], cwd: &Path, json: bool) -> Output {
    let mut command = Command::new(TTS);
    command
        .env_clear()
        .env("PATH", "")
        .env("HOME", cwd)
        .env("TTS_TOOLCHAIN_DIR", "")
        .current_dir(cwd)
        .arg("check");
    if json {
        command.arg("--json");
    }
    run(command.args(files))
}

fn check_json_error(output: &Output, code: &str) {
    assert_code(output, 1, code);
    assert!(output.stderr.is_empty());
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(text.starts_with(r#"{"ok":false,"diagnostics":["#), "{text}");
    assert!(text.contains(r#""source":"tsc""#), "{text}");
    assert!(text.contains(&format!(r#""code":"{code}""#)), "{text}");
}

fn gather_ts(dir: &Path, files: &mut Vec<PathBuf>) {
    for item in fs::read_dir(dir).expect("enumerate strict programs") {
        let item = item.expect("directory entry");
        let path = item.path();
        if path.is_dir() {
            if !matches!(item.file_name().to_str(), Some("box" | "node_modules")) {
                gather_ts(&path, files);
            }
        } else if path.extension().is_some_and(|ext| ext == "ts") {
            files.push(path);
        }
    }
}

#[test]
fn differential_accepts_strict_corpus_examples_and_simulator_seeds() {
    let fixture = Fixture::new();
    let mut files = Vec::new();
    for folder in ["corpus", "examples"] {
        gather_ts(&Path::new(ROOT).join(folder), &mut files);
    }
    let generator = run(Command::new("node").args([
        "--input-type=module", "-e",
        "import {writeFileSync} from 'node:fs'; import {join} from 'node:path'; import {generate} from './sim/generate.mjs'; for (let s=1; s<=25; s++) for (const {name, text} of generate(s).files) writeFileSync(join(process.argv[1], 'gen-'+s+'-'+name), text);",
    ]).arg(&fixture.0).current_dir(ROOT));
    assert_code(&generator, 0, "generate seeds 1–25");
    gather_ts(&fixture.0, &mut files);
    files.sort();
    assert_code(
        &reference(&files),
        0,
        "strict corpus, examples and generated programs",
    );
    for file in &files {
        assert!(typecheck_files(&[file]), "{}", file.display());
    }
    let entry_points = files
        .into_iter()
        .filter(|file| {
            file.to_string_lossy().ends_with(".test.ts")
                || fs::read_to_string(file)
                    .expect("read strict program")
                    .contains("export const start")
        })
        .collect::<Vec<_>>();
    assert_code(
        &native(&entry_points, &fixture.0, true),
        0,
        "native check of all actor and test entry points",
    );
}

#[test]
fn median_single_file_latency() {
    let fixture = Fixture::new();
    let file = fixture.write("actor.ts", "export const start = 0; export function handle(s: number, m: number): [number, number] { return [s + m, m]; }");
    let mut in_process = Vec::new();
    let mut cli = Vec::new();
    for _ in 0..25 {
        let files = std::slice::from_ref(&file);
        let started = Instant::now();
        assert!(typecheck_files(files));
        in_process.push(started.elapsed());
        let started = Instant::now();
        let output = native(files, &fixture.0, false);
        cli.push(started.elapsed());
        assert_code(&output, 0, "timed actor");
    }
    in_process.sort();
    cli.sort();
    eprintln!("median in-process {:?}, CLI {:?}", in_process[12], cli[12]);
    assert!(in_process[12] < Duration::from_millis(5), "{in_process:?}");
    assert!(cli[12] < Duration::from_millis(25), "{cli:?}");
}

#[test]
fn differential_rejects_strict_type_errors() {
    let fixture = Fixture::new();
    fixture.write(
        "lib.ts",
        "export function value(n: number): string { return String(n); }",
    );
    let cases = [
        (
            "implicit parameter",
            "TS7006",
            "function bad(x): number { return x; }",
        ),
        (
            "implicit evolving array",
            "TS7034",
            "function bad(): unknown { const a = []; return a; }",
        ),
        (
            "null string",
            "TS2322",
            "function bad(): string { const s: string = null; return s; }",
        ),
        (
            "undefined number",
            "TS2322",
            "function bad(): number { const n: number = undefined; return n; }",
        ),
        (
            "array index",
            "TS2322",
            "function bad(a: number[]): number { return a[0]; }",
        ),
        (
            "string index",
            "TS18048",
            "function bad(s: string): string { return s[0].toUpperCase(); }",
        ),
        (
            "tuple index",
            "TS2493",
            "function bad(a: [number, string]): string { return a[2]; }",
        ),
        (
            "negative tuple index",
            "TS2493",
            "function bad(a: [number, string]): string { return a[-1]; }",
        ),
        (
            "dynamic tuple index",
            "TS2322",
            "function bad(a: [number, number], i: number): number { return a[i]; }",
        ),
        (
            "open indexing",
            "TS2322",
            "function bad(a: Record<string, number>, k: string): number { return a[k]; }",
        ),
        (
            "optional literal",
            "TS2375",
            "function bad(): number { const a: { opt?: number } = { opt: undefined }; return a.opt ?? 0; }",
        ),
        (
            "optional write",
            "TS2412",
            "function bad(a: { opt?: number }): number { a.opt = undefined; return a.opt ?? 0; }",
        ),
        (
            "excess property",
            "TS2353",
            "function bad(): number { const a: { a: number } = { a: 1, extra: 2 }; return a.a; }",
        ),
        (
            "excess discriminant",
            "TS2353",
            "function bad(): number { const a: { kind: 'a'; a: number } | { kind: 'b'; b: string } = { kind: 'a', a: 1, extra: 2 }; return 0; }",
        ),
        (
            "bad index signature",
            "TS2322",
            "function bad(): number { const a: Record<string, number> = { a: 'x' }; return 0; }",
        ),
        (
            "readonly property",
            "TS2540",
            "function bad(a: { readonly n: number }): number { a.n = 1; return a.n; }",
        ),
        (
            "readonly push",
            "TS2339",
            "function bad(a: readonly number[]): number { return a.push(1); }",
        ),
        (
            "readonly array index",
            "TS2542",
            "function bad(a: readonly number[]): number { a[0] = 1; return 0; }",
        ),
        (
            "readonly tuple index",
            "TS2542",
            "function bad(a: readonly [number]): number { a[0] = 1; return 0; }",
        ),
        (
            "readonly to mutable",
            "TS4104",
            "function bad(a: readonly number[]): number[] { return a; }",
        ),
        (
            "unknown catch",
            "TS18046",
            "function bad(): string { try { throw 'err'; } catch (e) { return e.message; } }",
        ),
        (
            "disjoint strict equals",
            "TS2367",
            "function bad(n: number, s: string): boolean { return n === s; }",
        ),
        (
            "disjoint asserted string",
            "TS2367",
            "function bad(): boolean { return 1 === ('a' as string); }",
        ),
        (
            "typeof retains null",
            "TS18048",
            "function bad(x: { a: number } | null): number { if (typeof x === 'object') return x.a; return 0; }",
        ),
        (
            "loop back edge",
            "TS18048",
            "function bad(limit: number): number { let x: { next: null } | null = { next: null }; let i = 0; while (i < limit) { const next = x.next; x = next; i++; } return i; }",
        ),
        (
            "loop mutation",
            "TS18048",
            "function bad(x: { next: null } | null): number { while (x !== null) { x = x.next; return x.next; } return 0; }",
        ),
        (
            "missing return",
            "TS2355",
            "function bad(b: boolean): number { if (b) return 1; }",
        ),
        (
            "missing async return",
            "TS2355",
            "async function bad(b: boolean): Promise<number> { if (b) return 1; }",
        ),
        (
            "different brands",
            "TS2322",
            "type P = string & { readonly __label?: 'pii' }; type S = string & { readonly __label?: 'secret' }; function bad(p: P): S { return p; }",
        ),
        (
            "generic interface",
            "TS2322",
            "interface Box<T> { value: T } function bad(): Box<number> { return { value: 'x' }; }",
        ),
        (
            "generic alias",
            "TS2322",
            "type Box<T> = { value: T }; function bad(): Box<string> { return { value: 3 }; }",
        ),
        (
            "capability argument",
            "TS2345",
            "interface Caps { read(req: { key: string }): Promise<number> } async function bad(caps: Caps): Promise<number> { return await caps.read({ key: 2 }); }",
        ),
        (
            "async payload",
            "TS2322",
            "async function bad(): Promise<number> { return Promise.resolve('x'); }",
        ),
        (
            "import argument",
            "TS2345",
            "import { value } from './lib.ts'; function bad(): string { return value('x'); }",
        ),
        (
            "import result",
            "TS2322",
            "import { value } from './lib.ts'; function bad(): number { return value(0); }",
        ),
        (
            "const assignment",
            "TS2588",
            "function bad(): number { const x = 1; x = 2; return x; }",
        ),
        (
            "parenthesized optional chain",
            "TS18048",
            "function bad(x: { a: { b: number } } | null): number { return (x?.a).b; }",
        ),
    ];
    for (name, code, source) in cases {
        let path = fixture.write("actor.ts", &format!("{source}\nexport const start = 0;\nexport function handle(s: number, m: number): [number, number] {{ return [s, m]; }}\n"));
        let files = &[path];
        assert_code(&reference(files), 1, name);
        assert!(!typecheck_files(files), "{name}");
        let output = native(files, &fixture.0, false);
        assert_code(&output, 1, name);
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(code),
            "{name}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        check_json_error(&native(files, &fixture.0, true), code);
    }
}

#[test]
fn native_empty_arrays_and_phantom_brands_are_stricter() {
    let fixture = Fixture::new();
    for (code, source) in [
        (
            "TS7034",
            "function f(): number { const a = []; return a.length; }",
        ),
        (
            "TS2322",
            "function f(s: string): string & { readonly __label?: 'pii' } { return s; }",
        ),
    ] {
        let path = fixture.write("actor.ts", &format!("{source}\nexport const start = 0;\nexport function handle(s: number, m: number): [number, number] {{ return [s, m]; }}\n"));
        assert_code(&reference(std::slice::from_ref(&path)), 0, code);
        assert!(!typecheck_files(std::slice::from_ref(&path)), "{code}");
        check_json_error(&native(&[path], &fixture.0, true), code);
    }
}

#[test]
fn release_formula_and_untrusted_zip_verification() {
    let fixture = Fixture::new();
    let tag = "v0.26.7";
    let targets = [
        "aarch64-apple-darwin",
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
    ];
    let entries = targets.map(|target| {
        let archive = format!("trusted-ts-{tag}-{target}.tar.gz");
        fixture.write(&archive, target);
        (sha256_hex(target.as_bytes()), archive)
    });
    let sums = entries
        .iter()
        .map(|(sha, archive)| format!("{sha}  {archive}\n"))
        .collect::<String>();
    fixture.write("SHA256SUMS", &sums);
    let render = || {
        run(Command::new("sh")
            .arg("scripts/render-release-formula.sh")
            .args([tag])
            .arg(&fixture.0)
            .current_dir(ROOT))
    };
    assert_code(&render(), 0, "render release formula");
    let formula = fs::read_to_string(fixture.0.join("trusted-ts.rb")).expect("rendered formula");
    assert!(!formula.contains("REPLACE_WITH_"));
    assert!(formula.contains(r#"version "0.26.7""#));
    for (sha, _) in entries {
        assert!(formula.contains(&format!(r#"sha256 "{sha}""#)));
    }
    fixture.write(
        "SHA256SUMS",
        &sums.lines().skip(1).collect::<Vec<_>>().join("\n"),
    );
    assert_code(&render(), 1, "missing release archive digest");
    let untrusted = fixture.write("untrusted.zip", "wrong digest");
    let failed = run(Command::new("sh")
        .arg("scripts/package-toolchain.sh")
        .arg("--target=x86_64-unknown-linux-gnu")
        .arg(format!("--out={}", fixture.0.display()))
        .arg(format!("--z3-zip={}", untrusted.display()))
        .current_dir(ROOT));
    assert_code(&failed, 1, "reject an unpinned Z3 ZIP");
    assert!(String::from_utf8_lossy(&failed.stderr).contains("SHA-256 mismatch"));
    assert!(!fixture.0.join("z3-x86_64-unknown-linux-gnu").exists());
}

#[test]
fn default_install_without_solver_manifest_only_accepts_legacy_tags() {
    let host = run(Command::new("rustc").arg("-vV"));
    let host = std::str::from_utf8(&host.stdout).unwrap();
    let target = host.lines().find_map(|s| s.strip_prefix("host: ")).unwrap();
    for (tag, expected) in [("v0.26.0", 0), ("v0.26.1", 1)] {
        let fixture = Fixture::new();
        let pkg = format!("trusted-ts-{tag}-{target}");
        fs::create_dir(fixture.0.join(&pkg)).unwrap();
        for bin in ["tts", "tts-box"] {
            fixture.write(&format!("{pkg}/{bin}"), "#!/bin/sh\necho test-version\n");
        }
        let archive = format!("{pkg}.tar.gz");
        assert_code(
            &run(Command::new("tar")
                .current_dir(&fixture.0)
                .args(["-czf", &archive, &pkg])),
            0,
            tag,
        );
        let digest = sha256_hex(&fs::read(fixture.0.join(&archive)).unwrap());
        fixture.write("SHA256SUMS", &format!("{digest}  {archive}\n"));
        let output = run(Command::new("sh")
            .arg(Path::new(ROOT).join("scripts/install.sh"))
            .args([
                format!("--version={tag}"),
                format!("--base-url=file://{}", fixture.0.display()),
                format!("--dir={}/bin", fixture.0.display()),
                format!("--toolchain-dir={}/toolchain", fixture.0.display()),
            ]));
        assert_code(&output, expected, tag);
        assert_eq!(fixture.0.join("bin/tts").exists(), expected == 0);
        assert!(!fixture.0.join("toolchain").exists());
        if expected != 0 {
            assert!(String::from_utf8_lossy(&output.stderr).contains("TOOLCHAIN_SHA256SUMS"));
        }
    }
}

#[test]
fn accepts_contextual_collections_and_flow_through_early_exits() {
    let fixture = Fixture::new();
    fixture.write(
        "schema.ts",
        r#"
export interface Box<T> { readonly value: T }
export type Label = { readonly __label?: "sample" };
export function counter(n = 0): number { return n + 1; }
"#,
    );
    let file = fixture.write("actor.ts", r#"
import { counter, type Box, type Label } from "./schema.ts";
interface Named<T> extends Box<T> { name?: string | undefined }
type Chain<T> = { value: T; next?: Chain<T> };
type Tagged = string & Label;
type Deep = Tagged & { readonly __label?: "secondary" };
type Event = { kind: "count"; n: number } | { kind: "name"; str: string };
type Group = { event: Event };
type Tag = `item:${string}`;
type Pair = readonly [n: number, name?: string];

function inspect(g: Group): number {
  if (g.event.kind !== "count") return g.event.str.length;
  return g.event.n;
}

function exhaust(g: Group): number {
  switch (g.event.kind) {
    case "count": return g.event.n;
    case "name": return g.event.str.length;
  }
}

function find(x: unknown): unknown {
  try { throw x; }
  catch (e) {
    if (typeof e !== "object" || e === null || !("message" in e)) return undefined;
    return e.message;
  }
}

function collections(x: unknown, readonly: readonly number[], pairs: ReadonlyMap<string, number>, unique: ReadonlySet<string>): number {
  const m: Map<string, number> = new Map();
  const s: Set<string> = new Set();
  for (const [k, v] of pairs) { m.set(k, v); }
  for (const k of unique) { s.add(k); }
  const tags = Array.from(s.keys());
  const extra = Object.fromEntries(m.entries());
  const entries = Object.entries({ hi: 2 });
  const values = Object.values({ hi: 2 });
  const keys = Object.keys({ hi: 2 });
  const sum = readonly.reduceRight((acc, n) => acc + n, 0);
  const arr = readonly.toSorted((a, b) => a - b).map((n, i) => [n, i]).flatMap(xs => xs);
  let total = sum;
  for (const value of arr) {
    if (value === 0) continue;
    if (value < 0) break;
    total += value;
  }
  if (Array.isArray(x)) {
    for (const value of x) {
      if (typeof value === "number") total += value;
    }
  }
  return total + tags.length + keys.length + entries.length + values.length + (extra.hi ?? 0);
}

function shape(n: number, deep: Deep, box: Named<number>, chain: Chain<number>): Tagged {
  const t: Tag = "item:good";
  const tuple: Pair = [n, t];
  const [first, second = "fallback"] = tuple;
  const { name = second, ...rest } = box;
  const copy: Named<number> = { ...rest, name };
  copy.name = undefined;
  let value = first;
  let input = name;
  [value, input] = [chain.next?.value ?? 0, copy.name ?? "absent"];
  ({ value } = { value: 1 });
  do { value++; } while (value < 0);
  if (value + input.length < 0) { throw new RangeError("value"); }
  return deep;
}

function strings(text: string): string {
  const regex = new RegExp("hello");
  const result = text.match(regex);
  const matched = result === null ? "" : result[0];
  const code = text.codePointAt(0) ?? 32;
  const object = Object.assign({ matched }, { code });
  return (regex.test(text) ? matched : text.trim()).padEnd(3, ".") + object.code.toFixed(0);
}

export const start: number = 0;
export function handle(s: number, m: number): [number, number] {
  return [s, counter(m)];
}
"#);
    assert_code(
        &reference(std::slice::from_ref(&file)),
        0,
        "contextual collections and control flow",
    );
    assert!(typecheck_files(&[file]));
}

#[test]
fn rejects_a_promise_cycle_before_unwrapping_it() {
    let fixture = Fixture::new();
    let file = fixture.write("cycle.ts", "type Recursive = Promise<Recursive>; async function wait(p: Recursive): Promise<number> { return await p; }");
    assert!(!typecheck_files(std::slice::from_ref(&file)));
    check_json_error(&native(&[file], &fixture.0, true), "TS2456");
}
