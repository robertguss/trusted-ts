#[path = "common/boxes.rs"]
mod boxes;

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio, id};
use std::thread::sleep;
use std::time::{Duration, Instant};

use boxes::{BOX, PLAIN, beside, changed, copied, fresh, installed, installing, node, npm, pack};

const _: &str = env!("CARGO_BIN_EXE_tts");
const APPROVED: &str = "d564bf03a6a2aa7c147bcd20aea5e12c20d282df8ec271c0235cbc21e59d900c\n";

fn refused(source: &Path, reason: &str) {
    let folder = fresh("boxes").join("b");
    let output = installing(source, &folder).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(
        error.starts_with("tts-box: ") && error.contains(reason),
        "{error}"
    );
    assert!(output.stdout.is_empty());
    assert_eq!(fs::read_dir(folder.parent().unwrap()).unwrap().count(), 0);
}

struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Session {
    fn start(folder: &Path) -> Session {
        let mut command = Command::new(BOX);
        command.arg("run").arg(id().to_string()).arg(folder);
        command.arg("--").arg(node()).arg(folder.join("entry.mjs"));
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        Session {
            child,
            input,
            output,
        }
    }

    fn ask(&mut self, call: &str) -> String {
        writeln!(self.input.as_mut().unwrap(), "{call}").unwrap();
        let mut answer = String::new();
        self.output.read_line(&mut answer).unwrap();
        answer.trim_end().to_string()
    }

    fn end(mut self) -> (Option<i32>, String) {
        drop(self.input.take());
        let mut printed = String::new();
        let mut error = self.child.stderr.take().unwrap();
        error.read_to_string(&mut printed).unwrap();
        (self.child.wait().unwrap().code(), printed)
    }
}

#[test]
fn an_installed_box_answers_a_call_under_an_empty_grant() {
    let source = Path::new(PLAIN).join("box");
    let repacked = fresh("repack");
    npm(&repacked, &["pack", &format!("{PLAIN}/package")]);
    assert_eq!(
        fs::read(repacked.join("plain-1.0.0.tgz")).unwrap(),
        fs::read(source.join("plain-1.0.0.tgz")).unwrap(),
        "examples/boxes/plain/box holds a stale package file"
    );

    let folder = installed(&source);
    assert_eq!(
        fs::read_to_string(beside(&folder, ".stamp")).unwrap(),
        APPROVED
    );
    assert!(!beside(&folder, ".staging").exists());
    let mut session = Session::start(&folder);
    assert_eq!(
        session.ask(r#"{"id":1,"fn":"double","args":[21]}"#),
        r#"{"id":1,"reply":42}"#
    );
    assert_eq!(session.end().0, Some(0));

    let other = installed(&changed(&source, "package-lock.json", "\n}\n", "\n}\n\n"));
    let stamp = fs::read_to_string(beside(&other, ".stamp")).unwrap();
    assert_eq!(stamp.len(), APPROVED.len());
    assert_ne!(stamp, APPROVED);
}

#[test]
fn a_box_calls_only_a_function_its_package_exports() {
    let source = pack(
        "kinds",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            "console.log('loading');
process.stdout.write('more\\n');
let calls = 0;
export const count = () => ++calls;
export const value = 5;
export const big = () => 1n;
export const cycle = () => { const held = {}; held.self = held; return held; };
export const nothing = () => undefined;
export const later = async (given) => given + 1;
export const fails = () => { throw new Error('boom'); };
export const rejects = async () => { throw 'plain'; };
",
        )],
    );
    let folder = installed(&source);
    let mut session = Session::start(&folder);
    let mut asked = 0;
    let mut ask = |name: &str, arguments: &str| {
        asked += 1;
        let call = format!(r#"{{"id":{asked},"fn":"{name}","args":{arguments}}}"#);
        let answer = session.ask(&call);
        let (start, rest) = answer.split_at(answer.find(',').unwrap() + 1);
        assert_eq!(start, format!(r#"{{"id":{asked},"#));
        rest.trim_end_matches('}').to_string()
    };
    for name in ["constructor", "__proto__", "toString", "missing", "value"] {
        assert_eq!(ask(name, "[]"), r#""error":"no_function""#, "{name}");
    }
    assert_eq!(ask("count", "[]"), r#""reply":1"#);
    for name in ["big", "cycle", "nothing"] {
        assert_eq!(ask(name, "[]"), r#""error":"bad_value""#, "{name}");
    }
    assert_eq!(ask("later", "[5]"), r#""reply":6"#);
    assert_eq!(ask("fails", "[]"), r#""error":"threw","text":"boom""#);
    assert_eq!(ask("rejects", "[]"), r#""error":"threw""#);
    assert_eq!(ask("count", "[]"), r#""reply":2"#);
    let (status, printed) = session.end();
    assert_eq!(status, Some(0));
    assert_eq!(printed, "loading\nmore\n");

    let mut session = Session::start(&folder);
    writeln!(
        session.input.as_mut().unwrap(),
        r#"{{"id":"1","fn":"count","args":[]}}"#
    )
    .unwrap();
    let mut rest = String::new();
    session.output.read_to_string(&mut rest).unwrap();
    assert_eq!(rest, "");
    assert_eq!(session.child.wait().unwrap().code(), Some(1));
}

#[test]
fn a_box_finds_a_function_on_the_default_export_and_gets_no_command_link() {
    let source = pack(
        "old",
        r#","main":"index.js","bin":{"old":"cli.js"}"#,
        &[
            (
                "index.js",
                "const api = {};
api['tw' + 'ice'] = function (given) { return this === api ? given * 2 : -1; };
module.exports = api;
",
            ),
            ("cli.js", "#!/usr/bin/env node\n"),
        ],
    );
    let folder = installed(&source);
    assert!(folder.join("node_modules/old/cli.js").exists());
    assert!(!folder.join("node_modules/.bin").exists());
    let mut session = Session::start(&folder);
    assert_eq!(
        session.ask(r#"{"id":7,"fn":"twice","args":[4]}"#),
        r#"{"id":7,"reply":8}"#
    );
    assert_eq!(
        session.ask(r#"{"id":8,"fn":"hasOwnProperty","args":["twice"]}"#),
        r#"{"id":8,"error":"no_function"}"#
    );
}

#[test]
fn an_install_runs_no_script_of_a_package() {
    let marks = r#"echo ran >> \"$INIT_CWD/marker\""#;
    let scripts = format!(
        r#","scripts":{{"preinstall":"{marks}","install":"{marks}","postinstall":"{marks}"}}"#
    );
    let source = pack(
        "planted",
        &scripts,
        &[("index.js", ""), ("binding.gyp", "{}")],
    );
    let folder = installed(&source);
    assert!(folder.join("node_modules/planted/binding.gyp").exists());
    assert!(!folder.join("node_modules/planted/build").exists());
    assert!(!folder.join("marker").exists());

    let unlocked = copied(&source);
    npm(&unlocked, &["ci"]);
    assert_eq!(
        fs::read_to_string(unlocked.join("marker")).unwrap(),
        "ran\nran\nran\n"
    );
}

#[test]
fn an_install_refuses_a_source_it_cannot_trust() {
    let source = Path::new(PLAIN).join("box");
    let lock = "package-lock.json";
    refused(
        &changed(
            &source,
            lock,
            r#""integrity": "sha512-"#,
            r#""integrity": "sha1-"#,
        ),
        "has no sha512 integrity",
    );
    refused(
        &changed(&source, lock, r#""integrity""#, r#""checked""#),
        "has no sha512 integrity",
    );
    refused(
        &changed(
            &source,
            lock,
            r#""lockfileVersion": 3"#,
            r#""lockfileVersion": 2"#,
        ),
        "lockfileVersion 3",
    );
    refused(&changed(&source, lock, "{", "{{"), "not valid JSON");
    let second = r#""dependencies": { "other": "1.0.0","#;
    refused(
        &changed(&source, "package.json", r#""dependencies": {"#, second),
        "exactly one package",
    );
    let developer = r#""devDependencies": {}, "dependencies": {"#;
    refused(
        &changed(&source, "package.json", r#""dependencies": {"#, developer),
        "may not have devDependencies",
    );
    refused(&fresh("empty"), "package.json");

    let folder = installed(&source);
    let again = installing(&source, &folder).output().unwrap();
    assert_eq!(again.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&again.stderr).contains("already exists"));

    let prefix = fresh("prefix");
    let (bin, old) = (prefix.join("bin"), prefix.join("lib/node_modules/npm"));
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&old).unwrap();
    if fs::hard_link(node(), bin.join("node")).is_err() {
        fs::copy(node(), bin.join("node")).unwrap();
    }
    fs::write(old.join("package.json"), r#"{"version":"11.9.3"}"#).unwrap();
    let path = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());
    let target = fresh("boxes").join("b");
    let output = installing(&source, &target)
        .env("PATH", path)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.contains("npm 11.9.3 is older than 11.10"), "{error}");
    assert!(!target.exists());
}

fn staged(folder: &Path) -> PathBuf {
    let held = beside(folder, ".staging").join("box");
    let started = Instant::now();
    while !held.join("package-lock.json").exists() {
        assert!(
            started.elapsed() < Duration::from_secs(60),
            "nothing staged"
        );
        sleep(Duration::from_millis(1));
    }
    held
}

#[test]
fn an_install_that_is_killed_leaves_no_box_and_the_next_one_works() {
    let source = Path::new(PLAIN).join("box");
    let folder = fresh("boxes").join("b");
    let mut first = installing(&source, &folder).spawn().unwrap();
    staged(&folder);
    first.kill().unwrap();
    first.wait().unwrap();
    assert!(!folder.exists());
    assert!(beside(&folder, ".staging").exists());

    let output = installing(&source, &folder).output().unwrap();
    assert_eq!(output.status.code(), Some(0));
    assert!(folder.join("node_modules/plain/index.js").exists());
    assert!(!beside(&folder, ".staging").exists());
}

#[test]
fn an_install_follows_no_link_left_in_its_staging_folder() {
    let source = Path::new(PLAIN).join("box");
    let folder = fresh("boxes").join("b");
    let outside = fresh("outside").join("kept");
    fs::write(&outside, "outside").unwrap();
    let mut running = installing(&source, &folder).spawn().unwrap();
    symlink(&outside, staged(&folder).join("entry.mjs")).unwrap();
    assert_eq!(running.wait().unwrap().code(), Some(0));
    assert_eq!(fs::read_to_string(&outside).unwrap(), "outside");
    let entry = fs::symlink_metadata(folder.join("entry.mjs")).unwrap();
    assert!(entry.is_file());
    assert!(
        fs::read_to_string(folder.join("entry.mjs"))
            .unwrap()
            .starts_with("import ")
    );
}

fn sha256(bytes: &[u8]) -> String {
    let mut child = Command::new("sha256sum")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(bytes).unwrap();
    let out = String::from_utf8(child.wait_with_output().unwrap().stdout).unwrap();
    out.split(' ').next().unwrap().to_string()
}

fn adding(args: &[&str]) -> Command {
    let mut command = Command::new(BOX);
    command.arg("add").args(args).stdin(Stdio::null());
    command
}

fn add_refused(args: &[&str], reason: &str) {
    let output = adding(args).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{args:?}: {error}");
    assert!(
        error.starts_with("tts-box: ") && error.contains(reason),
        "{args:?}: {error}"
    );
    assert!(output.stdout.is_empty());
}

#[test]
fn an_install_refuses_an_unpinned_or_escaping_resolved_url() {
    let source = Path::new(PLAIN).join("box");
    let lock = "package-lock.json";
    let from = r#""resolved": "file:plain-1.0.0.tgz","#;

    refused(&changed(&source, lock, from, ""), "has no resolved URL");
    for bad in [
        "http://registry.npmjs.org/plain/-/plain-1.0.0.tgz",
        "https://registry.npmjs.org.evil.example/plain/-/plain-1.0.0.tgz",
        "https://evil.example/plain-1.0.0.tgz",
        "git+https://github.com/owner/plain.git#deadbeef",
        "https://registry.npmjs.org/plain/../../evil.tgz",
        "https://registry.npmjs.org/plain/-/plain-1.0.0.tgz?x=1.tgz",
        "file:../plain-1.0.0.tgz",
        "file:sub/plain-1.0.0.tgz",
        "file:missing-1.0.0.tgz",
    ] {
        let to = format!(r#""resolved": "{bad}","#);
        refused(
            &changed(&source, lock, from, &to),
            "unapproved resolved URL",
        );
    }

    let linked = copied(&source);
    symlink(
        linked.join("plain-1.0.0.tgz"),
        linked.join("linked-1.0.0.tgz"),
    )
    .unwrap();
    let text = fs::read_to_string(linked.join(lock)).unwrap();
    fs::write(
        linked.join(lock),
        text.replacen(from, r#""resolved": "file:linked-1.0.0.tgz","#, 1),
    )
    .unwrap();
    refused(&linked, "unapproved resolved URL");
}

#[test]
fn an_adapter_bridges_a_class_and_buffer_package_and_binds_the_stamp() {
    let built = pack(
        "cipher",
        r#","type":"module","exports":"./index.js""#,
        &[(
            "index.js",
            "export class BoxCipher {
  constructor(prefix) { this.prefix = prefix; }
   seal(input) { return Buffer.from(this.prefix + ':' + input, 'utf8'); }
}
",
        )],
    );
    let source = fresh("adapted-src");
    fs::copy(
        built.join("cipher-1.0.0.tgz"),
        source.join("cipher-1.0.0.tgz"),
    )
    .unwrap();

    let adapter_file = fresh("adapter-hold").join("adapter.mjs");
    let adapter_code = "import { BoxCipher } from 'cipher';
const instance = new BoxCipher('v1');
export function encode(text) {
  const buf = instance.seal(text);
  return { hex: buf.toString('hex'), bytes: buf.length };
}
";
    fs::write(&adapter_file, adapter_code).unwrap();

    let output = adding(&[
        source.to_str().unwrap(),
        "file:cipher-1.0.0.tgz",
        &format!("--adapter={}", adapter_file.display()),
    ])
    .output()
    .unwrap();
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{stderr}");
    let printed_stamp = String::from_utf8(output.stdout).unwrap();
    assert_eq!(printed_stamp.len(), 65);
    assert!(!beside(&source, ".staging").exists());

    let lock_bytes = fs::read(source.join("package-lock.json")).unwrap();
    let adapter_bytes = fs::read(source.join("adapter.mjs")).unwrap();
    assert_eq!(adapter_bytes, adapter_code.as_bytes());
    let lock_only = sha256(&lock_bytes);
    let expected_combined = sha256(format!("{lock_only}\n{}\n", sha256(&adapter_bytes)).as_bytes());
    assert_eq!(printed_stamp.trim_end(), expected_combined);
    assert_ne!(printed_stamp.trim_end(), lock_only);

    let folder = installed(&source);
    assert_eq!(
        fs::read_to_string(beside(&folder, ".stamp")).unwrap(),
        printed_stamp
    );
    let mut session = Session::start(&folder);
    assert_eq!(
        session.ask(r#"{"id":1,"fn":"encode","args":["hi"]}"#),
        r#"{"id":1,"reply":{"hex":"76313a6869","bytes":5}}"#
    );
    assert_eq!(
        session.ask(r#"{"id":2,"fn":"BoxCipher","args":[]}"#),
        r#"{"id":2,"error":"no_function"}"#
    );
    assert_eq!(session.end().0, Some(0));

    // Tampering with adapter.mjs or removing it changes the stamp and causes host refusal.
    let tampered_src = copied(&source);
    fs::write(
        tampered_src.join("adapter.mjs"),
        format!("{adapter_code}\n// changed\n"),
    )
    .unwrap();
    let tampered_box = installed(&tampered_src);
    assert_ne!(
        fs::read_to_string(beside(&tampered_box, ".stamp")).unwrap(),
        printed_stamp
    );

    let removed_src = copied(&source);
    fs::remove_file(removed_src.join("adapter.mjs")).unwrap();
    let removed_box = installed(&removed_src);
    assert_eq!(
        fs::read_to_string(beside(&removed_box, ".stamp"))
            .unwrap()
            .trim_end(),
        lock_only
    );

    let host_dir = fresh("host-adapter");
    let program = host_dir.join("asker.ts");
    fs::write(
        &program,
        r#"type In =
  | { from: "caller"; msg: string }
  | { from: "box"; tag: number; ok: { hex: string; bytes: number } }
  | { from: "box"; tag: number; error: string; code?: string; text?: string };
export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    return [state + 1, { ask: { box: "cipher", fn: "encode", args: [msg.msg], tag: state } }];
  }
  if (msg.ok !== undefined) {
    return [state, { reply: msg.ok.hex }];
  }
  return [state, { reply: msg.error }];
}
"#,
    )
    .unwrap();
    let write_manifest = |box_folder: &Path| -> PathBuf {
        let mf = fresh("manifest").join("manifest.json");
        fs::write(
            &mf,
            format!(
                r#"{{"processes":[{{"name":"asker","program":"{}","boxes":["cipher"]}}],"boxes":[{{"name":"cipher","folder":"{}","lockfile":"{}","grant":{{"read":[],"write":[],"env":[],"net":false}}}}],"limits":{{"addressSpace":4294967296}}}}"#,
                program.display(),
                box_folder.display(),
                printed_stamp.trim_end()
            ),
        )
        .unwrap();
        mf
    };

    let ok_manifest = write_manifest(&folder);
    let mut host = Command::new(BOX)
        .arg("host")
        .arg(&ok_manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        host.stdin.as_mut().unwrap(),
        r#"{{"id":1,"op":"send","to":"asker","msg":"hi"}}"#
    )
    .unwrap();
    let mut host_out = BufReader::new(host.stdout.take().unwrap());
    let mut line = String::new();
    host_out.read_line(&mut line).unwrap();
    assert_eq!(line.trim_end(), r#"{"id":1,"reply":"76313a6869"}"#);
    drop(host.stdin.take());
    assert_eq!(host.wait().unwrap().code(), Some(0));

    for bad_box in [&tampered_box, &removed_box] {
        let bad_mf = write_manifest(bad_box);
        let out = Command::new(BOX)
            .arg("host")
            .arg(&bad_mf)
            .stdin(Stdio::null())
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("its stamp differs"),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Symlinked adapter.mjs is refused in both install and add.
    let linked_src = copied(&source);
    fs::remove_file(linked_src.join("adapter.mjs")).unwrap();
    symlink(&adapter_file, linked_src.join("adapter.mjs")).unwrap();
    refused(&linked_src, "not a regular file");
    add_refused(
        &[linked_src.to_str().unwrap(), "file:cipher-1.0.0.tgz"],
        "not a regular file",
    );
    let symlink_arg = fresh("symlink-arg").join("link.mjs");
    symlink(&adapter_file, &symlink_arg).unwrap();
    add_refused(
        &[
            fresh("clean-src").to_str().unwrap(),
            "cipher",
            &format!("--adapter={}", symlink_arg.display()),
        ],
        "not a regular file",
    );
}

#[test]
fn add_resolves_under_the_install_lock_and_enforces_cooldowns_and_urls() {
    // 1. Real npm under --install lock with lifecycle scripts: no script runs.
    let marks = r#"echo ran >> \"$INIT_CWD/marker\""#;
    let scripts = format!(
        r#","scripts":{{"preinstall":"{marks}","install":"{marks}","postinstall":"{marks}"}}"#
    );
    let built = pack(
        "planted",
        &scripts,
        &[("index.js", "export const ok = () => 7;\n")],
    );
    let local_src = fresh("add-local");
    fs::copy(
        built.join("planted-1.0.0.tgz"),
        local_src.join("planted-1.0.0.tgz"),
    )
    .unwrap();
    let out = adding(&[local_src.to_str().unwrap(), "file:planted-1.0.0.tgz"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!local_src.join("marker").exists());
    assert!(!beside(&local_src, ".staging").exists());
    let stamped = String::from_utf8(out.stdout).unwrap();
    let folder = installed(&local_src);
    assert_eq!(
        fs::read_to_string(beside(&folder, ".stamp")).unwrap(),
        stamped
    );

    // 2. Spec & flag validation refusals leave <source> untouched.
    let untouched = fresh("untouched-parent").join("never-made");
    for bad_args in [
        vec![untouched.to_str().unwrap()],
        vec![untouched.to_str().unwrap(), ""],
        vec![untouched.to_str().unwrap(), "--eval=evil"],
        vec![
            untouched.to_str().unwrap(),
            "git+https://github.com/a/b.git",
        ],
        vec![untouched.to_str().unwrap(), "github:a/b"],
        vec![untouched.to_str().unwrap(), "owner/repo"],
        vec![untouched.to_str().unwrap(), "https://evil.example/pkg.tgz"],
        vec![untouched.to_str().unwrap(), "http://evil.example/pkg.tgz"],
        vec![untouched.to_str().unwrap(), "file:../planted-1.0.0.tgz"],
        vec![untouched.to_str().unwrap(), "file:missing.tgz"],
        vec![untouched.to_str().unwrap(), "@bad"],
        vec![untouched.to_str().unwrap(), "demo", "--before=yesterday"],
        vec![untouched.to_str().unwrap(), "demo", "--before=2026-02-30"],
        vec![
            untouched.to_str().unwrap(),
            "demo",
            "--before=7d",
            "--before=1d",
        ],
        vec![untouched.to_str().unwrap(), "demo", "--unknown=1"],
    ] {
        add_refused(&bad_args, "");
        assert!(!untouched.exists());
    }

    // 3. Synthetic npm-cli.js running inside the real `tts-box run --install` lock:
    //    verifies Landlock/seccomp containment, 7d default cooldown, --before=0d opt-out,
    //    and step-3 rejection of unapproved resolved URLs.
    let secret = fresh("outside-secret").join("token");
    fs::write(&secret, "top-secret").unwrap();
    let prefix = fresh("fake-npm-prefix");
    let (bin, fake_npm_bin) = (prefix.join("bin"), prefix.join("lib/node_modules/npm/bin"));
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&fake_npm_bin).unwrap();
    if fs::hard_link(node(), bin.join("node")).is_err() {
        fs::copy(node(), bin.join("node")).unwrap();
    }
    fs::write(
        prefix.join("lib/node_modules/npm/package.json"),
        r#"{"version":"11.19.0"}"#,
    )
    .unwrap();
    let cli_script = format!(
        r#"const fs = require('node:fs');
const net = require('node:net');

// Verify we are locked inside `tts-box run --install`:
try {{ fs.readFileSync({secret:?}); process.exit(91); }} catch (e) {{ if (e.code !== 'EACCES') process.exit(92); }}
try {{ fs.writeFileSync('/tmp/tts-escape-probe', 'x'); process.exit(93); }} catch (e) {{ if (e.code !== 'EACCES') process.exit(94); }}

const sock = net.connect({{ host: '127.0.0.1', port: 80 }});
sock.on('connect', () => process.exit(95));
sock.on('error', (err) => {{
  if (err.code !== 'EACCES') process.exit(96);
  run();
}});

function run() {{
  const args = process.argv.slice(2);
  if (args[0] !== 'install' || !args.includes('--package-lock-only') || !args.includes('--ignore-scripts')) {{
    process.stderr.write('unexpected npm args\n');
    process.exit(1);
  }}
  const spec = args[1];
  const beforeArg = args.find((a) => a.startsWith('--before='));
  const cutoff = beforeArg ? Date.parse(beforeArg.slice('--before='.length)) : Infinity;
  const now = Date.now();
  const versions = {{
    '1.0.0': now - 30 * 86400 * 1000,
    '1.0.1': now - 3600 * 1000,
  }};
  let chosen;
  if (spec === 'demo') {{
    chosen = versions['1.0.1'] <= cutoff ? '1.0.1' : (versions['1.0.0'] <= cutoff ? '1.0.0' : null);
  }} else if (spec === 'demo@1.0.1') {{
    chosen = versions['1.0.1'] <= cutoff ? '1.0.1' : null;
  }} else if (spec === '@scope/demo') {{
    chosen = '1.0.0';
  }} else if (spec === 'http-downgrade') {{
    chosen = 'http';
  }}
  if (!chosen) {{
    process.stderr.write('ETARGET no version before cutoff\n');
    process.exit(1);
  }}
  const isScoped = spec.startsWith('@');
  const name = isScoped ? '@scope/demo' : 'demo';
  const ver = chosen === 'http' ? '1.0.0' : chosen;
  const resolved = chosen === 'http'
    ? 'http://registry.npmjs.org/demo/-/demo-1.0.0.tgz'
    : (isScoped
        ? `https://registry.npmjs.org/@scope/demo/-/demo-${{ver}}.tgz`
        : `https://registry.npmjs.org/demo/-/demo-${{ver}}.tgz`);
  fs.writeFileSync('package.json', JSON.stringify({{ name: 'box', private: true, dependencies: {{ [name]: ver }} }}, null, 2) + '\n');
  fs.writeFileSync('package-lock.json', JSON.stringify({{
    name: 'box',
    lockfileVersion: 3,
    packages: {{
      '': {{ name: 'box', dependencies: {{ [name]: ver }} }},
      [`node_modules/${{name}}`]: {{
        version: ver,
        resolved,
        integrity: 'sha512-' + 'a'.repeat(86) + '=='
      }}
    }}
  }}, null, 2) + '\n');
}}
"#
    );
    fs::write(fake_npm_bin.join("npm-cli.js"), cli_script).unwrap();
    let path_env = format!("{}:{}", bin.display(), std::env::var("PATH").unwrap());

    // Default 7d cooldown picks 1.0.0 (30d old) and skips 1.0.1 (1h old).
    let src_default = fresh("cooldown-default").join("src");
    let out = adding(&[src_default.to_str().unwrap(), "demo"])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pkg = fs::read_to_string(src_default.join("package.json")).unwrap();
    assert!(pkg.contains(r#""demo": "1.0.0""#), "{pkg}");

    // Asking explicitly for 1.0.1 fails under default 7d cooldown (exit 1, <source> untouched).
    let src_blocked = fresh("cooldown-blocked").join("src");
    let out = adding(&[src_blocked.to_str().unwrap(), "demo@1.0.1"])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&out.stderr).contains("ETARGET"));
    assert!(!src_blocked.exists());

    // Passing --before=0d opts out of cooldown and resolves 1.0.1.
    let out = adding(&[src_blocked.to_str().unwrap(), "demo@1.0.1", "--before=0d"])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let pkg = fs::read_to_string(src_blocked.join("package.json")).unwrap();
    assert!(pkg.contains(r#""demo": "1.0.1""#), "{pkg}");

    // Scoped package + explicit date/hour/timestamp cutoffs succeed.
    for (label, flag) in [
        ("hours", "--before=48h"),
        ("date", "--before=2099-12-31"),
        ("iso", "--before=2099-12-31T23:59:59Z"),
    ] {
        let dir = fresh(label).join("src");
        let out = adding(&[dir.to_str().unwrap(), "@scope/demo", flag])
            .env("PATH", &path_env)
            .output()
            .unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "{label}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Rogue registry lockfile with http:// URL is refused in step 3 with exit 2.
    let src_rogue = fresh("rogue").join("src");
    let out = adding(&[src_rogue.to_str().unwrap(), "http-downgrade", "--before=0d"])
        .env("PATH", &path_env)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&out.stderr).contains("unapproved resolved URL"));
    assert!(!src_rogue.exists());
}
