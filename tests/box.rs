use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio, id};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::Duration;

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const PLAIN: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/examples/boxes/plain");
const APPROVED: &str = "d564bf03a6a2aa7c147bcd20aea5e12c20d282df8ec271c0235cbc21e59d900c\n";
static NEXT: AtomicUsize = AtomicUsize::new(0);

fn fresh(name: &str) -> PathBuf {
    let unique = format!(
        "box-{}-{}-{name}",
        id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique);
    fs::create_dir_all(&folder).unwrap();
    folder
}

fn node() -> &'static str {
    static NODE: OnceLock<String> = OnceLock::new();
    NODE.get_or_init(|| {
        let output = Command::new("node")
            .args(["-p", "process.execPath"])
            .output()
            .unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    })
}

fn npm(folder: &Path, arguments: &[&str]) {
    let quiet = ["--silent", "--no-audit", "--no-fund"];
    let mut command = Command::new("npm");
    command.args(arguments).args(quiet).current_dir(folder);
    assert!(command.status().unwrap().success(), "npm {arguments:?}");
}

fn pack(name: &str, manifest: &str, files: &[(&str, &str)]) -> PathBuf {
    let root = fresh(name);
    let (package, held) = (root.join("package"), root.join("box"));
    fs::create_dir_all(&package).unwrap();
    fs::create_dir_all(&held).unwrap();
    let described = format!(r#"{{"name":"{name}","version":"1.0.0"{manifest}}}"#);
    fs::write(package.join("package.json"), described).unwrap();
    for (file, text) in files {
        fs::write(package.join(file), text).unwrap();
    }
    npm(&held, &["pack", "../package"]);
    let wanted = format!(
        r#"{{"name":"box","private":true,"dependencies":{{"{name}":"file:{name}-1.0.0.tgz"}}}}"#
    );
    fs::write(held.join("package.json"), wanted).unwrap();
    npm(
        &held,
        &["install", "--package-lock-only", "--ignore-scripts"],
    );
    held
}

fn copied(source: &Path) -> PathBuf {
    let copy = fresh("source");
    for file in fs::read_dir(source).unwrap() {
        let file = file.unwrap().path();
        fs::copy(&file, copy.join(file.file_name().unwrap())).unwrap();
    }
    copy
}

fn changed(source: &Path, file: &str, from: &str, to: &str) -> PathBuf {
    let copy = copied(source);
    let text = fs::read_to_string(copy.join(file)).unwrap();
    assert!(text.contains(from), "{file} lacks {from}");
    fs::write(copy.join(file), text.replacen(from, to, 1)).unwrap();
    copy
}

fn installing(source: &Path, folder: &Path) -> Command {
    let mut command = Command::new(BOX);
    command.arg("install").arg(source).arg(folder);
    command.stdin(Stdio::null());
    command
}

fn installed(source: &Path) -> PathBuf {
    let folder = fresh("boxes").join("b");
    let output = installing(source, &folder).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(0), "{error}");
    folder
}

fn beside(folder: &Path, ending: &str) -> PathBuf {
    PathBuf::from(format!("{}{ending}", folder.display()))
}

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
    while !held.join("package-lock.json").exists() {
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
