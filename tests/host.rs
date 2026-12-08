#[path = "common/boxes.rs"]
mod boxes;

use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use boxes::{BOX, PLAIN, beside, fresh, installed, node, pack, runtime};

static SLICES: AtomicUsize = AtomicUsize::new(0);

const ASKER: &str = "type Val = number | string | boolean | null | Val[];
type RawAsk = { box: string; fn: string; args: Val[] | number; tag?: number | string | number[]; more?: number };
type Raw = number | {} | { reply: number | null; more?: number } | { ask: RawAsk };
type In =
  | { from: 'caller'; msg: { raw: Raw } | { box: string; fn: string; args: Val[] } }
  | { from: 'box'; tag: number | string; ok: Val }
  | { from: 'box'; tag: number | string; error: string; code?: string; text?: string };
export const start = { asked: 0 };
export function handle(state, msg: In) {
  if (msg.from === 'caller') {
    if (msg.msg.raw !== undefined) {
      return [state, msg.msg.raw];
    }
    const ask = { box: msg.msg.box, fn: msg.msg.fn, args: msg.msg.args, tag: state.asked };
    return [{ asked: state.asked + 1 }, { ask }];
  }
  return [state, { reply: msg }];
}
";

const ECHO: &str = "export const start = 0;
export function handle(state, msg: { from: 'caller'; msg: number }) {
  return [state + 1, { reply: [state, msg.msg] }];
}
";

const HOG: &str = "type In =
  | { from: 'caller'; msg: number }
  | { from: 'box'; tag: string; ok: number }
  | { from: 'box'; tag: string; error: string; code?: string; text?: string };
export const start = 0;
export function handle(state, msg: In) {
  if (msg.from === 'caller') {
    return [state, { ask: { box: 'bad', fn: 'wait', args: [50, 1], tag: 'held' } }];
  }
  const kept = [];
  while (true) {
    kept.push('more');
  }
  return [state, { reply: kept }];
}
";

const BAD: &str = "import { createSocket } from 'node:dgram';
import { readFileSync, writeSync } from 'node:fs';
import { connect, createServer } from 'node:net';
import { Worker } from 'node:worker_threads';
let calls = 0;
export const count = () => ++calls;
export const pid = () => process.pid;
export const wait = (time, value) => new Promise((done) => setTimeout(() => done(value), time));
export const hang = () => new Promise(() => {});
export const leave = () => process.exit(0);
export const flood = () => { const chunk = 'x'.repeat(1 << 20); for (let sent = 0; sent < 64; sent++) writeSync(1, chunk); };
export const garbage = () => { writeSync(1, 'not an answer\\n'); };
export const mimic = () => { throw new Error('timeout'); };
export const stall = () => { for (;;) {} };
export const take = () => { const held = []; try { while (held.length < 128) held.push(Buffer.alloc(16 << 20)); } catch {} return held.length * 16; };
export const hog = () => { const held = []; while (held.length < 64) held.push(Buffer.alloc(16 << 20, 1)); return held.length; };
export const fill = (pairs) => new Promise((done) => {
  const chunk = Buffer.alloc(65536), kept = [];
  const server = createServer({ pauseOnConnect: true }, (socket) => kept.push(socket));
  server.listen(0, '127.0.0.1', () => {
    for (let made = 0; made < pairs; made++) {
      const socket = connect(server.address().port, '127.0.0.1');
      const pump = () => socket.write(chunk, pump);
      socket.on('error', () => {}).on('connect', pump);
      kept.push(socket);
    }
    setTimeout(() => done(kept.length), 2500);
  });
});
export const workers = (wanted) => new Promise((done, failed) => {
  let answered = 0;
  for (let made = 0; made < wanted; made++) {
    const worker = new Worker('require(`node:worker_threads`).parentPort.postMessage(1); setInterval(() => {}, 1000)', { eval: true });
    worker.on('message', () => { if (++answered === wanted) done(answered); }).on('error', failed);
  }
});
export const long = (length) => 'x'.repeat(length);
export const deep = (levels) => { let value = 0; for (let level = 0; level < levels; level++) value = [value]; return value; };
export const read = (path) => readFileSync(path, 'utf8');
export const env = (name) => process.env[name] ?? null;
export const socket = () => new Promise((made, failed) => { const socket = createSocket('udp4'); socket.on('error', failed); socket.bind(0, '127.0.0.1', () => { socket.close(); made(true); }); });
";

fn plain() -> &'static Path {
    static FOLDER: OnceLock<PathBuf> = OnceLock::new();
    FOLDER.get_or_init(|| installed(&Path::new(PLAIN).join("box")))
}

fn bad() -> PathBuf {
    static SOURCE: OnceLock<PathBuf> = OnceLock::new();
    let module = r#","type":"module","exports":"./index.js""#;
    installed(SOURCE.get_or_init(|| pack("bad", module, &[("index.js", BAD)])))
}

fn held(name: &str, folder: &Path, grant: &str) -> String {
    let stamp = fs::read_to_string(beside(folder, ".stamp")).unwrap();
    format!(
        r#"{{"name":"{name}","folder":"{}","lockfile":"{}","grant":{grant}}}"#,
        folder.display(),
        stamp.trim_end()
    )
}

const EMPTY: &str = r#"{"read":[],"write":[],"env":[],"net":false}"#;
const NET: &str = r#"{"read":[],"write":[],"env":[],"net":true,"listen":true}"#;

fn writing(path: &Path) -> String {
    let path = path.display();
    format!(r#"{{"read":[],"write":["{path}"],"env":[],"net":false}}"#)
}

fn world(processes: &[(&str, &str, &str)], boxes: &[String], rest: &str) -> PathBuf {
    let folder = fresh("world");
    let mut listed = Vec::new();
    for (name, program, handed) in processes {
        let file = folder.join(format!("{name}.ts"));
        fs::write(&file, program).unwrap();
        listed.push(format!(
            r#"{{"name":"{name}","program":"{name}.ts","boxes":{handed}}}"#
        ));
    }
    let manifest = format!(
        r#"{{"processes":[{}],"boxes":[{}]{rest}}}"#,
        listed.join(","),
        boxes.join(",")
    );
    fs::write(folder.join("manifest.json"), manifest).unwrap();
    folder.join("manifest.json")
}

struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    seen: HashMap<String, String>,
}

impl Session {
    fn start(manifest: &Path) -> Session {
        Session::run(hosting(Command::new(BOX), manifest))
    }

    fn run(mut command: Command) -> Session {
        command.stdin(Stdio::piped()).stdout(Stdio::piped());
        command.stderr(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take();
        let output = BufReader::new(child.stdout.take().unwrap());
        Session {
            child,
            input,
            output,
            seen: HashMap::new(),
        }
    }

    fn send(&mut self, id: u64, to: &str, message: &str) {
        let line = format!(r#"{{"id":{id},"op":"send","to":"{to}","msg":{message}}}"#);
        self.write(&line);
    }

    fn write(&mut self, line: &str) {
        writeln!(self.input.as_mut().unwrap(), "{line}").unwrap();
    }

    fn next(&mut self) -> Option<(String, String)> {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        let rest = line.trim_end().strip_prefix(r#"{"id":"#)?;
        let rest = rest.strip_suffix('}')?;
        let (id, rest) = rest.split_at(rest.find(',').unwrap_or(rest.len()));
        let rest = rest.trim_start_matches(',');
        Some((id.to_string(), rest.to_string()))
    }

    fn reply(&mut self, id: u64) -> String {
        loop {
            if let Some(reply) = self.seen.remove(&id.to_string()) {
                return reply;
            }
            let (found, reply) = self.next().expect("the host ended before it replied");
            assert!(self.seen.insert(found, reply).is_none(), "two replies");
        }
    }

    fn ask(&mut self, id: u64, to: &str, message: &str) -> String {
        self.send(id, to, message);
        self.reply(id)
    }

    fn call(&mut self, id: u64, held: &str, function: &str, arguments: &str) -> String {
        let message = format!(r#"{{"box":"{held}","fn":"{function}","args":{arguments}}}"#);
        self.ask(id, "asker", &message)
    }

    fn end(mut self) -> (Option<i32>, String, String) {
        drop(self.input.take());
        let (mut printed, mut error) = (String::new(), String::new());
        self.output.read_to_string(&mut printed).unwrap();
        let mut stream = self.child.stderr.take().unwrap();
        stream.read_to_string(&mut error).unwrap();
        (self.child.wait().unwrap().code(), printed, error)
    }
}

fn hosting(mut command: Command, manifest: &Path) -> Command {
    command.arg("host").arg(manifest);
    command.env_remove("XDG_RUNTIME_DIR");
    command.env_remove("DBUS_SESSION_BUS_ADDRESS");
    command
}

fn without_systemd(manifest: &Path) -> Command {
    let mut command = hosting(Command::new(BOX), manifest);
    command.env("XDG_RUNTIME_DIR", fresh("empty"));
    command
}

fn standing_in(manifest: &Path, systemctl: &str, rest: &str) -> Command {
    let folder = fresh("path");
    let written = Command::new("sh")
        .args([
            "-c",
            r#"printf '#!/bin/sh\n%s\n' "$1" > "$0" && chmod +x "$0""#,
        ])
        .arg(folder.join("systemctl"))
        .arg(systemctl)
        .status();
    assert!(written.unwrap().success());
    let mut command = hosting(Command::new(BOX), manifest);
    command.env("PATH", format!("{}:{rest}", folder.display()));
    command
}

fn group_of(pid: &str) -> PathBuf {
    let named = fs::read_to_string(format!("/proc/{pid}/cgroup")).unwrap();
    let inner = named.trim_end().strip_prefix("0::/").unwrap();
    Path::new("/sys/fs/cgroup").join(inner)
}

fn kills(group: &Path) -> u64 {
    let events = fs::read_to_string(group.parent().unwrap().join("memory.events")).unwrap();
    let count = events
        .lines()
        .find_map(|line| line.strip_prefix("oom_kill "));
    count.unwrap().parse().unwrap()
}

fn bounded(manifest: &Path) -> Command {
    let mut command = Command::new("timeout");
    command.args(["--signal=KILL", "10", BOX]);
    hosting(command, manifest)
}

fn crowd(count: usize, rest: &str) -> PathBuf {
    let folder = fresh("crowd");
    fs::write(folder.join("echo.ts"), ECHO).unwrap();
    let listed: Vec<String> = (0..count)
        .map(|index| format!(r#"{{"name":"p{index}","program":"echo.ts","boxes":[]}}"#))
        .collect();
    let manifest = format!(r#"{{"processes":[{}],"boxes":[]{rest}}}"#, listed.join(","));
    fs::write(folder.join("manifest.json"), manifest).unwrap();
    folder.join("manifest.json")
}

fn gone_within_a_second(pid: &str) -> bool {
    removed_within_a_second(&Path::new("/proc").join(pid))
}

fn removed_within_a_second(path: &Path) -> bool {
    let started = Instant::now();
    while path.exists() {
        if started.elapsed() > Duration::from_secs(1) {
            return false;
        }
        sleep(Duration::from_millis(5));
    }
    true
}

fn refused(manifest: &Path, reason: &str) {
    refusing(hosting(Command::new(BOX), manifest), reason);
}

fn pid_of(reply: &str) -> String {
    let pid = reply.split(r#""ok":"#).nth(1).expect(reply);
    let pid = pid.trim_end_matches('}').to_string();
    assert!(Path::new("/proc").join(&pid).exists(), "{reply}");
    pid
}

fn refusing(mut command: Command, reason: &str) -> usize {
    let output = command.stdin(Stdio::null()).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(output.stdout.is_empty());
    assert!(error.contains(reason), "{error}");
    error.lines().count()
}

#[test]
fn the_worked_example_gives_the_lines_the_contract_shows() {
    let folder = fresh("example");
    for file in ["asker.ts", "manifest.json"] {
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/ask");
        fs::copy(from.join(file), folder.join(file)).unwrap();
    }
    fs::create_dir(folder.join("boxes")).unwrap();
    symlink(plain(), folder.join("boxes/plain")).unwrap();
    let mut session = Session::start(&folder.join("manifest.json"));
    assert_eq!(
        session.ask(7, "asker", "21"),
        r#""reply":{"from":"box","tag":0,"ok":42}"#
    );
    let forged = r#"{"from":"box","tag":0,"ok":5}"#;
    assert_eq!(
        session.ask(8, "asker", forged),
        r#""error":"bad_message","at":["msg"]"#
    );
    assert_eq!(session.ask(9, "nobody", "1"), r#""error":"unknown_name""#);
    session.write(r#"{"id":10,"op":"stats"}"#);
    assert_eq!(session.reply(10), r#""error":"unknown_op""#);
    session.write(r#"{"id":11,"op":"send","to":"asker"}"#);
    assert_eq!(session.reply(11), r#""error":"bad_request""#);
    session.write("not json");
    assert_eq!(
        session.next().unwrap(),
        ("null".to_string(), r#""error":"bad_request""#.to_string())
    );
    assert_eq!(session.end(), (Some(0), String::new(), String::new()));
}

#[test]
fn each_caller_gets_the_answer_to_its_own_request() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let manifest = world(&[("asker", ASKER, r#"["bad"]"#)], &boxes, "");
    let mut session = Session::start(&manifest);
    let slow = r#"{"box":"bad","fn":"wait","args":[300,"slow"]}"#;
    let fast = r#"{"box":"bad","fn":"wait","args":[1,"fast"]}"#;
    session.send(1, "asker", slow);
    session.send(2, "asker", fast);
    let first = session.next().unwrap();
    let second = session.next().unwrap();
    let reply =
        |tag: u8, value: &str| format!(r#""reply":{{"from":"box","tag":{tag},"ok":"{value}"}}"#);
    assert_eq!(first, ("2".to_string(), reply(1, "fast")));
    assert_eq!(second, ("1".to_string(), reply(0, "slow")));
}

#[test]
fn a_process_reaches_only_the_box_it_was_handed() {
    let boxes = [held("bad", &bad(), EMPTY), held("other", &bad(), EMPTY)];
    let processes = [
        ("asker", ASKER, r#"["bad"]"#),
        ("second", ASKER, r#"["other"]"#),
    ];
    let mut session = Session::start(&world(&processes, &boxes, ""));
    let refused = r#""reply":{"from":"box","tag":0,"error":"no_box"}"#;
    assert_eq!(session.call(1, "other", "count", "[]"), refused);
    assert_eq!(
        session.call(2, "missing", "count", "[]"),
        refused.replace(":0,", ":1,")
    );
    let other = r#"{"box":"other","fn":"count","args":[]}"#;
    assert_eq!(
        session.ask(3, "second", other),
        r#""reply":{"from":"box","tag":0,"ok":1}"#
    );
}

#[test]
fn a_return_that_is_neither_a_reply_nor_an_ask_ends_the_request() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let manifest = world(&[("asker", ASKER, r#"["bad"]"#)], &boxes, "");
    let mut session = Session::start(&manifest);
    let long = "x".repeat(65);
    let wrong = [
        "5".to_string(),
        "{}".to_string(),
        r#"{"reply":1,"more":2}"#.to_string(),
        r#"{"ask":{"box":"bad","fn":"count","args":[]}}"#.to_string(),
        r#"{"ask":{"box":"bad","fn":"count","args":[],"tag":1,"more":2}}"#.to_string(),
        r#"{"ask":{"box":"bad","fn":"count","args":5,"tag":1}}"#.to_string(),
        r#"{"ask":{"box":"bad","fn":"count","args":[],"tag":[1]}}"#.to_string(),
        format!(r#"{{"ask":{{"box":"bad","fn":"count","args":[],"tag":"{long}"}}}}"#),
    ];
    for (id, raw) in wrong.iter().enumerate() {
        let reply = session.ask(id as u64, "asker", &format!(r#"{{"raw":{raw}}}"#));
        assert_eq!(reply, r#""error":"bad_return""#, "{raw}");
    }
    let tagged = format!(
        r#"{{"raw":{{"ask":{{"box":"bad","fn":"count","args":[],"tag":"{}"}}}}}}"#,
        &long[1..]
    );
    let reply = session.ask(20, "asker", &tagged);
    assert_eq!(
        reply,
        format!(r#""reply":{{"from":"box","tag":"{}","ok":1}}"#, &long[1..])
    );
    assert_eq!(
        session.ask(21, "asker", r#"{"raw":{"reply":null}}"#),
        r#""reply":null"#
    );
}

#[test]
fn a_box_that_misbehaves_is_ended_and_harms_only_its_asker() {
    let dead = |tag: u8| format!(r#""reply":{{"from":"box","tag":{tag},"error":"box_dead"}}"#);
    for fault in ["leave", "garbage", "flood"] {
        let boxes = [held("bad", &bad(), EMPTY)];
        let processes = [("asker", ASKER, r#"["bad"]"#), ("echo", ECHO, "[]")];
        let mut session = Session::start(&world(&processes, &boxes, ""));
        let pid = pid_of(&session.call(1, "bad", "pid", "[]"));
        let host_pid = session.child.id();
        let open_fds = || {
            fs::read_dir(format!("/proc/{host_pid}/fd"))
                .unwrap()
                .count()
        };
        let fds_before = open_fds();
        assert_eq!(session.call(2, "bad", fault, "[]"), dead(1), "{fault}");
        assert_eq!(
            open_fds() + 3,
            fds_before,
            "{fault}: dead-box pipes stayed open"
        );
        assert!(gone_within_a_second(&pid), "{fault}");
        assert_eq!(session.call(3, "bad", "count", "[]"), dead(2), "{fault}");
        assert_eq!(session.ask(4, "echo", "7"), r#""reply":[0,7]"#);
        let status = fs::read_to_string(format!("/proc/{}/status", session.child.id())).unwrap();
        let peak = status
            .lines()
            .find(|line| line.starts_with("VmHWM"))
            .unwrap();
        let peak: u64 = peak.split_whitespace().nth(1).unwrap().parse().unwrap();
        assert!(peak < 32 * 1024, "{fault}: the host peaked at {peak} kB");
        assert_eq!(session.end().0, Some(0));
    }
}

fn limits_of(pid: &str) -> Vec<(String, String)> {
    let limits = fs::read_to_string(format!("/proc/{pid}/limits")).unwrap();
    let limit = |name: &str| {
        let line = limits.lines().find(|line| line.starts_with(name)).unwrap();
        let mut fields = line[name.len()..].split_whitespace();
        let soft = fields.next().unwrap().to_string();
        (soft, fields.next().unwrap().to_string())
    };
    vec![limit("Max address space"), limit("Max open files")]
}

#[test]
fn a_box_runs_alone_in_a_memory_group_with_the_limits_the_manifest_gives() {
    let asker = [("asker", ASKER, r#"["bad"]"#)];
    let boxes = [held("bad", &bad(), EMPTY)];
    let shown = |limits: &str, memory: &str, open: &str| {
        let mut session = Session::start(&world(&asker, &boxes, limits));
        let pid = pid_of(&session.call(1, "bad", "pid", "[]"));
        let group = group_of(&pid);
        let of = |file: &str| fs::read_to_string(group.join(file)).unwrap();
        assert_eq!(of("cgroup.procs"), format!("{pid}\n"));
        assert_eq!(of("memory.max"), format!("{memory}\n"));
        assert_eq!(of("memory.swap.max"), "0\n");
        let pair = |value: &str| (value.to_string(), value.to_string());
        assert_eq!(limits_of(&pid), [pair("unlimited"), pair(open)]);
        let stat = fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        let parent = stat.rsplit(')').next().unwrap().split_whitespace().nth(1);
        assert_eq!(parent.unwrap(), session.child.id().to_string());
        let own = session.call(2, "bad", "read", r#"["/proc/self/cgroup"]"#);
        let scope = group.file_name().unwrap().to_str().unwrap();
        assert!(own.contains(scope), "{own}");
        session
    };
    let mut session = shown("", "1073741824", "64");
    assert_eq!(
        session.call(3, "bad", "workers", "[8]"),
        r#""reply":{"from":"box","tag":2,"ok":8}"#
    );
    let limits = r#","limits":{"memory":268435456,"descriptors":128}"#;
    shown(limits, "268435456", "128");
}

#[test]
fn a_box_that_takes_all_its_memory_is_ended_alone() {
    let dead = |tag: u8| format!(r#""reply":{{"from":"box","tag":{tag},"error":"box_dead"}}"#);
    let cases = [
        ("268435456", EMPTY, "hog", "[]"),
        ("67108864", NET, "fill", "[28]"),
    ];
    let path = std::env::var("PATH").unwrap_or_default();
    let real = Command::new("sh")
        .args(["-c", "command -v systemd-run"])
        .output()
        .unwrap();
    let real = String::from_utf8(real.stdout).unwrap().trim().to_string();
    for (memory, grant, fault, arguments) in cases {
        let slice = format!(
            "tts_oom_{}_{}.slice",
            std::process::id(),
            SLICES.fetch_add(1, Ordering::Relaxed)
        );
        let shim = fresh("slice");
        let wrapper = format!("#!/bin/sh\nexec '{real}' --slice={slice} \"$@\"\n");
        let script = shim.join("systemd-run");
        fs::write(&script, wrapper).unwrap();
        let chmod = Command::new("chmod")
            .args(["+x", script.to_str().unwrap()])
            .status();
        assert!(chmod.unwrap().success());
        let boxes = [held("bad", &bad(), grant), held("other", &bad(), EMPTY)];
        let processes = [
            ("asker", ASKER, r#"["bad"]"#),
            ("second", ASKER, r#"["other"]"#),
        ];
        let limits =
            format!(r#","limits":{{"resourceMode":"systemd","memory":{memory},"deadline":10000}}"#);
        let manifest = world(&processes, &boxes, &limits);
        let mut command = hosting(Command::new(BOX), &manifest);
        command.env("PATH", format!("{}:{path}", shim.display()));
        let mut session = Session::run(command);
        let group = group_of(&pid_of(&session.call(1, "bad", "pid", "[]")));
        let before = kills(&group);
        assert_eq!(session.call(2, "bad", fault, arguments), dead(1), "{fault}");
        assert_eq!(kills(&group), before + 1, "{fault}");
        assert!(removed_within_a_second(&group), "{fault}");
        assert_eq!(session.call(3, "bad", "count", "[]"), dead(2), "{fault}");
        let other = r#"{"box":"other","fn":"count","args":[]}"#;
        assert_eq!(
            session.ask(4, "second", other),
            r#""reply":{"from":"box","tag":0,"ok":1}"#
        );
        assert_eq!(session.end().0, Some(0));
    }
}

#[test]
fn the_host_starts_nothing_where_no_box_can_start_in_a_memory_group() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let manifest = world(
        &[("asker", ASKER, r#"["bad"]"#)],
        &boxes,
        r#","limits":{"resourceMode":"systemd"}"#,
    );
    let silent = "does not report its unit folders";
    assert_eq!(refusing(without_systemd(&manifest), silent), 1);
    let mut session = Session::run(without_systemd(&crowd(1, "")));
    assert_eq!(session.ask(1, "p0", "7"), r#""reply":[0,7]"#);
    assert_eq!(session.end().0, Some(0));
    let folder = Path::new(node()).parent().unwrap().display().to_string();
    let reported = "echo /nowhere/systemd/user";
    let lone = standing_in(&manifest, reported, &folder);
    assert_eq!(refusing(lone, "systemd-run"), 1);

    let ambient = [("asker", "export const start = process;\n", r#"["bad"]"#)];
    let low = world(&ambient, &boxes, r#","limits":{"memory":1048576}"#);
    let low = hosting(Command::new(BOX), &low);
    assert_eq!(refusing(low, "a memory group"), 1);
}

#[test]
fn a_box_runs_under_an_address_space_limit_when_the_manifest_names_it() {
    let both = |space: &str, open: &str| {
        let pair = |value: &str| (value.to_string(), value.to_string());
        vec![pair(space), pair(open)]
    };
    let boxes = [held("bad", &bad(), EMPTY)];
    let limits = r#","limits":{"addressSpace":1610612736,"descriptors":128}"#;
    let processes = [("asker", ASKER, r#"["bad"]"#), ("echo", ECHO, "[]")];
    let mut session = Session::run(without_systemd(&world(&processes, &boxes, limits)));
    let pid = pid_of(&session.call(1, "bad", "pid", "[]"));
    assert_eq!(limits_of(&pid), both("1610612736", "128"));
    assert_eq!(group_of(&pid), group_of(&session.child.id().to_string()));
    session.send(2, "asker", r#"{"box":"bad","fn":"take","args":[]}"#);
    assert_eq!(session.ask(3, "echo", "1"), r#""reply":[0,1]"#);
    let taken = session.reply(2);
    let held = taken.split(r#""ok":"#).nth(1);
    let held = held.map(|held| held.trim_end_matches('}').parse::<u32>().unwrap());
    assert!(held.is_none_or(|held| held < 1536), "{taken}");
    assert!(
        held.is_some() || taken.contains(r#""error":"box_"#),
        "{taken}"
    );
}

#[test]
fn a_limit_too_low_for_node_gives_a_dead_box() {
    let limits = r#","limits":{"addressSpace":1073741824}"#;
    let processes = [("asker", ASKER, r#"["bad"]"#), ("echo", ECHO, "[]")];
    let boxes = [held("bad", &bad(), EMPTY)];
    let mut session = Session::run(without_systemd(&world(&processes, &boxes, limits)));
    assert_eq!(
        session.call(1, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":0,"error":"box_dead"}"#
    );
    assert_eq!(session.ask(2, "echo", "1"), r#""reply":[0,1]"#);
    assert_eq!(session.end().0, Some(0));
}

#[test]
fn a_box_that_does_not_answer_in_time_is_ended() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let processes = [("asker", ASKER, r#"["bad"]"#), ("echo", ECHO, "[]")];
    let limits = r#","limits":{"deadline":1000,"waiting":2}"#;
    let mut session = Session::start(&world(&processes, &boxes, limits));
    let pid = pid_of(&session.call(1, "bad", "pid", "[]"));
    let thrown =
        r#""reply":{"from":"box","tag":1,"error":"box_error","code":"threw","text":"timeout"}"#;
    assert_eq!(session.call(2, "bad", "mimic", "[]"), thrown);
    let ask = |function: &str| format!(r#"{{"box":"bad","fn":"{function}","args":[]}}"#);
    let started = Instant::now();
    session.send(3, "asker", &ask("stall"));
    session.send(4, "asker", &ask("count"));
    assert_eq!(session.ask(5, "echo", "1"), r#""reply":[0,1]"#);
    session.send(6, "asker", &ask("count"));
    let error =
        |tag: u8, name: &str| format!(r#""reply":{{"from":"box","tag":{tag},"error":"{name}"}}"#);
    assert_eq!(session.reply(6), error(4, "box_busy"));
    assert!(!session.seen.contains_key("3"));
    assert_eq!(session.ask(7, "echo", "2"), r#""reply":[1,2]"#);
    assert_eq!(session.reply(3), error(2, "timeout"));
    let queued = session.reply(4);
    assert!([error(3, "timeout"), error(3, "box_dead")].contains(&queued));
    assert!(started.elapsed() >= Duration::from_millis(1000));
    assert!(gone_within_a_second(&pid));
    assert_eq!(session.call(8, "bad", "count", "[]"), error(5, "box_dead"));
}

#[test]
fn an_answer_too_long_for_the_engine_reaches_the_process_as_an_error() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let flags = r#","flags":["--line=4096"]"#;
    let manifest = world(&[("asker", ASKER, r#"["bad"]"#)], &boxes, flags);
    let mut session = Session::start(&manifest);
    let fits = session.call(1, "bad", "long", "[3900]");
    assert!(
        fits.starts_with(r#""reply":{"from":"box","tag":0,"ok":"xxx"#),
        "{fits}"
    );
    assert_eq!(
        session.call(2, "bad", "long", "[4060]"),
        r#""reply":{"from":"box","tag":1,"error":"too_large"}"#
    );
    assert_eq!(
        session.call(3, "bad", "long", "[5000]"),
        r#""reply":{"from":"box","tag":2,"error":"too_large"}"#
    );
    let large = format!(
        r#"{{"id":4,"op":"send","to":"asker","msg":"{}"}}"#,
        "x".repeat(4040)
    );
    session.write(&large);
    assert_eq!(session.reply(4), r#""error":"too_large""#);
    assert_eq!(
        session.call(5, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":3,"ok":1}"#
    );
    session.write(&"x".repeat(5000));
    assert_eq!(
        session.next().unwrap(),
        ("null".to_string(), r#""error":"too_large""#.to_string())
    );
    assert_eq!(session.end(), (Some(0), String::new(), String::new()));
}

#[test]
fn an_answer_too_deep_for_the_engine_reaches_the_process_as_an_error() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let flags = r#","flags":["--json-depth=8"]"#;
    let manifest = world(&[("asker", ASKER, r#"["bad"]"#)], &boxes, flags);
    let mut session = Session::start(&manifest);
    assert_eq!(
        session.call(1, "bad", "deep", "[2]"),
        r#""reply":{"from":"box","tag":0,"ok":[[0]]}"#
    );
    for (tag, levels) in [7, 8, 9, 3000].iter().enumerate() {
        assert_eq!(
            session.call(2 + tag as u64, "bad", "deep", &format!("[{levels}]")),
            format!(
                r#""reply":{{"from":"box","tag":{},"error":"too_large"}}"#,
                tag + 1
            ),
            "{levels}"
        );
    }
    assert_eq!(
        session.call(9, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":5,"ok":1}"#
    );
}

#[test]
fn a_box_that_answered_in_time_is_not_ended_when_the_caller_reads_late() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let limits = r#","limits":{"deadline":1000}"#;
    let manifest = world(&[("asker", ASKER, r#"["bad"]"#)], &boxes, limits);
    let mut session = Session::start(&manifest);
    let ask = |function: &str, arguments: &str| {
        format!(r#"{{"box":"bad","fn":"{function}","args":{arguments}}}"#)
    };
    session.call(1, "bad", "count", "[]");
    session.send(2, "asker", &ask("wait", r#"[600,"kept"]"#));
    sleep(Duration::from_millis(250));
    session.send(3, "asker", &ask("long", "[60000]"));
    session.send(4, "asker", &ask("long", "[60000]"));
    sleep(Duration::from_millis(1250));
    assert_eq!(
        session.reply(2),
        r#""reply":{"from":"box","tag":1,"ok":"kept"}"#
    );
    assert_eq!(
        session.call(5, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":4,"ok":2}"#
    );
}

#[test]
fn a_box_gets_through_the_manifest_what_its_grant_names_and_no_more() {
    let file = fresh("granted").join("f");
    fs::write(&file, "held").unwrap();
    let grant = format!(
        r#"{{"read":["{}"],"write":[],"env":["HOME"],"net":true}}"#,
        file.display()
    );
    let boxes = [held("bad", &bad(), &grant), held("other", &bad(), EMPTY)];
    let processes = [
        ("asker", ASKER, r#"["bad"]"#),
        ("second", ASKER, r#"["other"]"#),
    ];
    let mut session = Session::start(&world(&processes, &boxes, ""));
    let home = format!("{:?}", std::env::var("HOME").unwrap());
    let path = format!(r#"["{}"]"#, file.display());
    let wanted = [
        ("read", path.as_str(), r#""held""#),
        ("env", r#"["HOME"]"#, home.as_str()),
        ("socket", "[]", "true"),
    ];
    for (tag, (function, arguments, given)) in wanted.iter().enumerate() {
        assert_eq!(
            session.call(tag as u64, "bad", function, arguments),
            format!(r#""reply":{{"from":"box","tag":{tag},"ok":{given}}}"#)
        );
        let other = format!(r#"{{"box":"other","fn":"{function}","args":{arguments}}}"#);
        let bare = session.ask(10 + tag as u64, "second", &other);
        let kept = bare.contains(r#""error":"box_error""#) || bare.contains(r#""ok":null"#);
        assert!(kept, "{function}: {bare}");
    }
}

#[test]
fn a_process_that_ends_with_an_ask_open_gives_the_engines_reply() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let manifest = world(&[("hog", HOG, r#"["bad"]"#)], &boxes, "");
    let mut session = Session::start(&manifest);
    assert_eq!(
        session.ask(1, "hog", "1"),
        r#""error":"ended","reason":"memory""#
    );
    assert_eq!(
        session.ask(2, "hog", "1"),
        r#""error":"ended","reason":"memory""#
    );
}

#[test]
fn nothing_outlives_the_host_or_the_engine() {
    let boxes = [held("bad", &bad(), EMPTY)];
    let start = || {
        let manifest = world(&[("asker", ASKER, r#"["bad"]"#)], &boxes, "");
        let mut session = Session::start(&manifest);
        let pid = pid_of(&session.call(1, "bad", "pid", "[]"));
        let group = group_of(&pid);
        (session, pid, group)
    };

    let (session, pid, group) = start();
    assert_eq!(session.end().0, Some(0));
    assert!(gone_within_a_second(&pid));
    assert!(removed_within_a_second(&group));

    let (mut session, pid, group) = start();
    session.child.kill().unwrap();
    assert!(gone_within_a_second(&pid));
    assert!(removed_within_a_second(&group));

    let (mut session, pid, group) = start();
    session.send(2, "asker", r#"{"box":"bad","fn":"hang","args":[]}"#);
    sleep(Duration::from_millis(100));
    let children = format!("/proc/{0}/task/{0}/children", session.child.id());
    let children = fs::read_to_string(children).unwrap();
    let children: Vec<_> = children.split_whitespace().collect();
    assert!(children.contains(&pid.as_str()));
    for helper in children.into_iter().filter(|child| *child != pid) {
        let args = fs::read(format!("/proc/{helper}/cmdline")).unwrap();
        assert_eq!(
            args.split(|&b| b == 0).nth(1),
            Some(b"--own-cgroup-leaf".as_slice())
        );
    }
    session.child.kill().unwrap();
    assert!(gone_within_a_second(&pid));
    assert!(removed_within_a_second(&group));
}

#[test]
fn the_host_starts_more_processes_than_a_pipe_holds_replies_for() {
    let small = crowd(6000, r#","flags":["--cap=65536"]"#);
    let mut session = Session::run(bounded(&small));
    assert_eq!(session.ask(1, "p5999", "7"), r#""reply":[0,7]"#);
    assert_eq!(session.end().0, Some(0));

    let mut command = bounded(&crowd(4000, ""));
    let output = command.stdin(Stdio::null()).output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{error}");
    assert!(error.contains("no_memory"), "{error}");
}

#[test]
fn a_write_path_that_reaches_a_memory_group_or_a_unit_folder_is_refused() {
    let folder = bad();
    let asker = [("asker", ASKER, r#"["bad"]"#)];
    let granted =
        |write: &Path, rest: &str| world(&asker, &[held("bad", &folder, &writing(write))], rest);
    let systemd = r#","limits":{"resourceMode":"systemd"}"#;
    let tree = Path::new("/sys/fs/cgroup");
    for write in [tree, &tree.join("user.slice"), Path::new(&runtime())] {
        refused(&granted(write, systemd), "the write path");
    }
    let space = r#","limits":{"addressSpace":2147483648}"#;
    let mut session = Session::run(without_systemd(&granted(tree, space)));
    assert_eq!(
        session.call(1, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":0,"ok":1}"#
    );
    drop(session);

    let home = fresh("home");
    fs::create_dir_all(home.join("real/systemd")).unwrap();
    symlink(home.join("real"), home.join("link")).unwrap();
    symlink("real/systemd/gone", home.join("hanging")).unwrap();
    symlink("hanging/", home.join("slashed")).unwrap();
    symlink("loop", home.join("loop")).unwrap();
    let path = std::env::var("PATH").unwrap();
    let manifest = granted(&home.join("real/systemd"), systemd);
    for linked in ["link/systemd/user", "hanging/user", "slashed/user"] {
        let reported = format!("echo /usr/lib/systemd/user {}/{linked}", home.display());
        refusing(standing_in(&manifest, &reported, &path), "the write path");
    }
    let (near, far) = (fresh("near"), fresh("far"));
    symlink(home.join("real"), near.join("config")).unwrap();
    symlink(&near, far.join("through")).unwrap();
    symlink(far.join("through/config"), home.join("chain")).unwrap();
    symlink(format!("{}/through/", far.display()), home.join("slash")).unwrap();
    symlink(near.join("gone/../config"), home.join("climb")).unwrap();
    let held = [
        (&near, near.join("config")),
        (&far, home.join("chain")),
        (&far, home.join("slash/config")),
        (&near, home.join("climb")),
    ];
    for (write, linked) in held {
        let reported = format!("echo {}/systemd/user", linked.display());
        let manifest = granted(write, systemd);
        refusing(standing_in(&manifest, &reported, &path), "the write path");
    }
    let elsewhere = format!("echo /nowhere/systemd/user {}/loop/user", home.display());
    let mut session = Session::run(standing_in(&manifest, &elsewhere, &path));
    assert_eq!(
        session.call(1, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":0,"ok":1}"#
    );
    drop(session);
    for silent in ["true", "echo no bus >&2; exit 1", "echo systemd/user"] {
        let reason = "does not report its unit folders";
        refusing(standing_in(&manifest, silent, &path), reason);
    }
}

#[test]
fn a_write_path_that_reaches_a_program_of_the_tool_is_refused() {
    let folder = bad();
    let asker = [("asker", ASKER, r#"["bad"]"#)];
    let path = std::env::var("PATH").unwrap();
    let first = |folder: &Path| format!("{}:{path}", folder.display());

    let (around, lib, work, tool) = (fresh("around"), fresh("lib"), fresh("work"), fresh("tool"));
    let (store, shelf) = (fresh("store"), fresh("shelf"));
    let (hold, there, through) = (fresh("hold"), fresh("there"), fresh("through"));
    for made in [
        around.join("first"),
        work.join("programs"),
        tool.join("bin"),
        tool.join("lib/node_modules/npm"),
        there.join("bin"),
    ] {
        fs::create_dir_all(made).unwrap();
    }
    fs::write(around.join("first/file"), "").unwrap();
    fs::copy(node(), tool.join("bin/node")).unwrap();
    symlink(&tool, store.join("now")).unwrap();
    symlink(store.join("now/bin/node"), shelf.join("node")).unwrap();
    symlink(&there, hold.join("via")).unwrap();
    symlink(hold.join("via"), through.join("p")).unwrap();

    type Set<'a> = &'a dyn Fn(&mut Command);
    let cases: [(Set, Vec<PathBuf>); 6] = [
        (
            &|host| {
                host.env("PATH", first(&around.join("first")));
            },
            vec![
                around.join("first"),
                around.join("first/file"),
                around.clone(),
            ],
        ),
        (
            &|host| {
                host.env("LD_LIBRARY_PATH", &lib);
            },
            vec![lib.clone()],
        ),
        (
            &|host| {
                host.env("PATH", format!(":{path}")).current_dir(&work);
            },
            vec![work.clone()],
        ),
        (
            &|host| {
                host.env("PATH", first(Path::new("programs")))
                    .current_dir(&work);
            },
            vec![work.join("programs")],
        ),
        (
            &|host| {
                host.env("PATH", first(&shelf));
            },
            vec![
                tool.join("bin"),
                tool.join("lib/node_modules/npm"),
                tool.join("lib"),
                tool.clone(),
                store.clone(),
            ],
        ),
        (
            &|host| {
                host.env("PATH", first(&through.join("p/bin")));
            },
            vec![hold.clone()],
        ),
    ];
    for rest in ["", r#","limits":{"addressSpace":2147483648}"#] {
        for (set, reached) in &cases {
            let hosted = |write: &Path| {
                let manifest = world(&asker, &[held("bad", &folder, &writing(write))], rest);
                let mut host = hosting(Command::new(BOX), &manifest);
                set(&mut host);
                host
            };
            for write in reached {
                refusing(hosted(write), "the write path");
            }
            let mut session = Session::run(hosted(&fresh("free")));
            assert_eq!(
                session.call(1, "bad", "count", "[]"),
                r#""reply":{"from":"box","tag":0,"ok":1}"#
            );
        }
    }
}

#[test]
fn the_host_starts_nothing_from_a_manifest_it_cannot_trust() {
    let folder = bad();
    let asker = [("asker", ASKER, r#"["bad"]"#)];
    let granted = |write: &Path| {
        let grant = format!(
            r#"{{"read":[],"write":["{}"],"env":[],"net":false}}"#,
            write.display()
        );
        world(&asker, &[held("bad", &folder, &grant)], "")
    };
    let link = fresh("link").join("to");
    symlink(folder.parent().unwrap(), &link).unwrap();
    for write in [
        folder.as_path(),
        &folder.join("node_modules"),
        folder.parent().unwrap(),
        &link,
    ] {
        refused(&granted(write), "the write path");
    }
    let own = world(&asker, &[], "");
    let grant = format!(
        r#"{{"read":[],"write":["{}"],"env":[],"net":false}}"#,
        own.parent().unwrap().display()
    );
    fs::write(
        &own,
        fs::read_to_string(&own).unwrap().replace(
            r#""boxes":[]}"#,
            &format!(r#""boxes":[{}]}}"#, held("bad", &folder, &grant)),
        ),
    )
    .unwrap();
    refused(&own, "the write path");
    let free = fresh("free");
    fs::create_dir(free.join("inner")).unwrap();
    let inner = format!(
        r#"{{"read":["{}"],"write":[],"env":[],"net":false}}"#,
        free.join("inner").display()
    );
    let outer = inner
        .replace("/inner", "")
        .replace(r#""read":["#, r#""read":[],"write":["#)
        .replace(r#"],"write":[],"env""#, r#"],"env""#);
    let nested = [held("bad", &folder, &outer), held("other", &bad(), &inner)];
    let both = [
        ("asker", ASKER, r#"["bad"]"#),
        ("second", ASKER, r#"["other"]"#),
    ];
    refused(&world(&both, &nested, ""), "holds the granted path");
    let mut session = Session::start(&granted(&free));
    assert_eq!(
        session.call(1, "bad", "count", "[]"),
        r#""reply":{"from":"box","tag":0,"ok":1}"#
    );
    drop(session);

    let limited = |limits: &str| {
        let rest = format!(r#","limits":{{{limits}}}"#);
        world(&asker, &[held("bad", &folder, EMPTY)], &rest)
    };
    for limits in [
        r#""memory":0"#,
        r#""memory":-1"#,
        r#""memory":1.5"#,
        r#""memory":"x""#,
        r#""addressSpace":0"#,
        r#""addressSpace":-1"#,
        r#""addressSpace":1.5"#,
        r#""addressSpace":"x""#,
        r#""descriptors":0"#,
    ] {
        refused(&limited(limits), "must be a whole number above 0");
    }
    let both = limited(r#""memory":268435456,"addressSpace":2147483648"#);
    refused(&both, "both memory and addressSpace");

    let changed = held("bad", &folder, EMPTY).replace(r#""lockfile":""#, r#""lockfile":"0"#);
    refused(&world(&asker, &[changed], ""), "its stamp differs");
    let bare = fresh("bare").join("b");
    fs::create_dir(&bare).unwrap();
    let unstamped = format!(
        r#"{{"name":"bad","folder":"{}","lockfile":"0","grant":{EMPTY}}}"#,
        bare.display()
    );
    refused(&world(&asker, &[unstamped], ""), ".stamp");

    let boxes = [held("bad", &folder, EMPTY)];
    refused(&world(&asker, &boxes, r#","extra":1"#), "unknown key extra");
    for (grant, reason) in [
        (
            r#"{"read":[],"write":[],"env":[],"net":false,"listen":true}"#,
            "listen needs net",
        ),
        (
            r#"{"read":[],"write":[],"env":[],"net":true,"listen":1}"#,
            "listen must be true or false",
        ),
    ] {
        refused(&world(&asker, &[held("bad", &folder, grant)], ""), reason);
    }
    refused(&world(&asker, &[], ""), "names no box bad");
    let twice = [
        ("asker", ASKER, r#"["bad"]"#),
        ("second", ASKER, r#"["bad"]"#),
    ];
    refused(&world(&twice, &boxes, ""), "handed out more than once");
    let same = [("asker", ASKER, r#"["bad"]"#), ("asker", ECHO, "[]")];
    refused(&world(&same, &boxes, ""), "two processes are named asker");
    let ambient = [("asker", "export const start = process;\n", r#"["bad"]"#)];
    refused(&world(&ambient, &boxes, ""), "the engine did not start");
}

#[test]
fn box_answers_and_caller_messages_are_checked_at_the_crossing() {
    let liar = "export const ok = (v) => v;\nexport const extra = () => ({ a: 1, secret: 'LEAKED_EXTRA' });\nexport const fail = () => { throw new Error('boom'); };\nexport const hang = () => new Promise(() => {});\n";
    let module = r#","type":"module","exports":"./index.js""#;
    let folder = installed(&pack("liar", module, &[("index.js", liar)]));
    let boxes = [held("liar", &folder, EMPTY)];

    // AE2, AE3, box_error code mismatch, and wrong-kind flood without killing box
    let strict_asker = r#"
type In =
  | { from: "caller"; msg: "ok_num" | "ok_str" | "extra" | "fail" | "bad_tag" }
  | { from: "box"; tag: number; ok: number | { a: number } }
  | { from: "box"; tag: number; error: "bad_answer" | "timeout" | "box_dead" | "box_busy" | "no_box" | "too_large" }
  | { from: "box"; tag: number; error: "box_error"; code: "allowed"; text?: string };
export const start = { asked: 0 };
export function handle(state: { asked: number }, msg: In) {
  if (msg.from === "caller") {
    const tag = state.asked;
    if (msg.msg === "ok_num") return [{ asked: tag + 1 }, { ask: { box: "liar", fn: "ok", args: [42], tag } }];
    if (msg.msg === "ok_str") return [{ asked: tag + 1 }, { ask: { box: "liar", fn: "ok", args: ["SECRET_STR"], tag } }];
    if (msg.msg === "extra") return [{ asked: tag + 1 }, { ask: { box: "liar", fn: "extra", args: [], tag } }];
    if (msg.msg === "fail") return [{ asked: tag + 1 }, { ask: { box: "liar", fn: "fail", args: [], tag } }];
    return [{ asked: tag + 1 }, { ask: { box: "liar", fn: "ok", args: [1], tag: "wrong_tag_kind" } }];
  }
  return [state, { reply: msg }];
}
"#;
    // AE6: asker whose type has no member for an error answer
    let no_error_asker = r#"
type In =
  | { from: "caller"; msg: "hang" }
  | { from: "box"; tag: number; ok: number };
export const start = 0;
export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    return [state + 1, { ask: { box: "liar", fn: "hang", args: [], tag: state } }];
  }
  return [state, { reply: msg }];
}
"#;
    let boxes2 = [held("liar", &folder, EMPTY), held("liar2", &folder, EMPTY)];
    let processes = [
        ("strict", strict_asker, r#"["liar"]"#),
        ("noerr", no_error_asker, r#"["liar2"]"#),
    ];
    let limits = r#","limits":{"deadline":300}"#;
    let mut session = Session::start(&world(&processes, &boxes2, limits));

    // Caller misfit where caller member types msg with literals only -> place starts with "msg"
    assert_eq!(
        session.ask(1, "strict", r#""unknown""#),
        r#""error":"bad_message","at":["msg"]"#
    );

    // AE2: box answers string where number expected -> bad_answer, never string
    let r2 = session.ask(2, "strict", r#""ok_str""#);
    assert_eq!(r2, r#""reply":{"from":"box","tag":0,"error":"bad_answer"}"#);
    assert!(!r2.contains("SECRET_STR"));

    // AE3: box answers object with undeclared key -> bad_answer, no leak
    let r3 = session.ask(3, "strict", r#""extra""#);
    assert_eq!(r3, r#""reply":{"from":"box","tag":1,"error":"bad_answer"}"#);
    assert!(!r3.contains("LEAKED_EXTRA"));

    // box_error whose code ("threw") is not admitted by code: "allowed" -> bad_answer
    assert_eq!(
        session.ask(4, "strict", r#""fail""#),
        r#""reply":{"from":"box","tag":2,"error":"bad_answer"}"#
    );

    // Asker asks with a tag its own type cannot hold -> ok refused, bad_answer refused -> one bad_message
    assert_eq!(
        session.ask(5, "strict", r#""bad_tag""#),
        r#""error":"bad_message","at":["tag"]"#
    );

    // Flood wrong-kind answers to several open asks -> each gets bad_answer, box stays alive
    for id in 10..15 {
        session.send(id, "strict", r#""ok_str""#);
    }
    for id in 10..15 {
        let reply = session.reply(id);
        assert!(reply.contains(r#""error":"bad_answer""#), "{id}: {reply}");
    }
    // Box is still alive and answers a valid call
    assert_eq!(
        session.ask(20, "strict", r#""ok_num""#),
        r#""reply":{"from":"box","tag":9,"ok":42}"#
    );

    // AE6: box times out and asker has no error member -> caller gets bad_message, handle does not run
    let r_ae6 = session.ask(21, "noerr", r#""hang""#);
    assert_eq!(r_ae6, r#""error":"bad_message","at":[]"#);

    drop(boxes);
    assert_eq!(session.end().0, Some(0));
}
