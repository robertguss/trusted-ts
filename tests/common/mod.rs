#![allow(dead_code)]

use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::compiler::compile;
use tts::engine::interp::{Machine, Step};
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::region::Region;
use tts_kernel::value::{Tag, Value};
use tts_kernel::{End, Meter};

pub const TTS: &str = env!("CARGO_BIN_EXE_tts");
static NEXT: AtomicUsize = AtomicUsize::new(0);

pub fn source(name: &str, text: &str) -> PathBuf {
    let unique = format!(
        "{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique);
    fs::create_dir_all(&folder).unwrap();
    let file = folder.join(format!("{name}.ts"));
    fs::write(&file, text).unwrap();
    file
}

pub struct Session {
    child: Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
}

impl Session {
    pub fn start(flags: &[&str], files: &[&Path]) -> Session {
        let mut command = Command::new(TTS);
        command
            .arg("run")
            .args(flags)
            .args(files)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command.spawn().unwrap();
        let (input, output) = (
            child.stdin.take(),
            BufReader::new(child.stdout.take().unwrap()),
        );
        Session {
            child,
            input,
            output,
        }
    }

    pub fn of(flags: &[&str], text: &str) -> Session {
        let mut session = Session::start(flags, &[&source("p", text)]);
        assert_eq!(
            session.ask(r#"{"id":0,"op":"spawn","kind":"p","name":"p"}"#),
            r#"{"id":0,"ok":true}"#
        );
        session
    }

    pub fn pid(&self) -> u32 {
        self.child.id()
    }

    pub fn status(&self, key: &str) -> usize {
        let status = fs::read_to_string(format!("/proc/{}/status", self.pid())).unwrap();
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .and_then(|rest| rest.trim().trim_end_matches(" kB").parse().ok())
            .unwrap()
    }

    pub fn write(&mut self, line: &str) {
        self.raw(format!("{line}\n").as_bytes());
    }

    pub fn raw(&mut self, bytes: &[u8]) {
        self.input.as_mut().unwrap().write_all(bytes).unwrap();
    }

    pub fn read(&mut self) -> String {
        let mut line = String::new();
        self.output.read_line(&mut line).unwrap();
        line.trim_end_matches('\n').to_string()
    }

    pub fn ask(&mut self, line: &str) -> String {
        self.write(line);
        self.read()
    }

    pub fn send(&mut self, msg: &str) -> String {
        let reply = self.ask(&format!(r#"{{"id":7,"op":"send","to":"p","msg":{msg}}}"#));
        let body = reply
            .strip_prefix(r#"{"id":7"#)
            .and_then(|rest| rest.strip_suffix('}'))
            .unwrap();
        body.trim_start_matches(',').to_string()
    }

    pub fn finish(mut self) -> (String, Option<i32>) {
        drop(self.input.take());
        let mut rest = String::new();
        self.output.read_to_string(&mut rest).unwrap();
        (rest, self.child.wait().unwrap().code())
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        drop(self.input.take());
        let _ = self.child.wait();
    }
}

pub struct Lab {
    pub program: Program,
    pub names: Names,
    pub machine: Machine,
    pub state: Value,
}

impl Lab {
    pub fn new(text: &str, cap: usize) -> Lab {
        let mut names = Names::default();
        let program = compile(text, &mut names).unwrap();
        let (mut region, mut meter) = (
            Region::map(cap, program.spare(10000)).unwrap(),
            Meter::new(cap, 1 << 20),
        );
        let state = region.load(&mut meter, &program.start).unwrap();
        Lab {
            program,
            names,
            machine: Machine::new(region, meter, 10000),
            state,
        }
    }

    pub fn start(&mut self, msg: f64) {
        self.machine
            .start(&self.program, [self.state, Value::number(msg)])
            .unwrap();
    }

    pub fn run(&mut self, msg: f64) -> Result<Value, End> {
        self.start(msg);
        match self
            .machine
            .run_with_names(&self.program, &self.names, &mut i64::MAX.clone())
        {
            Step::Returned(result) => Ok(result),
            Step::Ended(end) => Err(end),
            Step::Paused => unreachable!(),
        }
    }

    pub fn used(&self) -> usize {
        self.machine.meter.used()
    }
}

pub fn show(region: &Region, names: &Names, value: Value, depth: usize) -> String {
    let text = |units: &[u16]| String::from_utf16_lossy(units);
    match value.tag() {
        Tag::Number => format!("{}", value.as_number().unwrap()),
        Tag::Str => format!("{:?}", text(region.units(value))),
        Tag::Arr if depth > 0 => {
            let items = (0..region.array_len(value))
                .map(|at| show(region, names, region.item(value, at), depth - 1));
            format!("[{}]", items.collect::<Vec<_>>().join(","))
        }
        Tag::Obj if depth > 0 => {
            let mut parts = Vec::new();
            let mut chunk = value.index();
            loop {
                let (used, next) = region.chunk(chunk);
                for entry in 0..used {
                    let (key, item) = region.entry(chunk, entry);
                    parts.push(format!(
                        "{}:{}",
                        text(match u32::try_from(key) {
                            Ok(name) => names.units(name),
                            Err(_) => region.units(Value::from_bits(key)),
                        }),
                        show(region, names, item, depth - 1)
                    ));
                }
                if next == 0 {
                    break format!("{{{}}}", parts.join(","));
                }
                chunk = next;
            }
        }
        other => format!("{other:?}"),
    }
}
