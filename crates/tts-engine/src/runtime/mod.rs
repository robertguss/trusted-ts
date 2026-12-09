//! Line-protocol actor runtime, configuration, and turn scheduler (`contract/contract.md` §3).

mod commit;
mod encode;
mod io;
pub mod json;
mod mailbox;
mod protocol;
mod sched;
mod server;
mod wire_check;

use std::collections::{HashMap, VecDeque};
use std::mem;

use self::io::{Input, Line, Output};
use self::protocol::failure;
use self::sched::Process;
use tts_kernel::End;
use tts_kernel::bytecode::Program;
use tts_kernel::names::Names;
use tts_kernel::region::Releases;

pub(super) const OVERHEAD: usize = 512;

#[derive(Clone, Debug)]
pub struct Config {
    pub cap: usize,
    pub total: usize,
    pub mailbox: usize,
    pub line: usize,
    pub poll_lines: usize,
    pub poll_bytes: usize,
    pub alloc: usize,
    pub depth: u32,
    pub json_depth: usize,
    pub names: usize,
    pub fuel: i64,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            cap: 4194304,
            total: 1073741824,
            mailbox: 64,
            line: 65536,
            poll_lines: 64,
            poll_bytes: 262144,
            alloc: 1048576,
            depth: 10000,
            json_depth: 64,
            names: 100000,
            fuel: 10000,
        }
    }
}

impl Config {
    pub fn set(&mut self, flag: &str) -> Option<()> {
        let (name, value) = flag.strip_prefix("--")?.split_once('=')?;
        let value: u64 = value.parse().ok()?;
        let size = usize::try_from(value).ok();
        let some = size.filter(|&size| size > 0);
        match name {
            "cap" => self.cap = size?,
            "total" => self.total = size?,
            "mailbox" => self.mailbox = size?,
            "line" => self.line = size?,
            "poll-lines" => self.poll_lines = some?,
            "poll-bytes" => self.poll_bytes = some?,
            "alloc" => self.alloc = size?,
            "depth" => self.depth = u32::try_from(value).ok()?,
            "json-depth" => self.json_depth = size?,
            "names" => self.names = size?,
            "fuel" => self.fuel = i64::try_from(value).ok().filter(|&fuel| fuel > 0)?,
            _ => return None,
        }
        Some(())
    }
}

pub struct Kind {
    pub name: Vec<u16>,
    pub program: Program,
}

pub(super) enum Slot {
    Free {
        generation: u64,
    },
    Live {
        generation: u64,
        process: Box<Process>,
    },
    Ended {
        generation: u64,
        reason: End,
        cap: usize,
        handled: u64,
    },
}

pub struct Runtime {
    pub(super) config: Config,
    pub(super) names: Names,
    pub(super) kinds: Vec<Kind>,
    pub(super) table: HashMap<Vec<u16>, usize>,
    pub(super) slots: Vec<Slot>,
    pub(super) free: Vec<usize>,
    pub(super) ready: VecDeque<(usize, u64)>,
    pub(super) releases: Releases,
    pub(super) output: Output,
    pub(super) live: usize,
    pub(super) reserved: usize,
}

pub fn serve(config: Config, kinds: Vec<Kind>, names: Names) -> ! {
    // SAFETY: `PR_SET_THP_DISABLE` takes scalar integer arguments (`1, 0, 0, 0`) and mutates only
    // the current process's transparent-hugepage attribute.
    #[cfg(target_os = "linux")]
    unsafe {
        libc::prctl(libc::PR_SET_THP_DISABLE, 1, 0, 0, 0);
    }
    let mut input = Input::new(config.line, config.poll_bytes);
    let mut runtime = Runtime {
        config,
        names,
        kinds,
        table: HashMap::new(),
        slots: Vec::new(),
        free: Vec::new(),
        ready: VecDeque::new(),
        releases: Releases::default(),
        output: Output::default(),
        live: 0,
        reserved: 0,
    };
    loop {
        input.fill(runtime.ready.is_empty() && runtime.releases.is_empty());
        for _ in 0..runtime.config.poll_lines {
            let reply = match input.next() {
                Some(Line::Request(line)) => runtime.request(line),
                Some(Line::TooLong) => Some(failure(None, "too_large")),
                None => break,
            };
            runtime.output.extend(reply);
        }
        runtime.releases.step();
        if let Some((id, generation)) = runtime.ready.pop_front() {
            runtime.turn(id, generation);
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        for slot in &mut self.slots {
            if let Slot::Live { process, .. } = mem::replace(slot, Slot::Free { generation: 0 }) {
                process.release_all(&mut self.releases);
            }
        }
        while !self.releases.is_empty() {
            self.releases.step();
        }
    }
}

pub fn parse_json_image(
    text: &str,
    depth: usize,
    names: &Names,
) -> Result<tts_kernel::image::Image, &'static str> {
    let mut reader = json::Reader::new(text, depth);
    let mut image = tts_kernel::image::Image::default();
    let root = reader
        .value(
            1,
            &mut Some(json::Sink {
                image: &mut image,
                names,
            }),
        )
        .map_err(|_| "invalid JSON input")?;
    if !reader.finished() {
        return Err("trailing characters after JSON input");
    }
    image.seal(root);
    Ok(image)
}

pub fn check_image_type(
    message: &tts_kernel::message::MessageType,
    image: &tts_kernel::image::Image,
    names: &Names,
) -> Result<(), String> {
    let mut check = wire_check::Check::new(message, image);
    loop {
        let mut fuel = i64::MAX / 2;
        match check.step(message, image, names, &mut fuel) {
            wire_check::Outcome::Pending => {}
            wire_check::Outcome::Fits => return Ok(()),
            wire_check::Outcome::Misfit(segments) => {
                if segments.is_empty() {
                    return Err("input does not match declared type".to_string());
                }
                let mut path = String::from("input");
                for seg in segments {
                    match seg {
                        wire_check::Segment::Key(key) => {
                            path.push('.');
                            path.push_str(&String::from_utf16_lossy(names.units(key)));
                        }
                        wire_check::Segment::Index(idx) => {
                            path.push('[');
                            path.push_str(&idx.to_string());
                            path.push(']');
                        }
                    }
                }
                return Err(format!("input does not match declared type at {path}"));
            }
        }
    }
}

pub fn encode_value_json(
    region: &tts_kernel::region::Region,
    names: &Names,
    value: tts_kernel::value::Value,
    max_bytes: usize,
    max_depth: usize,
) -> Result<String, &'static str> {
    encode::encode_standalone(region, names, value, max_bytes, max_depth)
}
