use std::collections::{BTreeMap, HashMap};
use std::convert::Infallible;
use std::env;
use std::io::{self, Write, stdin, stdout};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::path::Path;
use std::process::{Child, Command, Stdio, exit, id};
use std::time::Instant;

use crate::group;
use crate::install::node;
use crate::json::{Json, Kind, clipped, fits, quoted};
use crate::manifest::{self, Bound, Manifest};
use crate::peer::{Lines, Writer, read, unblock};

const CALLER: usize = 0;
const ENGINE: usize = 1;
const OUTPUT: usize = 3;
const ERROR: usize = 4;
const EACH: usize = 3;
const REAP: i32 = 5;

struct Chain {
    caller: u64,
    process: usize,
}

struct Sent {
    chain: Chain,
    from_box: Option<String>,
}

struct Ask {
    chain: Chain,
    tag: String,
    deadline: Instant,
}

struct Held {
    child: Child,
    input: Option<Writer>,
    output: Option<Lines>,
    error: Option<OwnedFd>,
    open: BTreeMap<u64, Ask>,
    alive: bool,
}

struct Host {
    manifest: Manifest,
    engine: Child,
    input: Writer,
    output: Lines,
    boxes: Vec<Held>,
    chains: HashMap<u64, Sent>,
    next: u64,
}

fn say(line: &str) {
    let mut out = stdout().lock();
    if writeln!(out, "{line}").and_then(|()| out.flush()).is_err() {
        exit(1);
    }
}

fn fail(caller: u64, code: &str) {
    say(&format!(r#"{{"id":{caller},"error":"{code}"}}"#));
}

fn watch(fd: Option<&OwnedFd>, events: i16) -> libc::pollfd {
    libc::pollfd {
        fd: fd.map_or(-1, AsRawFd::as_raw_fd),
        events,
        revents: 0,
    }
}

fn body(json: &Json) -> Option<String> {
    let text = |key: &str| json.get(key).map(|part| part.text().map(|_| part.raw));
    match (json.get("reply"), text("error"), text("text")) {
        (Some(reply), None, _) => Some(format!(r#""ok":{}"#, reply.raw)),
        (None, Some(Some(code)), None) => Some(format!(r#""error":"box_error","code":{code}"#)),
        (None, Some(Some(code)), Some(Some(text))) => Some(format!(
            r#""error":"box_error","code":{code},"text":{text}"#
        )),
        _ => None,
    }
}

fn parsed(line: &Option<Vec<u8>>, depth: usize) -> Option<Json<'_>> {
    let text = std::str::from_utf8(line.as_deref()?).ok()?;
    Json::parse(text, depth)
}

impl Host {
    fn finish(&mut self, status: i32) -> ! {
        let boxes = self.boxes.iter_mut().map(|held| &mut held.child);
        for child in boxes.chain([&mut self.engine]) {
            let _ = child.kill();
            let _ = child.wait();
        }
        exit(status);
    }

    fn gone(&mut self) -> ! {
        let asks = self.boxes.iter_mut().flat_map(|held| held.open.values());
        let callers = self
            .chains
            .values()
            .map(|sent| &sent.chain)
            .chain(asks.map(|ask| &ask.chain));
        for chain in callers {
            fail(chain.caller, "engine_gone");
        }
        self.finish(1);
    }

    fn send(
        &mut self,
        chain: Chain,
        envelope: &str,
        from_box: Option<String>,
    ) -> Result<(), Chain> {
        let line = format!(
            r#"{{"id":{},"op":"send","to":{},"msg":{envelope}}}"#,
            self.next,
            quoted(&self.manifest.processes[chain.process].name)
        );
        if line.len() > self.manifest.line || !fits(&line, self.manifest.depth) {
            return Err(chain);
        }
        self.chains.insert(self.next, Sent { chain, from_box });
        self.next += 1;
        self.input.push(&line);
        Ok(())
    }

    fn deliver(&mut self, chain: Chain, envelope: &str) {
        if let Err(chain) = self.send(chain, envelope, None) {
            fail(chain.caller, "too_large");
        }
    }

    fn answer(&mut self, chain: Chain, tag: &str, body: &str, from_box: bool) {
        let envelope = |body: &str| format!(r#"{{"from":"box","tag":{tag},{body}}}"#);
        let from_box = from_box.then(|| tag.to_string());
        if let Err(chain) = self.send(chain, &envelope(body), from_box) {
            self.deliver(chain, &envelope(r#""error":"too_large""#));
        }
    }

    fn kill(&mut self, index: usize) {
        let held = &mut self.boxes[index];
        held.alive = false;
        let _ = held.child.kill();
        held.input = None;
        held.output = None;
        held.error = None;
        for ask in std::mem::take(&mut held.open).into_values() {
            self.answer(ask.chain, &ask.tag, r#""error":"box_dead""#, false);
        }
    }

    fn expire(&mut self) {
        let now = Instant::now();
        for index in 0..self.boxes.len() {
            let open = &mut self.boxes[index].open;
            let late: Vec<u64> = open
                .iter()
                .filter(|(_, ask)| ask.deadline <= now)
                .map(|(id, _)| *id)
                .collect();
            for id in &late {
                let ask = self.boxes[index].open.remove(id).unwrap();
                self.answer(ask.chain, &ask.tag, r#""error":"timeout""#, false);
            }
            if !late.is_empty() {
                self.kill(index);
            }
        }
    }

    fn ask(&mut self, chain: Chain, ask: &Json) {
        let part = |key: &str| ask.get(key);
        let (Some(name), Some(function), Some(arguments), Some(tag)) =
            (part("box"), part("fn"), part("args"), part("tag"))
        else {
            return fail(chain.caller, "bad_return");
        };
        let short = |text: &String| text.encode_utf16().count() <= 64;
        let tagged = match &tag.kind {
            Kind::Number(_) => true,
            Kind::String(text) => short(text),
            _ => false,
        };
        let (Some(name), Some(_), Some(_), true, 4) = (
            name.text(),
            function.text(),
            arguments.items(),
            tagged,
            ask.entries().len(),
        ) else {
            return fail(chain.caller, "bad_return");
        };
        let handed = &self.manifest.processes[chain.process].boxes;
        let found = handed
            .iter()
            .find(|index| self.manifest.boxes[**index].name == name);
        let Some(&index) = found else {
            return self.answer(chain, tag.raw, r#""error":"no_box""#, false);
        };
        let held = &mut self.boxes[index];
        if !held.alive {
            return self.answer(chain, tag.raw, r#""error":"box_dead""#, false);
        }
        if held.open.len() >= self.manifest.waiting {
            return self.answer(chain, tag.raw, r#""error":"box_busy""#, false);
        }
        let Some(input) = held.input.as_mut() else {
            return self.answer(chain, tag.raw, r#""error":"box_dead""#, false);
        };
        let call = format!(
            r#"{{"id":{},"fn":{},"args":{}}}"#,
            self.next, function.raw, arguments.raw
        );
        input.push(&call);
        let asked = Ask {
            chain,
            tag: tag.raw.to_string(),
            deadline: Instant::now() + self.manifest.deadline,
        };
        held.open.insert(self.next, asked);
        self.next += 1;
    }

    fn replied(&mut self, line: Option<Vec<u8>>) {
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(sent)) = (json, id.and_then(|id| self.chains.remove(&id))) else {
            self.gone();
        };
        let chain = sent.chain;
        if let Some(error) = json.get("error") {
            if error.text() == Some("bad_message")
                && let Some(tag) = sent.from_box
            {
                return self.answer(chain, &tag, r#""error":"bad_answer""#, false);
            }
            let reason = json.get("reason");
            let reason = reason.map_or(String::new(), |reason| {
                format!(r#","reason":{}"#, reason.raw)
            });
            let at = json
                .get("at")
                .map_or(String::new(), |at| format!(r#","at":{}"#, at.raw));
            let caller = chain.caller;
            return say(&format!(
                r#"{{"id":{caller},"error":{}{reason}{at}}}"#,
                error.raw
            ));
        }
        match json.get("reply").map_or(&[][..], Json::entries) {
            [(key, value)] if key == "reply" => {
                say(&format!(
                    r#"{{"id":{},"reply":{}}}"#,
                    chain.caller, value.raw
                ));
            }
            [(key, value)] if key == "ask" => self.ask(chain, value),
            _ => fail(chain.caller, "bad_return"),
        }
    }

    fn answered(&mut self, index: usize, line: Option<Vec<u8>>) {
        let depth = self.manifest.depth;
        let shallow = line.as_deref().and_then(|line| clipped(line, depth));
        let deep = shallow.is_some();
        let line = shallow.or(line);
        let json = parsed(&line, depth);
        let large = || r#""error":"too_large""#.to_string();
        let body = json.as_ref().and_then(body);
        let body = body.map(|body| if deep { large() } else { body });
        let asked = json.as_ref().and_then(|json| json.get("id")?.whole());
        let open = &mut self.boxes[index].open;
        match (body, asked.and_then(|id| open.remove(&id))) {
            (Some(body), Some(ask)) => self.answer(ask.chain, &ask.tag, &body, !deep),
            (_, ask) => {
                open.extend(asked.zip(ask));
                self.kill(index);
            }
        }
    }

    fn asked(&mut self, line: Option<Vec<u8>>) {
        if line.is_none() {
            return say(r#"{"id":null,"error":"too_large"}"#);
        }
        let json = parsed(&line, self.manifest.depth);
        let id = json.as_ref().and_then(|json| json.get("id")?.whole());
        let (Some(json), Some(caller)) = (json, id) else {
            return say(r#"{"id":null,"error":"bad_request"}"#);
        };
        let Some(op) = json.get("op").and_then(Json::text) else {
            return fail(caller, "bad_request");
        };
        if op != "send" {
            return fail(caller, "unknown_op");
        }
        let (Some(to), Some(message)) = (json.get("to").and_then(Json::text), json.get("msg"))
        else {
            return fail(caller, "bad_request");
        };
        let processes = &self.manifest.processes;
        let Some(process) = processes.iter().position(|process| process.name == to) else {
            return fail(caller, "unknown_name");
        };
        let envelope = format!(r#"{{"from":"caller","msg":{}}}"#, message.raw);
        self.deliver(Chain { caller, process }, &envelope);
    }

    fn serve(&mut self, mut caller: Lines) -> ! {
        let mut scratch = vec![0; 4096];
        loop {
            if !self.input.flush() {
                self.gone();
            }
            for index in 0..self.boxes.len() {
                if self.boxes[index]
                    .input
                    .as_mut()
                    .is_some_and(|input| !input.flush())
                {
                    self.kill(index);
                }
            }
            let room = self.input.pending() < 4 * self.manifest.line;
            let mut fds = vec![
                watch(room.then_some(&caller.fd), libc::POLLIN),
                watch(Some(&self.output.fd), libc::POLLIN),
                watch(
                    (self.input.pending() > 0).then_some(&self.input.fd),
                    libc::POLLOUT,
                ),
            ];
            for held in &self.boxes {
                fds.push(watch(
                    held.output.as_ref().map(|output| &output.fd),
                    libc::POLLIN,
                ));
                fds.push(watch(held.error.as_ref(), libc::POLLIN));
                let input = held
                    .input
                    .as_ref()
                    .filter(|input| input.pending() > 0)
                    .map(|input| &input.fd);
                fds.push(watch(input, libc::POLLOUT));
            }
            let deadlines = self.boxes.iter().flat_map(|held| held.open.values());
            let wait = deadlines.map(|ask| ask.deadline).min().map_or(-1, |first| {
                let left = first.saturating_duration_since(Instant::now());
                i32::try_from(left.as_millis() + 1).unwrap_or(i32::MAX)
            });
            let ended = self.boxes.iter_mut().filter(|held| !held.alive);
            let dying = ended.fold(false, |dying, held| {
                dying | matches!(held.child.try_wait(), Ok(None))
            });
            let wait = if dying && !(0..REAP).contains(&wait) {
                REAP
            } else {
                wait
            };
            unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
            let ready = |index: usize| fds[index].revents != 0;
            for index in 0..self.boxes.len() {
                let held = &mut self.boxes[index];
                if held.alive && ready(ERROR + EACH * index) {
                    let error = held.error.take();
                    held.error = error.filter(|error| read(error, &mut scratch).is_some());
                }
                if ready(OUTPUT + EACH * index)
                    && let Some(output) = held.output.as_mut()
                {
                    let (lines, open) = output.pull();
                    for line in lines {
                        if self.boxes[index].alive {
                            self.answered(index, line);
                        }
                    }
                    if !open && self.boxes[index].alive {
                        self.kill(index);
                    }
                }
            }
            self.expire();
            if ready(ENGINE) {
                let (lines, open) = self.output.pull();
                for line in lines {
                    self.replied(line);
                }
                if !open {
                    self.gone();
                }
            }
            if ready(CALLER) {
                let (lines, open) = caller.pull();
                for line in lines {
                    self.asked(line);
                }
                if !open {
                    self.finish(0);
                }
            }
        }
    }
}

fn engine(manifest: &Manifest) -> Result<(Child, Writer, Lines), String> {
    let failed = |error: io::Error| error.to_string();
    let mut programs: Vec<&Path> = Vec::new();
    for process in &manifest.processes {
        if !programs.contains(&process.program.as_path()) {
            programs.push(&process.program);
        }
    }
    let mut engine = Command::new(&manifest.tts);
    engine.arg("run").args(&manifest.flags).args(programs);
    engine.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut engine = engine.spawn().map_err(failed)?;
    let mut input = Writer::new(engine.stdin.take().unwrap().into());
    let mut output = Lines::new(engine.stdout.take().unwrap().into(), manifest.line);
    for process in &manifest.processes {
        let file = process.program.file_name().unwrap().to_string_lossy();
        let kind = quoted(file.strip_suffix(".ts").unwrap_or(&file));
        let name = quoted(&process.name);
        input.push(&format!(
            r#"{{"id":0,"op":"spawn","kind":{kind},"name":{name}}}"#
        ));
        let mut open = input.flush();
        let mut spawned = false;
        while !spawned {
            if !open {
                let _ = engine.wait();
                return Err("the engine did not start".to_string());
            }
            let (lines, more) = output.pull();
            open = more;
            for line in lines {
                let json = parsed(&line, manifest.depth);
                let ok = json.as_ref().and_then(|json| json.get("ok"));
                if !matches!(ok.map(|ok| &ok.kind), Some(Kind::Bool(true))) {
                    let _ = engine.kill();
                    let line = String::from_utf8_lossy(line.as_deref().unwrap_or_default());
                    return Err(format!("the engine did not start a process: {line}"));
                }
                spawned = true;
            }
        }
    }
    unblock(&input.fd);
    unblock(&output.fd);
    Ok((engine, input, output))
}

fn launcher(own: &Path, manifest: &Manifest, index: usize) -> Command {
    let (mut command, limit) = match manifest.bound {
        Bound::Group(memory) => (group::scope(memory, own), format!("--memory={memory}")),
        Bound::Space(space) => (Command::new(own), format!("--address-space={space}")),
    };
    command.arg("run").arg(id().to_string());
    command.arg(&manifest.boxes[index].folder).arg(limit);
    command.arg(format!("--descriptors={}", manifest.descriptors));
    command
}

fn trial(own: &Path, node: &Path, manifest: &Manifest) -> Result<(), String> {
    let mut command = launcher(own, manifest, 0);
    command.arg("--").arg(node).args(["-e", "0"]);
    let tried = command.stdin(Stdio::null()).output();
    let tried = tried.map_err(|error| format!("systemd-run: {error}"))?;
    if tried.status.success() {
        return Ok(());
    }
    let said = group::said(tried.status, &[&tried.stderr]);
    Err(format!("no box starts in a memory group: {said}"))
}

fn boxed(own: &Path, node: &Path, manifest: &Manifest, index: usize) -> io::Result<Held> {
    let held = &manifest.boxes[index];
    let mut command = launcher(own, manifest, index);
    command.args(&held.flags).arg("--").arg(node);
    command.arg(held.folder.join("entry.mjs"));
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    command.stderr(Stdio::piped());
    let mut child = command.spawn()?;
    let input: OwnedFd = child.stdin.take().unwrap().into();
    let output: OwnedFd = child.stdout.take().unwrap().into();
    let error: OwnedFd = child.stderr.take().unwrap().into();
    for fd in [&input, &output, &error] {
        unblock(fd);
    }
    Ok(Held {
        child,
        input: Some(Writer::new(input)),
        output: Some(Lines::new(output, manifest.line)),
        error: Some(error),
        open: BTreeMap::new(),
        alive: true,
    })
}

pub fn run(file: &Path) -> Result<Infallible, String> {
    let failed = |error: io::Error| error.to_string();
    let manifest = manifest::read(file)?;
    let node = node()?;
    let own = env::current_exe().map_err(failed)?;
    if matches!(manifest.bound, Bound::Group(_)) && !manifest.boxes.is_empty() {
        trial(&own, &node, &manifest)?;
    }
    let (engine, input, output) = engine(&manifest)?;
    let mut boxes = Vec::new();
    for index in 0..manifest.boxes.len() {
        boxes.push(boxed(&own, &node, &manifest, index).map_err(failed)?);
    }
    let caller = stdin().as_fd().try_clone_to_owned().map_err(failed)?;
    let caller = Lines::new(caller, manifest.line);
    let mut host = Host {
        manifest,
        engine,
        input,
        output,
        boxes,
        chains: HashMap::new(),
        next: 1,
    };
    host.serve(caller)
}
