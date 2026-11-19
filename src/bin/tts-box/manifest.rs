use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::group;
use crate::install::programs;
use crate::json::{DEPTH, Json, Kind};
use crate::path::{beside, flag, real};
use tts::runtime::Config;

pub struct Process {
    pub name: String,
    pub program: PathBuf,
    pub boxes: Vec<usize>,
}

pub struct Boxed {
    pub name: String,
    pub folder: PathBuf,
    pub flags: Vec<OsString>,
}

pub enum Bound {
    Group(u64),
    Space(u64),
}

pub struct Manifest {
    pub tts: PathBuf,
    pub flags: Vec<String>,
    pub processes: Vec<Process>,
    pub boxes: Vec<Boxed>,
    pub deadline: Duration,
    pub waiting: usize,
    pub bound: Bound,
    pub descriptors: u64,
    pub line: usize,
    pub depth: usize,
}

fn object<'j, 'a>(
    json: &'j Json<'a>,
    place: &str,
    required: &[&str],
    optional: &[&str],
) -> Result<&'j Json<'a>, String> {
    if !matches!(json.kind, Kind::Object(_)) {
        return Err(format!("{place} must be an object"));
    }
    if let Some(missing) = required.iter().find(|key| json.get(key).is_none()) {
        return Err(format!("{place} has no {missing}"));
    }
    let named = |key: &str| required.contains(&key) || optional.contains(&key);
    match json.entries().iter().find(|(key, _)| !named(key)) {
        Some((key, _)) => Err(format!("{place} has the unknown key {key}")),
        None => Ok(json),
    }
}

fn text(json: &Json, place: &str) -> Result<String, String> {
    let text = json.text().map(str::to_string);
    text.ok_or_else(|| format!("{place} must be a string"))
}

fn list<'j, 'a>(json: &'j Json<'a>, place: &str) -> Result<&'j [Json<'a>], String> {
    json.items()
        .ok_or_else(|| format!("{place} must be an array"))
}

fn texts(json: &Json, place: &str) -> Result<Vec<String>, String> {
    let items = list(json, place)?.iter();
    items.map(|item| text(item, place)).collect()
}

fn whole(json: &Json, place: &str) -> Result<u64, String> {
    let count = json.whole().filter(|count| *count > 0);
    count.ok_or_else(|| format!("{place} must be a whole number above 0"))
}

fn count(json: Option<&Json>, place: &str, default: u64) -> Result<u64, String> {
    json.map_or(Ok(default), |json| whole(json, place))
}

fn unique<'n>(names: impl Iterator<Item = &'n String>, kind: &str) -> Result<(), String> {
    let mut seen = HashSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(format!("two {kind} are named {name}"));
        }
    }
    Ok(())
}

fn granted(
    grant: &Json,
    base: &Path,
    paths: &mut Vec<(bool, PathBuf)>,
) -> Result<Vec<OsString>, String> {
    let parts = ["read", "write", "env", "net"];
    let grant = object(grant, "a grant", &parts, &["listen"])?;
    let mut flags = Vec::new();
    for part in ["read", "write"] {
        for path in texts(grant.get(part).unwrap(), part)? {
            let path = real(&base.join(path))?;
            flags.push(flag(&format!("--{part}="), &path));
            paths.push((part == "write", path));
        }
    }
    for variable in texts(grant.get("env").unwrap(), "env")? {
        flags.push(OsString::from(format!("--env={variable}")));
    }
    let net = match grant.get("net").unwrap().kind {
        Kind::Bool(net) => net,
        _ => return Err("net must be true or false".to_string()),
    };
    let listen = match grant.get("listen").map(|listen| &listen.kind) {
        None => false,
        Some(Kind::Bool(listen)) => *listen,
        Some(_) => return Err("listen must be true or false".to_string()),
    };
    if listen && !net {
        return Err("listen needs net".to_string());
    }
    flags.extend(net.then(|| OsString::from("--net")));
    flags.extend(listen.then(|| OsString::from("--listen")));
    Ok(flags)
}

pub fn read(file: &Path) -> Result<Manifest, String> {
    let file = real(file)?;
    let base = file.parent().unwrap();
    let content =
        fs::read_to_string(&file).map_err(|error| format!("{}: {error}", file.display()))?;
    let json = Json::parse(&content, DEPTH).ok_or("the manifest is not valid JSON")?;
    let keys = ["processes", "boxes"];
    let json = object(&json, "the manifest", &keys, &["flags", "limits"])?;

    let flags = json
        .get("flags")
        .map_or(Ok(Vec::new()), |flags| texts(flags, "flags"))?;
    let mut config = Config::default();
    if let Some(odd) = flags.iter().find(|flag| config.set(flag).is_none()) {
        return Err(format!("flags: {odd} is not a flag of tts run"));
    }
    let limits = match json.get("limits") {
        Some(limits) => {
            let keys = [
                "deadline",
                "waiting",
                "memory",
                "addressSpace",
                "descriptors",
            ];
            Some(object(limits, "limits", &[], &keys)?)
        }
        None => None,
    };
    let of = |key: &str| limits.and_then(|limits| limits.get(key));
    let deadline = count(of("deadline"), "limits.deadline", 5000)?;
    let waiting = count(of("waiting"), "limits.waiting", 64)?;
    let descriptors = count(of("descriptors"), "limits.descriptors", 64)?;
    let bound = match (of("memory"), of("addressSpace")) {
        (Some(_), Some(_)) => return Err("limits names both memory and addressSpace".to_string()),
        (None, Some(space)) => Bound::Space(whole(space, "limits.addressSpace")?),
        (memory, None) => Bound::Group(count(memory, "limits.memory", 1_073_741_824)?),
    };

    let own = env::current_exe().map_err(|error| error.to_string())?;
    let tts = real(&own.with_file_name("tts"))?;
    let mut guarded = vec![file.clone(), tts.clone(), real(&own)?];
    let listed = list(json.get("boxes").unwrap(), "boxes")?;
    if !listed.is_empty() {
        guarded.extend(programs()?);
        if matches!(bound, Bound::Group(_)) {
            guarded.extend(group::guarded()?);
        }
    }
    let mut boxes = Vec::new();
    let mut paths = Vec::new();
    for found in listed {
        let keys = ["name", "folder", "lockfile", "grant"];
        let found = object(found, "a box", &keys, &[])?;
        let name = text(found.get("name").unwrap(), "a box's name")?;
        let folder = real(&base.join(text(found.get("folder").unwrap(), "folder")?))?;
        let stamp = beside(&folder, ".stamp");
        let approved = text(found.get("lockfile").unwrap(), "lockfile")?;
        let stamped =
            fs::read_to_string(&stamp).map_err(|error| format!("{}: {error}", stamp.display()))?;
        if stamped.strip_suffix('\n') != Some(approved.as_str()) {
            return Err(format!(
                "box {name}: its stamp differs from the approved lockfile"
            ));
        }
        let flags = granted(found.get("grant").unwrap(), base, &mut paths)?;
        guarded.extend([folder.clone(), real(&stamp)?]);
        boxes.push(Boxed {
            name,
            folder,
            flags,
        });
    }
    unique(boxes.iter().map(|held| &held.name), "boxes")?;

    let mut processes = Vec::new();
    let mut handed = Vec::new();
    for found in list(json.get("processes").unwrap(), "processes")? {
        let found = object(found, "a process", &["name", "program", "boxes"], &[])?;
        let name = text(found.get("name").unwrap(), "a process's name")?;
        let program = real(&base.join(text(found.get("program").unwrap(), "program")?))?;
        let mut held = Vec::new();
        for wanted in texts(found.get("boxes").unwrap(), "a process's boxes")? {
            let index = boxes.iter().position(|held| held.name == wanted);
            let index = index.ok_or_else(|| format!("process {name} names no box {wanted}"))?;
            if handed.contains(&index) {
                return Err(format!("box {wanted} is handed out more than once"));
            }
            handed.push(index);
            held.push(index);
        }
        guarded.push(program.clone());
        processes.push(Process {
            name,
            program,
            boxes: held,
        });
    }
    unique(processes.iter().map(|process| &process.name), "processes")?;

    let writes = paths.iter().filter(|(write, _)| *write);
    for (_, write) in writes {
        if let Some(kept) = guarded
            .iter()
            .find(|kept| write.starts_with(kept) || kept.starts_with(write))
        {
            return Err(format!(
                "the write path {} reaches {}",
                write.display(),
                kept.display()
            ));
        }
        let inside = |path: &PathBuf| path != write && path.starts_with(write);
        if let Some((_, inner)) = paths.iter().find(|(_, path)| inside(path)) {
            return Err(format!(
                "the write path {} holds the granted path {}",
                write.display(),
                inner.display()
            ));
        }
    }
    Ok(Manifest {
        tts,
        line: config.line,
        depth: config.json_depth,
        flags,
        processes,
        boxes,
        deadline: Duration::from_millis(deadline),
        waiting: waiting as usize,
        bound,
        descriptors,
    })
}
