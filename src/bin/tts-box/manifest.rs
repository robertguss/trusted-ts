use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::json::{Json, Kind};

const DEPTH: usize = 64;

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

pub struct Manifest {
    pub tts: PathBuf,
    pub flags: Vec<String>,
    pub processes: Vec<Process>,
    pub boxes: Vec<Boxed>,
    pub deadline: Duration,
    pub waiting: usize,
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

fn count(json: Option<&Json>, place: &str, default: u64) -> Result<u64, String> {
    let Some(json) = json else {
        return Ok(default);
    };
    let count = json.whole().filter(|count| *count > 0);
    count.ok_or_else(|| format!("{place} must be a whole number above 0"))
}

fn limit(flags: &[String], name: &str, default: usize) -> Result<usize, String> {
    let given = flags.iter().rev().find_map(|flag| flag.strip_prefix(name));
    match given {
        Some(value) => value
            .parse()
            .map_err(|_| format!("flags: {name}{value} is not a number")),
        None => Ok(default),
    }
}

fn real(path: &Path) -> Result<PathBuf, String> {
    path.canonicalize()
        .map_err(|error| format!("{}: {error}", path.display()))
}

fn beside(folder: &Path, ending: &str) -> PathBuf {
    let mut name = OsString::from(folder);
    name.push(ending);
    PathBuf::from(name)
}

fn flag(name: &str, path: &Path) -> OsString {
    let mut flag = OsString::from(name);
    flag.push(path);
    flag
}

fn unique<'n>(names: impl Iterator<Item = &'n String>, kind: &str) -> Result<(), String> {
    let mut seen = Vec::new();
    for name in names {
        if seen.contains(&name) {
            return Err(format!("two {kind} are named {name}"));
        }
        seen.push(name);
    }
    Ok(())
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
    if let Some(odd) = flags
        .iter()
        .find(|flag| !flag.starts_with("--") || !flag.contains('='))
    {
        return Err(format!("flags: {odd} is not written --name=value"));
    }
    let limits = match json.get("limits") {
        Some(limits) => Some(object(limits, "limits", &[], &["deadline", "waiting"])?),
        None => None,
    };
    let of = |key: &str| limits.and_then(|limits| limits.get(key));
    let deadline = count(of("deadline"), "limits.deadline", 5000)?;
    let waiting = count(of("waiting"), "limits.waiting", 64)?;

    let own = env::current_exe().map_err(|error| error.to_string())?;
    let tts = real(&own.with_file_name("tts"))?;
    let mut guarded = vec![file.clone(), tts.clone(), real(&own)?];
    let mut boxes = Vec::new();
    let mut writes = Vec::new();
    for found in list(json.get("boxes").unwrap(), "boxes")? {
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
        let parts = ["read", "write", "env", "net"];
        let grant = object(found.get("grant").unwrap(), "a grant", &parts, &[])?;
        let mut flags = Vec::new();
        for part in ["read", "write"] {
            for path in texts(grant.get(part).unwrap(), part)? {
                let path = real(&base.join(path))?;
                flags.push(flag(&format!("--{part}="), &path));
                if part == "write" {
                    writes.push(path);
                }
            }
        }
        for variable in texts(grant.get("env").unwrap(), "env")? {
            flags.push(OsString::from(format!("--env={variable}")));
        }
        match grant.get("net").unwrap().kind {
            Kind::Bool(true) => flags.push(OsString::from("--net")),
            Kind::Bool(false) => {}
            _ => return Err("net must be true or false".to_string()),
        }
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

    for write in &writes {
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
    }
    Ok(Manifest {
        tts,
        line: limit(&flags, "--line=", 65536)?,
        depth: limit(&flags, "--json-depth=", 64)?,
        flags,
        processes,
        boxes,
        deadline: Duration::from_millis(deadline),
        waiting: waiting as usize,
    })
}
