use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

#[cfg(target_os = "linux")]
use super::group;
use super::http::{
    HttpOrigin, is_header_token, is_header_value, is_reserved_header, parse_origin_url,
};
use super::json::{DEPTH, Json, Kind};
use super::listen::auth::{InboundAuth, parse_listen_auth};
use super::listen::tls::{LoadedTls, TlsSpec, load_server_config};
use super::lockfile::{check_boxes_supported, programs};
use super::path::{beside, flag, links, real, settled};
use super::supervise::RestartPolicy;
use tts::runtime::Config;

const FORBIDDEN_COMPONENTS: [&str; 5] = [".git", ".github", ".ssh", ".npmrc", "CLAUDE.md"];
const HOME_GUARDED: [&str; 13] = [
    ".ssh",
    ".npmrc",
    ".gnupg",
    ".aws",
    ".kube",
    ".docker",
    ".netrc",
    ".git-credentials",
    ".gitconfig",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
];
const REPO_GUARDED: [&str; 8] = [
    ".git",
    ".github",
    ".claude",
    ".agents",
    "CLAUDE.md",
    "AGENTS.md",
    "package.json",
    "package-lock.json",
];

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerGrant {
    Static(usize),
    Pool(usize),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ListenParse {
    Text,
    Json,
}

pub struct Process {
    pub name: String,
    pub program: PathBuf,
    pub description: Option<String>,
    pub boxes: Vec<usize>,
    pub http: Vec<usize>,
    pub peers: Vec<PeerGrant>,
    pub timer: bool,
    #[allow(dead_code)]
    pub allow_labels: Vec<String>,
    #[allow(dead_code)]
    pub reply_labels: Vec<String>,
}

pub struct Pool {
    pub name: String,
    pub kind: String,
    pub program: PathBuf,
    pub cap: Option<u64>,
    pub http: Vec<usize>,
    pub peers: Vec<PeerGrant>,
    pub timer: bool,
    #[allow(dead_code)]
    pub allow_labels: Vec<String>,
    #[allow(dead_code)]
    pub reply_labels: Vec<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ListenMode {
    Http,
    Mcp,
    Admin,
}

pub(crate) enum ListenTarget {
    Http {
        to: usize,
        parse: ListenParse,
    },
    Mcp {
        path: String,
        allowed_origins: Vec<String>,
    },
    Admin,
}

pub struct Listener {
    pub name: String,
    pub bind: SocketAddr,
    pub(crate) target: ListenTarget,
    pub(crate) auth: Option<InboundAuth>,
    pub(crate) tls: Option<LoadedTls>,
}

pub struct Boxed {
    pub name: String,
    pub folder: PathBuf,
    pub lockfile: String,
    pub flags: Vec<OsString>,
    pub restart: Option<RestartPolicy>,
    #[allow(dead_code)]
    pub allow_labels: Vec<String>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub enum Bound {
    Group {
        memory: u64,
        tasks: u64,
        cpu_weight: u64,
    },
    Space(u64),
}

pub struct Manifest {
    pub tts: PathBuf,
    pub flags: Vec<String>,
    pub processes: Vec<Process>,
    pub pools: Vec<Pool>,
    pub listen: Vec<Listener>,
    pub boxes: Vec<Boxed>,
    pub http: Vec<HttpOrigin>,
    pub deadline: Duration,
    pub waiting: usize,
    pub snapshot_every: u64,
    pub bound: Bound,
    pub descriptors: u64,
    pub line: usize,
    pub depth: usize,
}

impl Manifest {
    pub(crate) fn has_mcp_listen(&self) -> bool {
        self.listen
            .iter()
            .any(|l| matches!(l.target, ListenTarget::Mcp { .. }))
    }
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

fn label_tags(json: Option<&Json>, place: &str) -> Result<Vec<String>, String> {
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    let mut tags = Vec::new();
    for tag in texts(json, place)? {
        if tag.is_empty() || !tag.bytes().all(|b| (0x21..=0x7E).contains(&b)) {
            return Err(format!("{place} must hold non-empty ASCII label tags"));
        }
        if tags.contains(&tag) {
            return Err(format!("{place} lists label {tag} twice"));
        }
        tags.push(tag);
    }
    Ok(tags)
}

fn tcp_ports(json: Option<&Json>, place: &str) -> Result<Vec<u16>, String> {
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    let mut ports = Vec::new();
    for item in list(json, place)? {
        let port = whole(item, place)
            .ok()
            .and_then(|n| u16::try_from(n).ok())
            .ok_or_else(|| format!("{place} must hold TCP ports from 1 to 65535"))?;
        if ports.contains(&port) {
            return Err(format!("{place} lists port {port} twice"));
        }
        ports.push(port);
    }
    Ok(ports)
}

fn forbidden_component(path: &Path) -> Option<&'static str> {
    for comp in path.components() {
        if let Component::Normal(name) = comp
            && let Some(text) = name.to_str()
            && let Some(&hit) = FORBIDDEN_COMPONENTS.iter().find(|&&bad| bad == text)
        {
            return Some(hit);
        }
    }
    None
}

fn home_and_workspace(manifest_file: &Path) -> Result<Vec<PathBuf>, String> {
    let cwd = env::current_dir().map_err(|error| error.to_string())?;
    let mut candidates = Vec::new();
    if let Some(home) = env::var_os("HOME").filter(|home| !home.is_empty()) {
        let home_dir = cwd.join(home);
        for entry in HOME_GUARDED {
            candidates.push(home_dir.join(entry));
        }
    }
    let settled_cwd = settled(&cwd);
    let mut seen_roots = HashSet::new();
    for start in [manifest_file, cwd.as_path(), settled_cwd.as_path()] {
        for ancestor in start.ancestors() {
            if fs::symlink_metadata(ancestor.join(".git")).is_ok()
                && seen_roots.insert(ancestor.to_path_buf())
            {
                for entry in REPO_GUARDED {
                    candidates.push(ancestor.join(entry));
                }
            }
        }
    }
    let mut kept = Vec::new();
    for path in candidates {
        links(&path, &mut kept);
        kept.push(settled(&path));
    }
    Ok(kept)
}

fn granted(
    grant: &Json,
    base: &Path,
    paths: &mut Vec<(bool, PathBuf)>,
) -> Result<Vec<OsString>, String> {
    let parts = ["read", "write", "env", "net"];
    let optional = ["listen", "connectTcp", "bindTcp"];
    let grant = object(grant, "a grant", &parts, &optional)?;
    let mut flags = Vec::new();
    for part in ["read", "write"] {
        for raw_path in texts(grant.get(part).unwrap(), part)? {
            let joined = base.join(&raw_path);
            let resolved = real(&joined)?;
            if part == "write"
                && let Some(hit) =
                    forbidden_component(&joined).or_else(|| forbidden_component(&resolved))
            {
                return Err(format!(
                    "the write path {} reaches {hit}",
                    resolved.display()
                ));
            }
            flags.push(flag(&format!("--{part}="), &resolved));
            paths.push((part == "write", resolved));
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
    let connect_tcp = tcp_ports(grant.get("connectTcp"), "connectTcp")?;
    let bind_tcp = tcp_ports(grant.get("bindTcp"), "bindTcp")?;
    if net && (!connect_tcp.is_empty() || !bind_tcp.is_empty()) {
        return Err("connectTcp and bindTcp cannot be used with net: true".to_string());
    }
    if listen && !net && bind_tcp.is_empty() {
        return Err("listen needs net or bindTcp".to_string());
    }
    flags.extend(net.then(|| OsString::from("--net")));
    flags.extend(listen.then(|| OsString::from("--listen")));
    for port in connect_tcp {
        flags.push(OsString::from(format!("--connect-tcp={port}")));
    }
    for port in bind_tcp {
        flags.push(OsString::from(format!("--bind-tcp={port}")));
    }
    Ok(flags)
}

fn parse_http_origins(json: Option<&Json>) -> Result<Vec<HttpOrigin>, String> {
    let Some(json) = json else {
        return Ok(Vec::new());
    };
    let mut origins = Vec::new();
    for item in list(json, "http")? {
        let item = object(
            item,
            "an http entry",
            &["name", "origin"],
            &["headers", "allowPrivate", "allowLabels"],
        )?;
        let name = text(item.get("name").unwrap(), "an http entry's name")?;
        let allow_private = match item.get("allowPrivate").map(|v| &v.kind) {
            None => false,
            Some(Kind::Bool(flag)) => *flag,
            Some(_) => return Err("allowPrivate must be true or false".to_string()),
        };
        let origin_raw = text(item.get("origin").unwrap(), "origin")?;
        let (https, host, port, host_header) = parse_origin_url(&origin_raw, allow_private)
            .map_err(|reason| format!("http {name}: {reason}"))?;

        let mut secret_headers = Vec::new();
        let mut secret_envs = Vec::new();
        if let Some(headers_obj) = item.get("headers") {
            if !matches!(headers_obj.kind, Kind::Object(_)) {
                return Err(format!("http {name}: headers must be an object"));
            }
            let mut seen_lower = HashSet::new();
            for (header_name, spec) in headers_obj.entries() {
                if !is_header_token(header_name) || is_reserved_header(header_name) {
                    return Err(format!(
                        "http {name}: invalid or reserved secret header {header_name}"
                    ));
                }
                if !seen_lower.insert(header_name.to_ascii_lowercase()) {
                    return Err(format!(
                        "http {name}: duplicate secret header {header_name}"
                    ));
                }
                let spec = object(spec, "a secret header", &["env"], &["prefix"])?;
                let env_name = text(spec.get("env").unwrap(), "a secret header's env")?;
                if env_name.is_empty() {
                    return Err(format!("http {name}: secret header env must not be empty"));
                }
                let prefix = match spec.get("prefix") {
                    Some(p) => text(p, "a secret header's prefix")?,
                    None => String::new(),
                };
                if !is_header_value(&prefix) {
                    return Err(format!(
                        "http {name}: invalid prefix for header {header_name}"
                    ));
                }
                let secret = env::var(&env_name)
                    .ok()
                    .filter(|val| !val.is_empty() && is_header_value(val))
                    .ok_or_else(|| {
                        format!("http {name}: secret environment variable {env_name} is unset, empty or invalid")
                    })?;
                secret_headers.push((header_name.clone(), format!("{prefix}{secret}")));
                if !secret_envs.contains(&env_name) {
                    secret_envs.push(env_name);
                }
            }
        }
        let allow_labels =
            label_tags(item.get("allowLabels"), &format!("http {name} allowLabels"))?;
        origins.push(HttpOrigin {
            name,
            https,
            host,
            port,
            host_header,
            allow_private,
            secret_headers,
            secret_envs,
            allow_labels,
        });
    }
    unique(origins.iter().map(|o| &o.name), "http entries")?;
    Ok(origins)
}

fn parse_restart(json: Option<&Json>, box_name: &str) -> Result<Option<RestartPolicy>, String> {
    let Some(json) = json else {
        return Ok(None);
    };
    if json.text() == Some("never") {
        return Ok(None);
    }
    let spec = object(
        json,
        &format!("box {box_name} restart"),
        &[],
        &["initialMs", "maxMs", "maxRestarts", "windowMs"],
    )
    .map_err(|_| format!("box {box_name}: restart must be \"never\" or a valid restart object"))?;
    let initial_ms = count(spec.get("initialMs"), "restart.initialMs", 100)?;
    let max_ms = count(spec.get("maxMs"), "restart.maxMs", 5000)?;
    let max_restarts = count(spec.get("maxRestarts"), "restart.maxRestarts", 5)?;
    let window_ms = count(spec.get("windowMs"), "restart.windowMs", 60_000)?;
    if initial_ms > 60_000
        || max_ms > 300_000
        || max_restarts > 1000
        || window_ms > 3_600_000
        || initial_ms > max_ms
    {
        return Err(format!("box {box_name}: restart value out of range"));
    }
    Ok(Some(RestartPolicy {
        initial_ms,
        max_ms,
        max_restarts: max_restarts as usize,
        window: Duration::from_millis(window_ms),
    }))
}

fn valid_actor_name(name: &str, label: &str) -> Result<(), String> {
    if name.is_empty() || name.contains(':') {
        return Err(format!(
            "{label} {name:?} must be non-empty and hold no ':'"
        ));
    }
    Ok(())
}

fn parse_peer_grants(
    raw_peers: &[String],
    owner: &str,
    process_names: &[String],
    pool_names: &[String],
) -> Result<Vec<PeerGrant>, String> {
    let mut grants = Vec::with_capacity(raw_peers.len());
    for entry in raw_peers {
        let grant = if let Some(pool_name) = entry.strip_suffix(":*") {
            let idx = pool_names
                .iter()
                .position(|n| n == pool_name)
                .ok_or_else(|| format!("{owner} names no pool {pool_name}"))?;
            PeerGrant::Pool(idx)
        } else {
            if entry.contains(':') {
                return Err(format!("{owner} has invalid peer entry {entry}"));
            }
            let idx = process_names
                .iter()
                .position(|n| n == entry)
                .ok_or_else(|| format!("{owner} names no peer process {entry}"))?;
            PeerGrant::Static(idx)
        };
        if grants.contains(&grant) {
            return Err(format!("{owner} lists peer {entry} twice"));
        }
        grants.push(grant);
    }
    Ok(grants)
}

fn bool_opt(json: Option<&Json>, place: &str, default: bool) -> Result<bool, String> {
    match json.map(|v| &v.kind) {
        None => Ok(default),
        Some(Kind::Bool(flag)) => Ok(*flag),
        Some(_) => Err(format!("{place} must be true or false")),
    }
}

fn parse_process_description(val: Option<&Json>, name: &str) -> Result<Option<String>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    let desc = text(val, &format!("process {name} description"))?;
    if desc.is_empty() || desc.len() > 512 {
        return Err(format!(
            "process {name}: description must be 1 to 512 UTF-8 bytes"
        ));
    }
    Ok(Some(desc))
}

fn parse_listen_mode(val: Option<&Json>, name: &str) -> Result<ListenParse, String> {
    match val {
        None => Ok(ListenParse::Text),
        Some(v) => match v.text() {
            Some("text") => Ok(ListenParse::Text),
            Some("json") => Ok(ListenParse::Json),
            _ => Err(format!("listen {name}: parse must be \"text\" or \"json\"")),
        },
    }
}

fn parse_listen_tls(
    val: Option<&Json>,
    base: &Path,
    name: &str,
) -> Result<Option<LoadedTls>, String> {
    let Some(val) = val else {
        return Ok(None);
    };
    let tls_obj = object(val, &format!("listen {name} tls"), &["cert", "key"], &[])?;
    let cert_raw = text(
        tls_obj.get("cert").ok_or("missing tls.cert")?,
        &format!("listen {name} tls.cert"),
    )?;
    let key_raw = text(
        tls_obj.get("key").ok_or("missing tls.key")?,
        &format!("listen {name} tls.key"),
    )?;
    if cert_raw.is_empty() || key_raw.is_empty() {
        return Err(format!(
            "listen {name}: tls.cert and tls.key must not be empty"
        ));
    }
    let spec = TlsSpec {
        cert: base.join(&cert_raw),
        key: base.join(&key_raw),
    };
    let config = load_server_config(&spec, name)?;
    Ok(Some(LoadedTls { spec, config }))
}

#[allow(dead_code)]
pub fn read(file: &Path) -> Result<Manifest, String> {
    read_with_db(file, None)
}

pub fn read_with_db(file: &Path, db_file: Option<&Path>) -> Result<Manifest, String> {
    let file = real(file)?;
    let base = file.parent().unwrap();
    let content =
        fs::read_to_string(&file).map_err(|error| format!("{}: {error}", file.display()))?;
    let json = Json::parse(&content, DEPTH).ok_or("the manifest is not valid JSON")?;
    let json = object(
        &json,
        "the manifest",
        &["processes"],
        &["boxes", "flags", "pools", "listen", "http", "limits"],
    )?;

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
                "snapshotEvery",
                "memory",
                "tasks",
                "cpuWeight",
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
    let snapshot_every = count(of("snapshotEvery"), "limits.snapshotEvery", 500)?;
    if snapshot_every > 1_000_000 {
        return Err("limits.snapshotEvery must be at most 1000000".to_string());
    }
    let descriptors = count(of("descriptors"), "limits.descriptors", 64)?;
    let bound = match of("addressSpace") {
        Some(space) => {
            for conflict in ["memory", "tasks", "cpuWeight"] {
                if of(conflict).is_some() {
                    return Err(format!("limits names both {conflict} and addressSpace"));
                }
            }
            Bound::Space(whole(space, "limits.addressSpace")?)
        }
        None => {
            let memory = count(of("memory"), "limits.memory", 1_073_741_824)?;
            let tasks = count(of("tasks"), "limits.tasks", 64)?;
            let cpu_weight = count(of("cpuWeight"), "limits.cpuWeight", 100)?;
            if cpu_weight > 10_000 {
                return Err("limits.cpuWeight must be at most 10000".to_string());
            }
            Bound::Group {
                memory,
                tasks,
                cpu_weight,
            }
        }
    };

    let http = parse_http_origins(json.get("http"))?;

    let own = env::current_exe().map_err(|error| error.to_string())?;
    let tts = real(&own.with_file_name("tts"))?;
    let mut guarded = vec![file.clone(), tts.clone(), real(&own)?];
    if let Some(db) = db_file {
        let cwd = env::current_dir().map_err(|error| error.to_string())?;
        let joined = cwd.join(db);
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let candidate = if suffix.is_empty() {
                joined.clone()
            } else {
                beside(&joined, suffix)
            };
            links(&candidate, &mut guarded);
            guarded.push(settled(&candidate));
        }
    }
    let listed = match json.get("boxes") {
        Some(boxes_val) => list(boxes_val, "boxes")?,
        None => &[],
    };
    check_boxes_supported(!listed.is_empty(), cfg!(target_os = "linux"))?;
    if !listed.is_empty() {
        guarded.extend(programs()?);
        guarded.extend(home_and_workspace(&file)?);
        #[cfg(target_os = "linux")]
        if matches!(bound, Bound::Group { .. }) {
            guarded.extend(group::guarded()?);
        }
    }
    let mut boxes = Vec::new();
    let mut paths = Vec::new();
    for found in listed {
        let keys = ["name", "folder", "lockfile", "grant"];
        let found = object(found, "a box", &keys, &["restart", "allowLabels"])?;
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
        let restart = parse_restart(found.get("restart"), &name)?;
        let allow_labels =
            label_tags(found.get("allowLabels"), &format!("box {name} allowLabels"))?;
        let flags = granted(found.get("grant").unwrap(), base, &mut paths)?;
        guarded.extend([folder.clone(), real(&stamp)?]);
        boxes.push(Boxed {
            name,
            folder,
            lockfile: approved,
            flags,
            restart,
            allow_labels,
        });
    }
    unique(boxes.iter().map(|held| &held.name), "boxes")?;

    let mut processes = Vec::new();
    let mut process_peer_raw = Vec::new();
    let mut handed = Vec::new();
    for found in list(json.get("processes").unwrap(), "processes")? {
        let found = object(
            found,
            "a process",
            &["name", "program"],
            &[
                "description",
                "boxes",
                "http",
                "peers",
                "timer",
                "allowLabels",
                "replyLabels",
            ],
        )?;
        let name = text(found.get("name").unwrap(), "a process's name")?;
        valid_actor_name(&name, "process")?;
        let program = real(&base.join(text(found.get("program").unwrap(), "program")?))?;
        let description = parse_process_description(found.get("description"), &name)?;
        let mut held = Vec::new();
        if let Some(boxes_list) = found.get("boxes") {
            for wanted in texts(boxes_list, "a process's boxes")? {
                let index = boxes.iter().position(|held| held.name == wanted);
                let index = index.ok_or_else(|| format!("process {name} names no box {wanted}"))?;
                if handed.contains(&index) {
                    return Err(format!("box {wanted} is handed out more than once"));
                }
                handed.push(index);
                held.push(index);
            }
        }
        let mut granted_http = Vec::new();
        if let Some(http_list) = found.get("http") {
            for wanted in texts(http_list, "a process's http")? {
                let index = http
                    .iter()
                    .position(|origin| origin.name == wanted)
                    .ok_or_else(|| format!("process {name} names no http origin {wanted}"))?;
                if granted_http.contains(&index) {
                    return Err(format!("process {name} lists http origin {wanted} twice"));
                }
                granted_http.push(index);
            }
        }
        let raw_peers = found
            .get("peers")
            .map_or(Ok(Vec::new()), |p| texts(p, "a process's peers"))?;
        let timer = bool_opt(found.get("timer"), &format!("process {name} timer"), false)?;
        let allow_labels = label_tags(
            found.get("allowLabels"),
            &format!("process {name} allowLabels"),
        )?;
        let reply_labels = label_tags(
            found.get("replyLabels"),
            &format!("process {name} replyLabels"),
        )?;
        process_peer_raw.push(raw_peers);
        guarded.push(program.clone());
        processes.push(Process {
            name,
            program,
            description,
            boxes: held,
            http: granted_http,
            peers: Vec::new(),
            timer,
            allow_labels,
            reply_labels,
        });
    }
    unique(processes.iter().map(|process| &process.name), "processes")?;

    let mut pools = Vec::new();
    let mut pool_peer_raw = Vec::new();
    if let Some(pools_json) = json.get("pools") {
        for found in list(pools_json, "pools")? {
            let found = object(
                found,
                "a pool",
                &["name", "program"],
                &[
                    "cap",
                    "http",
                    "peers",
                    "timer",
                    "allowLabels",
                    "replyLabels",
                ],
            )?;
            let name = text(found.get("name").unwrap(), "a pool's name")?;
            valid_actor_name(&name, "pool")?;
            if processes.iter().any(|p| p.name == name) {
                return Err(format!("pool {name} shares a name with a process"));
            }
            let program = real(&base.join(text(found.get("program").unwrap(), "program")?))?;
            let file_name = program.file_name().unwrap().to_string_lossy();
            let kind = file_name
                .strip_suffix(".ts")
                .unwrap_or(&file_name)
                .to_string();
            let cap = match found.get("cap") {
                Some(c) => Some(whole(c, "a pool's cap")?),
                None => None,
            };
            let mut granted_http = Vec::new();
            if let Some(http_list) = found.get("http") {
                for wanted in texts(http_list, "a pool's http")? {
                    let index = http
                        .iter()
                        .position(|origin| origin.name == wanted)
                        .ok_or_else(|| format!("pool {name} names no http origin {wanted}"))?;
                    if granted_http.contains(&index) {
                        return Err(format!("pool {name} lists http origin {wanted} twice"));
                    }
                    granted_http.push(index);
                }
            }
            let raw_peers = found
                .get("peers")
                .map_or(Ok(Vec::new()), |p| texts(p, "a pool's peers"))?;
            let timer = bool_opt(found.get("timer"), &format!("pool {name} timer"), false)?;
            let allow_labels = label_tags(
                found.get("allowLabels"),
                &format!("pool {name} allowLabels"),
            )?;
            let reply_labels = label_tags(
                found.get("replyLabels"),
                &format!("pool {name} replyLabels"),
            )?;
            pool_peer_raw.push(raw_peers);
            guarded.push(program.clone());
            pools.push(Pool {
                name,
                kind,
                program,
                cap,
                http: granted_http,
                peers: Vec::new(),
                timer,
                allow_labels,
                reply_labels,
            });
        }
    }
    unique(pools.iter().map(|pool| &pool.name), "pools")?;

    let mut listen = Vec::new();
    if let Some(listen_json) = json.get("listen") {
        for found in list(listen_json, "listen")? {
            let found = object(
                found,
                "a listen entry",
                &["name", "bind"],
                &[
                    "mode",
                    "to",
                    "parse",
                    "path",
                    "allowedOrigins",
                    "auth",
                    "tls",
                ],
            )?;
            let name = text(found.get("name").unwrap(), "a listen entry's name")?;
            if name.is_empty() {
                return Err("a listen entry's name must not be empty".to_string());
            }
            let bind_raw = text(found.get("bind").unwrap(), "a listen entry's bind")?;
            let bind: SocketAddr = bind_raw
                .parse()
                .map_err(|_| format!("listen {name}: invalid bind address {bind_raw:?}"))?;
            let mode = match found.get("mode") {
                None => ListenMode::Http,
                Some(v) => match v.text() {
                    Some("http") => ListenMode::Http,
                    Some("mcp") => ListenMode::Mcp,
                    Some("admin") => ListenMode::Admin,
                    _ => {
                        return Err(format!(
                            "listen {name}: mode must be \"http\", \"mcp\" or \"admin\""
                        ));
                    }
                },
            };
            let target = match mode {
                ListenMode::Http => {
                    if found.get("path").is_some() || found.get("allowedOrigins").is_some() {
                        return Err(format!(
                            "listen {name}: path and allowedOrigins are refused in \"http\" mode"
                        ));
                    }
                    let to_val = found
                        .get("to")
                        .ok_or_else(|| format!("listen {name} has no to"))?;
                    let to_name = text(to_val, "a listen entry's to")?;
                    let to = processes
                        .iter()
                        .position(|p| p.name == to_name)
                        .ok_or_else(|| format!("listen {name} names no process {to_name}"))?;
                    let parse = parse_listen_mode(found.get("parse"), &name)?;
                    ListenTarget::Http { to, parse }
                }
                ListenMode::Mcp => {
                    if found.get("to").is_some() || found.get("parse").is_some() {
                        return Err(format!(
                            "listen {name}: to and parse are refused in \"mcp\" mode"
                        ));
                    }
                    let path = match found.get("path") {
                        None => "/mcp".to_string(),
                        Some(v) => text(v, &format!("listen {name} path"))?,
                    };
                    if !path.starts_with('/')
                        || path
                            .bytes()
                            .any(|b| b <= b' ' || b == 0x7f || b == b'?' || b == b'#')
                        || path.chars().any(char::is_whitespace)
                    {
                        return Err(format!("listen {name}: invalid mcp path {path:?}"));
                    }
                    let mut allowed_origins = Vec::new();
                    if let Some(origins_val) = found.get("allowedOrigins") {
                        for orig in texts(origins_val, &format!("listen {name} allowedOrigins"))? {
                            parse_origin_url(&orig, true).map_err(|reason| {
                                format!("listen {name} allowedOrigins: {reason}")
                            })?;
                            allowed_origins.push(orig);
                        }
                    }
                    ListenTarget::Mcp {
                        path,
                        allowed_origins,
                    }
                }
                ListenMode::Admin => {
                    if found.get("to").is_some()
                        || found.get("parse").is_some()
                        || found.get("path").is_some()
                        || found.get("allowedOrigins").is_some()
                    {
                        return Err(format!(
                            "listen {name}: to, parse, path and allowedOrigins are refused in \"admin\" mode"
                        ));
                    }
                    ListenTarget::Admin
                }
            };
            let auth = parse_listen_auth(found.get("auth"), &name)?;
            let tls = parse_listen_tls(found.get("tls"), base, &name)?;
            if let Some(ref loaded) = tls {
                for p in [&loaded.spec.cert, &loaded.spec.key] {
                    links(p, &mut guarded);
                    guarded.push(settled(p));
                }
            }
            listen.push(Listener {
                name,
                bind,
                target,
                auth,
                tls,
            });
        }
    }
    unique(listen.iter().map(|l| &l.name), "listen entries")?;

    let process_names: Vec<String> = processes.iter().map(|p| p.name.clone()).collect();
    let pool_names: Vec<String> = pools.iter().map(|p| p.name.clone()).collect();
    for (proc_def, raw) in processes.iter_mut().zip(process_peer_raw.iter()) {
        proc_def.peers = parse_peer_grants(
            raw,
            &format!("process {}", proc_def.name),
            &process_names,
            &pool_names,
        )?;
    }
    for (pool_def, raw) in pools.iter_mut().zip(pool_peer_raw.iter()) {
        pool_def.peers = parse_peer_grants(
            raw,
            &format!("pool {}", pool_def.name),
            &process_names,
            &pool_names,
        )?;
    }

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
        pools,
        listen,
        boxes,
        http,
        deadline: Duration::from_millis(deadline),
        waiting: waiting as usize,
        snapshot_every,
        bound,
        descriptors,
    })
}

#[cfg(test)]
mod tests {
    use super::{ListenParse, parse_listen_mode, parse_process_description};
    use crate::json::{DEPTH, Json};

    #[test]
    fn validates_process_description_and_listen_parse_modes() {
        assert_eq!(parse_process_description(None, "p").unwrap(), None);
        let max_desc = "x".repeat(512);
        let max_raw = format!(r#""{max_desc}""#);
        let max_json = Json::parse(&max_raw, DEPTH).unwrap();
        assert_eq!(
            parse_process_description(Some(&max_json), "p")
                .unwrap()
                .as_deref(),
            Some(max_desc.as_str())
        );

        let over_raw = format!(r#""{}""#, "x".repeat(513));
        for bad_raw in [r#""""#, "42", "null", "true", over_raw.as_str()] {
            let j = Json::parse(bad_raw, DEPTH).unwrap();
            assert!(
                parse_process_description(Some(&j), "p").is_err(),
                "expected refusal for description {bad_raw}"
            );
        }

        assert_eq!(parse_listen_mode(None, "web").unwrap(), ListenParse::Text);
        let t_json = Json::parse(r#""text""#, DEPTH).unwrap();
        let j_json = Json::parse(r#""json""#, DEPTH).unwrap();
        assert_eq!(
            parse_listen_mode(Some(&t_json), "web").unwrap(),
            ListenParse::Text
        );
        assert_eq!(
            parse_listen_mode(Some(&j_json), "web").unwrap(),
            ListenParse::Json
        );
        for bad_parse in [r#""xml""#, r#""""#, "123", "true"] {
            let j = Json::parse(bad_parse, DEPTH).unwrap();
            assert!(
                parse_listen_mode(Some(&j), "web").is_err(),
                "expected refusal for parse {bad_parse}"
            );
        }
    }
}
