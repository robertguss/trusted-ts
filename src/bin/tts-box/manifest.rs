use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::net::SocketAddr;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

#[cfg(target_os = "linux")]
use super::group;
use super::http::HttpOrigin;
use super::json::{DEPTH, Json, Kind};
use super::listen::HstsSpec;
use super::listen::auth::InboundAuth;
use super::listen::cidr::CidrNet;
use super::listen::cors::CorsSpec;
use super::listen::rate_limit::RateLimitSpec;
use super::listen::tls::LoadedTls;
use super::lockfile::{check_boxes_supported, programs};
use super::manifest_net::{
    LISTEN_OPT_KEYS, parse_http_origins, parse_listen_entries, parse_listen_name_and_cidrs,
    parse_schedule_entries,
};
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteOverride<T> {
    Inherit,
    Disabled,
    Override(T),
}

impl<T> RouteOverride<T> {
    pub(crate) fn resolve<'a>(&'a self, inherited: Option<&'a T>) -> Option<&'a T> {
        match self {
            Self::Override(v) => Some(v),
            Self::Disabled => None,
            Self::Inherit => inherited,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ListenRoute {
    pub(crate) prefix: String,
    pub(crate) to: usize,
    pub(crate) parse: ListenParse,
    pub(crate) auth: RouteOverride<InboundAuth>,
    pub(crate) rate_limit: RouteOverride<RateLimitSpec>,
}

pub(crate) enum ListenTarget {
    Http {
        fallback: Option<(usize, ListenParse)>,
        routes: Vec<ListenRoute>,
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
    pub(crate) hsts: Option<HstsSpec>,
    pub(crate) allow_cidrs: Option<Vec<CidrNet>>,
    pub(crate) trusted_proxies: Option<Vec<CidrNet>>,
    pub(crate) cors: Option<CorsSpec>,
    pub(crate) rate_limit: Option<RateLimitSpec>,
    pub(crate) max_body_bytes: Option<usize>,
}

impl Listener {
    pub(crate) fn auth_entries(&self) -> impl Iterator<Item = &InboundAuth> {
        let routes = match &self.target {
            ListenTarget::Http { routes, .. } => routes.as_slice(),
            ListenTarget::Mcp { .. } | ListenTarget::Admin => &[],
        };
        self.auth
            .iter()
            .chain(routes.iter().filter_map(|r| r.auth.resolve(None)))
    }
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ScheduleEntry {
    pub(crate) name: String,
    pub(crate) to: usize,
    pub(crate) every: Duration,
    pub(crate) start_immediately: bool,
}

pub struct Manifest {
    pub tts: PathBuf,
    pub flags: Vec<String>,
    pub processes: Vec<Process>,
    pub pools: Vec<Pool>,
    pub listen: Vec<Listener>,
    pub(crate) schedule: Vec<ScheduleEntry>,
    pub boxes: Vec<Boxed>,
    pub http: Vec<HttpOrigin>,
    pub deadline: Duration,
    pub waiting: usize,
    pub snapshot_every: u64,
    pub compact_every: Option<u64>,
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

    pub(crate) fn unique_programs(&self) -> Vec<&Path> {
        let mut programs: Vec<&Path> = Vec::new();
        for p in self
            .processes
            .iter()
            .map(|p| p.program.as_path())
            .chain(self.pools.iter().map(|p| p.program.as_path()))
        {
            if !programs.contains(&p) {
                programs.push(p);
            }
        }
        programs
    }
}

pub(super) fn guard_settled(path: &Path, guarded: &mut Vec<PathBuf>) {
    links(path, guarded);
    guarded.push(settled(path));
}

pub(super) fn opt_whole_range(
    json: Option<&Json>,
    range: std::ops::RangeInclusive<u64>,
    err: impl FnOnce() -> String,
) -> Result<Option<u64>, String> {
    match json {
        None => Ok(None),
        Some(v) => v
            .whole()
            .filter(|n| range.contains(n))
            .map(Some)
            .ok_or_else(err),
    }
}

pub(super) fn object<'j, 'a>(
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

pub(super) fn text(json: &Json, place: &str) -> Result<String, String> {
    let text = json.text().map(str::to_string);
    text.ok_or_else(|| format!("{place} must be a string"))
}

pub(super) fn list<'j, 'a>(json: &'j Json<'a>, place: &str) -> Result<&'j [Json<'a>], String> {
    json.items()
        .ok_or_else(|| format!("{place} must be an array"))
}

pub(super) fn texts(json: &Json, place: &str) -> Result<Vec<String>, String> {
    let items = list(json, place)?.iter();
    items.map(|item| text(item, place)).collect()
}

pub(super) fn whole(json: &Json, place: &str) -> Result<u64, String> {
    let count = json.whole().filter(|count| *count > 0);
    count.ok_or_else(|| format!("{place} must be a whole number above 0"))
}

fn count(json: Option<&Json>, place: &str, default: u64) -> Result<u64, String> {
    json.map_or(Ok(default), |json| whole(json, place))
}

pub(super) fn unique<'n>(
    names: impl Iterator<Item = &'n String>,
    kind: &str,
) -> Result<(), String> {
    let mut seen = HashSet::new();
    for name in names {
        if !seen.insert(name) {
            return Err(format!("two {kind} are named {name}"));
        }
    }
    Ok(())
}

pub(super) fn label_tags(json: Option<&Json>, place: &str) -> Result<Vec<String>, String> {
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

type CommonActorFields = (Vec<usize>, Vec<String>, bool, Vec<String>, Vec<String>);

fn parse_common_actor(
    found: &Json,
    role: &str,
    name: &str,
    http: &[HttpOrigin],
) -> Result<CommonActorFields, String> {
    let mut granted_http = Vec::new();
    if let Some(http_list) = found.get("http") {
        for wanted in texts(http_list, &format!("a {role}'s http"))? {
            let index = http
                .iter()
                .position(|origin| origin.name == wanted)
                .ok_or_else(|| format!("{role} {name} names no http origin {wanted}"))?;
            if granted_http.contains(&index) {
                return Err(format!("{role} {name} lists http origin {wanted} twice"));
            }
            granted_http.push(index);
        }
    }
    let raw_peers = found
        .get("peers")
        .map_or(Ok(Vec::new()), |p| texts(p, &format!("a {role}'s peers")))?;
    let timer = bool_opt(found.get("timer"), &format!("{role} {name} timer"), false)?;
    let allow_labels = label_tags(
        found.get("allowLabels"),
        &format!("{role} {name} allowLabels"),
    )?;
    let reply_labels = label_tags(
        found.get("replyLabels"),
        &format!("{role} {name} replyLabels"),
    )?;
    Ok((granted_http, raw_peers, timer, allow_labels, reply_labels))
}

pub(super) fn bool_opt(json: Option<&Json>, place: &str, default: bool) -> Result<bool, String> {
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

const MANIFEST_OPT_KEYS: [&str; 7] = [
    "boxes", "flags", "pools", "listen", "schedule", "http", "limits",
];

pub(crate) type ListenerNetPolicy = (Option<Vec<CidrNet>>, Option<Vec<CidrNet>>);

pub(crate) fn reload_listen_network_policies(
    path: &Path,
    listener_names: &[&str],
) -> Result<Vec<ListenerNetPolicy>, String> {
    let content =
        fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))?;
    let json = Json::parse(&content, DEPTH).ok_or("the manifest is not valid JSON")?;
    let json = object(&json, "the manifest", &["processes"], &MANIFEST_OPT_KEYS)?;
    let items = match json.get("listen") {
        Some(v) => list(v, "listen")?,
        None => &[],
    };
    let mut parsed = Vec::with_capacity(items.len());
    for found in items {
        let found = object(found, "a listen entry", &["name", "bind"], &LISTEN_OPT_KEYS)?;
        parsed.push(parse_listen_name_and_cidrs(found)?);
    }
    unique(parsed.iter().map(|(n, _)| n), "listen entries")?;
    listener_names
        .iter()
        .map(|&want| {
            parsed
                .iter()
                .find(|(n, _)| n == want)
                .map(|(_, pol)| pol.clone())
                .ok_or_else(|| format!("listen {want}: missing from manifest"))
        })
        .collect()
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
    let json = object(&json, "the manifest", &["processes"], &MANIFEST_OPT_KEYS)?;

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
                "compactEvery",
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
    let compact_every = match of("compactEvery") {
        None => None,
        Some(v) => {
            let n = whole(v, "limits.compactEvery")?;
            if !(10..=1_000_000).contains(&n) {
                return Err("limits.compactEvery must be from 10 to 1000000".to_string());
            }
            Some(n)
        }
    };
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

    let own = env::current_exe().map_err(|error| error.to_string())?;
    let tts = real(&own.with_file_name("tts"))?;
    let mut guarded = vec![file.clone(), tts.clone(), real(&own)?];
    let http = parse_http_origins(json.get("http"), base, &mut guarded)?;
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
        let (granted_http, raw_peers, timer, allow_labels, reply_labels) =
            parse_common_actor(found, "process", &name, &http)?;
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
            let cap = found
                .get("cap")
                .map(|c| whole(c, "a pool's cap"))
                .transpose()?;
            let (granted_http, raw_peers, timer, allow_labels, reply_labels) =
                parse_common_actor(found, "pool", &name, &http)?;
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

    let listen = parse_listen_entries(
        json.get("listen"),
        base,
        &processes,
        config.line,
        &mut guarded,
    )?;
    let schedule = parse_schedule_entries(json.get("schedule"), &processes)?;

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
        schedule,
        boxes,
        http,
        deadline: Duration::from_millis(deadline),
        waiting: waiting as usize,
        snapshot_every,
        compact_every,
        bound,
        descriptors,
    })
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::super::listen::rate_limit::{RateLimitKey, RateLimitSpec};
    use super::super::manifest_net::{
        is_valid_route_prefix, parse_http_circuit_breaker, parse_listen_allow_cidrs,
        parse_listen_cidr_list, parse_listen_mode, parse_listen_rate_limit, parse_listen_routes,
        parse_schedule_entries,
    };
    use super::{
        ListenParse, Process, RouteOverride, parse_process_description,
        reload_listen_network_policies,
    };
    use crate::json::{DEPTH, Json};

    #[test]
    fn validates_process_description_listen_parse_and_rate_limit() {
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

        assert_eq!(parse_listen_rate_limit(None, "web").unwrap(), None);
        let rl_ok = Json::parse(r#"{"requestsPerSecond":5,"burst":10}"#, DEPTH).unwrap();
        assert_eq!(
            parse_listen_rate_limit(Some(&rl_ok), "web").unwrap(),
            Some(RateLimitSpec {
                requests_per_second: 5,
                burst: 10,
                key: RateLimitKey::Global,
            })
        );
        let rl_ip = Json::parse(r#"{"requestsPerSecond":5,"burst":10,"key":"ip"}"#, DEPTH).unwrap();
        assert_eq!(
            parse_listen_rate_limit(Some(&rl_ip), "web").unwrap(),
            Some(RateLimitSpec {
                requests_per_second: 5,
                burst: 10,
                key: RateLimitKey::Ip { max_keys: 4096 },
            })
        );
        for bad_rl in [
            r#"{"requestsPerSecond":0,"burst":1}"#,
            r#"{"requestsPerSecond":1,"burst":0}"#,
            r#"{"requestsPerSecond":1.5,"burst":2}"#,
            r#"{"requestsPerSecond":1}"#,
            r#"{"requestsPerSecond":1,"burst":2,"extra":true}"#,
            r#"{"requestsPerSecond":1,"burst":2,"key":"bogus"}"#,
            r#"{"requestsPerSecond":1,"burst":2,"maxKeys":64}"#,
            r#"{"requestsPerSecond":1,"burst":2,"key":"global","maxKeys":64}"#,
            r#"{"requestsPerSecond":1,"burst":2,"key":"ip","maxKeys":15}"#,
            r#"{"requestsPerSecond":1,"burst":2,"key":"ip","maxKeys":65537}"#,
            r#""fast""#,
        ] {
            let j = Json::parse(bad_rl, DEPTH).unwrap();
            assert!(
                parse_listen_rate_limit(Some(&j), "web").is_err(),
                "expected refusal for rateLimit {bad_rl}"
            );
        }

        let cidrs_ok = Json::parse(r#"["127.0.0.1/32","::1/128"]"#, DEPTH).unwrap();
        assert_eq!(
            parse_listen_allow_cidrs(Some(&cidrs_ok), "web")
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        for bad_cidrs in [r#"[]"#, r#"["127.0.0.1"]"#, r#"["999.0.0.1/24"]"#] {
            let j = Json::parse(bad_cidrs, DEPTH).unwrap();
            assert!(parse_listen_allow_cidrs(Some(&j), "web").is_err());
        }

        let cb_ok = Json::parse(r#"{"failureThreshold":3,"resetTimeoutMs":1000}"#, DEPTH).unwrap();
        let cb = parse_http_circuit_breaker(Some(&cb_ok), "svc")
            .unwrap()
            .unwrap();
        assert_eq!(cb.failure_threshold, 3);
        assert_eq!(cb.half_open_max_calls, 1);

        assert!(is_valid_route_prefix("/"));
        assert!(is_valid_route_prefix("/api/v2"));
        for bad_pfx in ["", "api", "/api/", "//", "/api?q=1", "/api#f", "/a b"] {
            assert!(!is_valid_route_prefix(bad_pfx), "{bad_pfx:?}");
        }
        let mk_proc = |name: &str| Process {
            name: name.to_string(),
            program: PathBuf::from(format!("{name}.ts")),
            description: None,
            boxes: Vec::new(),
            http: Vec::new(),
            peers: Vec::new(),
            timer: false,
            allow_labels: Vec::new(),
            reply_labels: Vec::new(),
        };
        let procs = vec![mk_proc("wh"), mk_proc("api"), mk_proc("v2")];
        let routes_json = Json::parse(
            r#"[{"prefix":"/","to":"wh","auth":null,"rateLimit":null},{"prefix":"/api","to":"api","parse":"json","rateLimit":{"requestsPerSecond":3,"burst":6}},{"prefix":"/api/v2","to":"v2"}]"#,
            DEPTH,
        )
        .unwrap();
        let routes =
            parse_listen_routes(Some(&routes_json), ListenParse::Text, &procs, "edge").unwrap();
        assert_eq!(routes.len(), 3);
        assert_eq!(routes[0].prefix, "/api/v2");
        assert_eq!(routes[0].parse, ListenParse::Text);
        assert_eq!(routes[0].auth, RouteOverride::Inherit);
        assert_eq!(routes[0].rate_limit, RouteOverride::Inherit);
        assert_eq!(routes[1].prefix, "/api");
        assert_eq!(routes[1].parse, ListenParse::Json);
        assert_eq!(routes[1].rate_limit.resolve(None).map(|r| r.burst), Some(6));
        assert_eq!(routes[2].prefix, "/");
        assert_eq!(routes[2].auth, RouteOverride::Disabled);
        assert_eq!(routes[2].rate_limit, RouteOverride::Disabled);

        let tp_ok = Json::parse(r#"["10.0.0.0/8","::1/128"]"#, DEPTH).unwrap();
        assert_eq!(
            parse_listen_cidr_list(Some(&tp_ok), "trustedProxies", "edge")
                .unwrap()
                .unwrap()
                .len(),
            2
        );

        let tmp =
            std::env::temp_dir().join(format!("tts-s21-reload-unit-{}.json", std::process::id()));
        std::fs::write(
            &tmp,
            r#"{"processes":[],"schedule":[],"listen":[{"name":"a","bind":"127.0.0.1:0","allowCidrs":["127.0.0.1/32"],"trustedProxies":["10.0.0.0/8"]},{"name":"b","bind":"127.0.0.1:0"}]}"#,
        )
        .unwrap();
        let pol = reload_listen_network_policies(&tmp, &["b", "a"]).unwrap();
        assert_eq!(pol.len(), 2);
        assert!(pol[0].0.is_none() && pol[0].1.is_none());
        assert!(pol[1].0.is_some() && pol[1].1.is_some());
        assert!(reload_listen_network_policies(&tmp, &["missing"]).is_err());
        for bad_doc in [
            "{not-json",
            "[]",
            r#"{"processes":[],"listen":[{"name":"","bind":"127.0.0.1:0"}]}"#,
            r#"{"processes":[],"listen":[{"name":"a","bind":"127.0.0.1:0","allowCidr":["127.0.0.1/32"]}]}"#,
            r#"{"processes":[],"listen":[{"name":"a","bind":"127.0.0.1:0","allowCidrs":["bad"]}]}"#,
        ] {
            std::fs::write(&tmp, bad_doc).unwrap();
            assert!(
                reload_listen_network_policies(&tmp, &[]).is_err(),
                "{bad_doc}"
            );
        }
        let _ = std::fs::remove_file(&tmp);

        assert!(parse_schedule_entries(None, &procs).unwrap().is_empty());
        let empty_sched = Json::parse("[]", DEPTH).unwrap();
        assert!(
            parse_schedule_entries(Some(&empty_sched), &procs)
                .unwrap()
                .is_empty()
        );
        let ok_sched = Json::parse(
            r#"[{"name":"hb","to":"wh","everyMs":50,"startImmediately":true},{"name":"daily-café","to":"wh","everyMs":86400000}]"#,
            DEPTH,
        )
        .unwrap();
        let parsed_sched = parse_schedule_entries(Some(&ok_sched), &procs).unwrap();
        assert_eq!(parsed_sched.len(), 2);
        assert!(parsed_sched[0].start_immediately);
        assert!(!parsed_sched[1].start_immediately);

        let too_many_raw = format!(
            "[{}]",
            (0..65)
                .map(|i| format!(r#"{{"name":"s{i}","to":"wh","everyMs":100}}"#))
                .collect::<Vec<_>>()
                .join(",")
        );
        for bad_sched in [
            r#"{}"#,
            r#"[{"name":"","to":"wh","everyMs":50}]"#,
            r#"[{"name":"a\nb","to":"wh","everyMs":50}]"#,
            r#"[{"name":"a\u007fb","to":"wh","everyMs":50}]"#,
            r#"[{"name":"dup","to":"wh","everyMs":50},{"name":"dup","to":"api","everyMs":50}]"#,
            r#"[{"name":"s","to":"missing","everyMs":50}]"#,
            r#"[{"name":"s","to":"wh","everyMs":49}]"#,
            r#"[{"name":"s","to":"wh","everyMs":86400001}]"#,
            r#"[{"name":"s","to":"wh","everyMs":50.5}]"#,
            r#"[{"name":"s","to":"wh","everyMs":50,"startImmediately":"yes"}]"#,
            r#"[{"name":"s","to":"wh","everyMs":50,"extra":1}]"#,
            too_many_raw.as_str(),
        ] {
            let j = Json::parse(bad_sched, DEPTH).unwrap();
            assert!(
                parse_schedule_entries(Some(&j), &procs).is_err(),
                "{bad_sched}"
            );
        }
    }
}
