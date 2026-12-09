use std::collections::HashSet;
use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::Duration;

use super::network_config::{
    CryptoGrant, KvStoreSpec, LISTEN_OPT_KEYS, label_tags, parse_crypto_entries,
    parse_http_origins, parse_kv_entries, parse_listen_entries, parse_listen_name_and_cidrs,
    parse_schedule_entries,
};
use tts::runtime::Config;

use super::super::json::{
    DEPTH, Json, Kind, bool_opt, count, list, object, opt_whole_range, req_text, text, texts,
    unique, whole,
};
use super::super::listen::http_resp::ListenerNetPolicy;
use super::super::net::http::HttpOrigin;
use super::super::pkg::lockfile::{check_boxes_supported, guard_programs};
#[cfg(target_os = "linux")]
use super::super::sandbox::cgroup;
use super::super::sandbox::path::{beside, flag, guard_settled, real, settled};
use super::super::supervise::RestartPolicy;

use super::{Bound, Boxed, CodeModeConfig, Manifest, PeerGrant, Pool, Process, ResourceMode};

const FORBIDDEN_COMPONENTS: &str = ".git .github .ssh .npmrc CLAUDE.md";
const HOME_GUARDED: &str = ".ssh .npmrc .gnupg .aws .kube .docker .netrc .git-credentials .gitconfig .bashrc .bash_profile .profile .zshrc";
const REPO_GUARDED: &str =
    ".git .github .claude .agents CLAUDE.md AGENTS.md package.json package-lock.json";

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
            && let Some(hit) = FORBIDDEN_COMPONENTS.split(' ').find(|&bad| bad == text)
        {
            return Some(hit);
        }
    }
    None
}

fn home_and_workspace(manifest_file: &Path) -> Result<Vec<PathBuf>, String> {
    let cwd = env::current_dir().map_err(|e| e.to_string())?;
    let mut candidates = Vec::new();
    if let Some(home) = env::var_os("HOME").filter(|h| !h.is_empty()) {
        let dir = cwd.join(home);
        candidates.extend(HOME_GUARDED.split(' ').map(|e| dir.join(e)));
    }
    let settled_cwd = settled(&cwd);
    let mut seen_roots = HashSet::new();
    for start in [manifest_file, cwd.as_path(), settled_cwd.as_path()] {
        for anc in start.ancestors() {
            if fs::symlink_metadata(anc.join(".git")).is_ok()
                && seen_roots.insert(anc.to_path_buf())
            {
                candidates.extend(REPO_GUARDED.split(' ').map(|e| anc.join(e)));
            }
        }
    }
    let mut kept = Vec::new();
    for path in candidates {
        guard_settled(&path, &mut kept);
    }
    Ok(kept)
}

fn granted(
    grant: &Json,
    base: &Path,
    paths: &mut Vec<(bool, PathBuf)>,
) -> Result<Vec<OsString>, String> {
    let grant = object(
        grant,
        "a grant",
        &["read", "write", "env", "net"],
        &["listen", "connectTcp", "bindTcp"],
    )?;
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
    for var in texts(grant.get("env").unwrap(), "env")? {
        flags.push(OsString::from(format!("--env={var}")));
    }
    let net = bool_opt(grant.get("net"), "net", false)?;
    let listen = bool_opt(grant.get("listen"), "listen", false)?;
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
    for (ports, pre) in [(connect_tcp, "--connect-tcp="), (bind_tcp, "--bind-tcp=")] {
        for p in ports {
            flags.push(OsString::from(format!("{pre}{p}")));
        }
    }
    Ok(flags)
}

fn parse_restart(json: Option<&Json>, box_name: &str) -> Result<Option<RestartPolicy>, String> {
    let Some(json) = json.filter(|j| j.text() != Some("never")) else {
        return Ok(None);
    };
    let spec = object(
        json,
        &format!("box {box_name} restart"),
        &[],
        &["initialMs", "maxMs", "maxRestarts", "windowMs"],
    )
    .map_err(|e| match json.kind {
        Kind::Object(_) => e,
        _ => format!("box {box_name}: restart must be \"never\" or a valid restart object"),
    })?;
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
    if name == "__codemode" {
        return Err(format!("{label} {name:?} is reserved"));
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
            PeerGrant::Pool(
                pool_names
                    .iter()
                    .position(|n| n == pool_name)
                    .ok_or_else(|| format!("{owner} names no pool {pool_name}"))?,
            )
        } else if entry.contains(':') {
            return Err(format!("{owner} has invalid peer entry {entry}"));
        } else {
            PeerGrant::Static(
                process_names
                    .iter()
                    .position(|n| n == entry)
                    .ok_or_else(|| format!("{owner} names no peer process {entry}"))?,
            )
        };
        if grants.contains(&grant) {
            return Err(format!("{owner} lists peer {entry} twice"));
        }
        grants.push(grant);
    }
    Ok(grants)
}

fn parse_named_grants<'a>(
    val: Option<&Json>,
    ctx: (&str, &str),
    field: &str,
    kind: &str,
    names: impl Fn(usize) -> &'a str,
    len: usize,
) -> Result<Vec<usize>, String> {
    let mut granted = Vec::new();
    let (role, owner) = ctx;
    if let Some(list_val) = val {
        for wanted in texts(list_val, &format!("a {role}'s {field}"))? {
            let idx = (0..len)
                .find(|&i| names(i) == wanted)
                .ok_or_else(|| format!("{role} {owner} names no {kind} {wanted}"))?;
            if granted.contains(&idx) {
                return Err(format!("{role} {owner} lists {kind} {wanted} twice"));
            }
            granted.push(idx);
        }
    }
    Ok(granted)
}

struct CommonActorFields {
    http: Vec<usize>,
    kv: Vec<usize>,
    crypto: Vec<usize>,
    raw_peers: Vec<String>,
    timer: bool,
    allow_labels: Vec<String>,
}

fn parse_common_actor(
    f: &Json,
    role: &str,
    name: &str,
    http: &[HttpOrigin],
    kv: &[KvStoreSpec],
    crypto: &[CryptoGrant],
) -> Result<CommonActorFields, String> {
    let c = (role, name);
    let allow_labels = label_tags(f.get("allowLabels"), &format!("{role} {name} allowLabels"))?;
    let _ = label_tags(f.get("replyLabels"), &format!("{role} {name} replyLabels"))?;
    Ok(CommonActorFields {
        http: parse_named_grants(
            f.get("http"),
            c,
            "http",
            "http origin",
            |i| &http[i].name,
            http.len(),
        )?,
        kv: parse_named_grants(f.get("kv"), c, "kv", "kv store", |i| &kv[i].name, kv.len())?,
        crypto: parse_named_grants(
            f.get("crypto"),
            c,
            "crypto",
            "crypto grant",
            |i| &crypto[i].name,
            crypto.len(),
        )?,
        raw_peers: f
            .get("peers")
            .map_or(Ok(Vec::new()), |p| texts(p, &format!("a {role}'s peers")))?,
        timer: bool_opt(f.get("timer"), &format!("{role} {name} timer"), false)?,
        allow_labels,
    })
}

pub(super) fn parse_process_description(
    val: Option<&Json>,
    name: &str,
) -> Result<Option<String>, String> {
    let Some(val) = val else { return Ok(None) };
    let desc = text(val, &format!("process {name} description"))?;
    if desc.is_empty() || desc.len() > 512 {
        return Err(format!(
            "process {name}: description must be 1 to 512 UTF-8 bytes"
        ));
    }
    Ok(Some(desc))
}

const MANIFEST_OPT_KEYS: [&str; 10] = [
    "boxes", "flags", "pools", "listen", "schedule", "http", "kv", "crypto", "limits", "codemode",
];

fn load_manifest_json(path: &Path) -> Result<String, String> {
    fs::read_to_string(path).map_err(|error| format!("{}: {error}", path.display()))
}

pub(crate) fn reload_listen_network_policies(
    path: &Path,
    listener_names: &[&str],
) -> Result<Vec<ListenerNetPolicy>, String> {
    let content = load_manifest_json(path)?;
    let json = Json::parse(&content, DEPTH).ok_or("the manifest is not valid JSON")?;
    let json = object(&json, "the manifest", &["processes"], &MANIFEST_OPT_KEYS)?;
    let items = json
        .get("listen")
        .map_or(Ok(&[][..]), |v| list(v, "listen"))?;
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

pub fn read_with_db(file: &Path, db_file: Option<&Path>) -> Result<Manifest, String> {
    read_with_db_and_guards(file, db_file, &[], None)
}

pub(crate) fn read_with_db_and_guards(
    file: &Path,
    db_file: Option<&Path>,
    extra_guarded: &[PathBuf],
    verified_content: Option<&str>,
) -> Result<Manifest, String> {
    let manifest = read_manifest(file, db_file, extra_guarded, verified_content)?;
    #[cfg(target_os = "linux")]
    if let Err(reason) = &manifest.active_resource {
        return Err(reason.clone());
    }
    Ok(manifest)
}

pub(crate) fn read_for_doctor(file: &Path) -> Result<Manifest, String> {
    read_manifest(file, None, &[], None)
}

fn read_manifest(
    file: &Path,
    db_file: Option<&Path>,
    extra_guarded: &[PathBuf],
    verified_content: Option<&str>,
) -> Result<Manifest, String> {
    let file = real(file)?;
    let base = file.parent().unwrap();
    let content = match verified_content {
        Some(raw) => raw.to_string(),
        None => load_manifest_json(&file)?,
    };
    let json = Json::parse(&content, DEPTH).ok_or("the manifest is not valid JSON")?;
    let json = object(&json, "the manifest", &["processes"], &MANIFEST_OPT_KEYS)?;
    let mut flags = json
        .get("flags")
        .map_or(Ok(Vec::new()), |f| texts(f, "flags"))?;
    let mut config = Config::default();
    if let Some(odd) = flags.iter().find(|f| config.set(f).is_none()) {
        return Err(format!("flags: {odd} is not a flag of tts run"));
    }
    let [has_line_flag, has_alloc, has_cap] =
        ["--line=", "--alloc=", "--cap="].map(|p| flags.iter().any(|f| f.starts_with(p)));
    let limits = json
        .get("limits")
        .map(|l| {
            object(
                l,
                "limits",
                &[],
                &[
                    "deadline",
                    "waiting",
                    "snapshotEvery",
                    "compactEvery",
                    "maxLine",
                    "memory",
                    "tasks",
                    "cpuWeight",
                    "addressSpace",
                    "resourceMode",
                    "minLandlockAbi",
                    "descriptors",
                ],
            )
        })
        .transpose()?;
    let of = |k: &str| limits.and_then(|l| l.get(k));
    let max_line = opt_whole_range(of("maxLine"), 1024..=16_777_216, || {
        "limits.maxLine must be from 1024 to 16777216".into()
    })?;
    if has_line_flag && max_line.is_some() {
        return Err("manifest sets both flags --line and limits.maxLine".into());
    }
    if !has_line_flag {
        config.line = max_line.map_or(1_048_576, |n| n as usize);
        flags.push(format!("--line={}", config.line));
    }
    for (has, flag, want, cur) in [
        (
            has_alloc,
            "--alloc=",
            config.line.saturating_mul(4),
            config.alloc,
        ),
        (has_cap, "--cap=", config.line.saturating_mul(8), config.cap),
    ] {
        if !has && want > cur {
            flags.push(format!("{flag}{want}"));
        }
    }
    let (deadline, waiting, descriptors, snapshot_every) = (
        count(of("deadline"), "limits.deadline", 5000)?,
        count(of("waiting"), "limits.waiting", 64)?,
        count(of("descriptors"), "limits.descriptors", 64)?,
        count(of("snapshotEvery"), "limits.snapshotEvery", 500)?,
    );
    if snapshot_every > 1_000_000 {
        return Err("limits.snapshotEvery must be at most 1000000".into());
    }
    let compact_every = opt_whole_range(of("compactEvery"), 10..=1_000_000, || {
        "limits.compactEvery must be from 10 to 1000000".into()
    })?;
    let resource_mode = match of("resourceMode").map(Json::text) {
        None | Some(Some("auto")) => ResourceMode::Auto,
        Some(Some("cgroup")) => ResourceMode::Cgroup,
        Some(Some("systemd")) => ResourceMode::Systemd,
        Some(Some("container")) => ResourceMode::Container,
        Some(_) => {
            return Err("limits.resourceMode must be auto, cgroup, systemd or container".into());
        }
    };
    let _min_landlock_abi = opt_whole_range(of("minLandlockAbi"), 1..=6, || {
        "limits.minLandlockAbi must be from 1 to 6".into()
    })?
    .unwrap_or(1) as u8;
    let bound = match of("addressSpace") {
        Some(space) => {
            if matches!(resource_mode, ResourceMode::Cgroup | ResourceMode::Systemd) {
                return Err(
                    "limits.addressSpace cannot be combined with cgroup or systemd resourceMode"
                        .into(),
                );
            }
            if let Some(c) = ["memory", "tasks", "cpuWeight"]
                .into_iter()
                .find(|k| of(k).is_some())
            {
                return Err(format!("limits names both {c} and addressSpace"));
            }
            Bound::Space(whole(space, "limits.addressSpace")?)
        }
        None => {
            let (memory, tasks, cpu_weight) = (
                count(of("memory"), "limits.memory", Bound::DEFAULT_MEMORY)?,
                count(of("tasks"), "limits.tasks", Bound::DEFAULT_TASKS)?,
                count(
                    of("cpuWeight"),
                    "limits.cpuWeight",
                    Bound::DEFAULT_CPU_WEIGHT,
                )?,
            );
            if cpu_weight > 10_000 {
                return Err("limits.cpuWeight must be at most 10000".into());
            }
            Bound::Group {
                memory,
                tasks,
                cpu_weight,
            }
        }
    };
    let own = env::current_exe().map_err(|e| e.to_string())?;
    let mut guarded = vec![file.clone(), real(&own)?];
    if let Ok(tts) = real(&own.with_file_name("tts")) {
        guarded.push(tts);
    }
    let cwd_for_guards = env::current_dir().map_err(|e| e.to_string())?;
    for extra in extra_guarded {
        let joined = cwd_for_guards.join(extra);
        guard_settled(&joined, &mut guarded);
    }
    let http = parse_http_origins(json.get("http"), base, &mut guarded)?;
    let kv = parse_kv_entries(json.get("kv"))?;
    let crypto = parse_crypto_entries(json.get("crypto"))?;
    if let Some(db) = db_file {
        let joined = env::current_dir().map_err(|e| e.to_string())?.join(db);
        for suffix in ["", "-wal", "-shm", "-journal"] {
            let cand = if suffix.is_empty() {
                joined.clone()
            } else {
                beside(&joined, suffix)
            };
            guard_settled(&cand, &mut guarded);
        }
    }
    let listed = json
        .get("boxes")
        .map_or(Ok(&[][..]), |v| list(v, "boxes"))?;
    check_boxes_supported(
        !listed.is_empty(),
        cfg!(any(target_os = "linux", target_os = "macos")),
    )?;
    #[cfg(target_os = "linux")]
    let active_resource = if listed.is_empty() {
        Ok(None)
    } else {
        cgroup::resolve(resource_mode, bound).map(|(mode, paths)| {
            guarded.extend(paths);
            Some(mode)
        })
    };
    let resolved_node = if listed.is_empty() {
        None
    } else {
        guarded.extend(home_and_workspace(&file)?);
        Some(guard_programs(&mut guarded)?)
    };
    let (mut boxes, mut paths) = (Vec::new(), Vec::new());
    for found in listed {
        let found = object(
            found,
            "a box",
            &["name", "folder", "lockfile", "grant"],
            &["restart", "allowLabels"],
        )?;
        let name = req_text(found, "name", "a box's name")?;
        let folder = real(&base.join(req_text(found, "folder", "folder")?))?;
        let stamp = beside(&folder, ".stamp");
        let approved = req_text(found, "lockfile", "lockfile")?;
        if load_manifest_json(&stamp)?.strip_suffix('\n') != Some(approved.as_str()) {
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
    unique(boxes.iter().map(|h| &h.name), "boxes")?;
    let (mut processes, mut process_peer_raw, mut handed) = (Vec::new(), Vec::new(), Vec::new());
    for found in list(json.get("processes").unwrap(), "processes")? {
        let found = object(
            found,
            "a process",
            &["name", "program"],
            &[
                "description",
                "boxes",
                "http",
                "kv",
                "crypto",
                "peers",
                "timer",
                "allowLabels",
                "replyLabels",
            ],
        )?;
        let name = req_text(found, "name", "a process's name")?;
        valid_actor_name(&name, "process")?;
        let program = real(&base.join(req_text(found, "program", "program")?))?;
        let description = parse_process_description(found.get("description"), &name)?;
        let mut held = Vec::new();
        if let Some(boxes_list) = found.get("boxes") {
            for wanted in texts(boxes_list, "a process's boxes")? {
                let idx = boxes
                    .iter()
                    .position(|h| h.name == wanted)
                    .ok_or_else(|| format!("process {name} names no box {wanted}"))?;
                if handed.contains(&idx) {
                    return Err(format!("box {wanted} is handed out more than once"));
                }
                handed.push(idx);
                held.push(idx);
            }
        }
        let common = parse_common_actor(found, "process", &name, &http, &kv, &crypto)?;
        process_peer_raw.push(common.raw_peers);
        guarded.push(program.clone());
        processes.push(Process {
            name,
            program,
            description,
            boxes: held,
            http: common.http,
            kv: common.kv,
            crypto: common.crypto,
            peers: Vec::new(),
            timer: common.timer,
            allow_labels: common.allow_labels,
        });
    }
    unique(processes.iter().map(|p| &p.name), "processes")?;
    let (mut pools, mut pool_peer_raw) = (Vec::new(), Vec::new());
    if let Some(pools_json) = json.get("pools") {
        for found in list(pools_json, "pools")? {
            let found = object(
                found,
                "a pool",
                &["name", "program"],
                &[
                    "cap",
                    "http",
                    "kv",
                    "crypto",
                    "peers",
                    "timer",
                    "allowLabels",
                    "replyLabels",
                ],
            )?;
            let name = req_text(found, "name", "a pool's name")?;
            valid_actor_name(&name, "pool")?;
            if processes.iter().any(|p| p.name == name) {
                return Err(format!("pool {name} shares a name with a process"));
            }
            let program = real(&base.join(req_text(found, "program", "program")?))?;
            let fname = program.file_name().unwrap().to_string_lossy();
            let kind = fname.strip_suffix(".ts").unwrap_or(&fname).to_string();
            let cap = found
                .get("cap")
                .map(|c| whole(c, "a pool's cap"))
                .transpose()?;
            let common = parse_common_actor(found, "pool", &name, &http, &kv, &crypto)?;
            pool_peer_raw.push(common.raw_peers);
            guarded.push(program.clone());
            pools.push(Pool {
                name,
                kind,
                program,
                cap,
                http: common.http,
                kv: common.kv,
                crypto: common.crypto,
                peers: Vec::new(),
                timer: common.timer,
                allow_labels: common.allow_labels,
            });
        }
    }
    unique(pools.iter().map(|p| &p.name), "pools")?;
    let pnames: Vec<String> = processes.iter().map(|p| p.name.clone()).collect();
    let plnames: Vec<String> = pools.iter().map(|p| p.name.clone()).collect();
    let listen =
        parse_listen_entries(json.get("listen"), base, &pnames, config.line, &mut guarded)?;
    let schedule = parse_schedule_entries(json.get("schedule"), &pnames)?;
    for (p, raw) in processes.iter_mut().zip(&process_peer_raw) {
        p.peers = parse_peer_grants(raw, &format!("process {}", p.name), &pnames, &plnames)?;
    }
    for (p, raw) in pools.iter_mut().zip(&pool_peer_raw) {
        p.peers = parse_peer_grants(raw, &format!("pool {}", p.name), &pnames, &plnames)?;
    }
    let codemode = match json.get("codemode") {
        None => None,
        Some(cm_val) => {
            if processes.iter().any(|p| p.name == "execute_code") {
                return Err(
                    "process name execute_code is reserved when codemode is configured".into(),
                );
            }
            let cm = object(
                cm_val,
                "codemode",
                &[],
                &[
                    "http",
                    "kv",
                    "crypto",
                    "boxes",
                    "peers",
                    "replyLabels",
                    "prelude",
                    "cap",
                    "fuel",
                ],
            )?;
            let c = ("codemode", "codemode");
            let cm_http = parse_named_grants(
                cm.get("http"),
                c,
                "http",
                "http origin",
                |i| &http[i].name,
                http.len(),
            )?;
            let cm_kv =
                parse_named_grants(cm.get("kv"), c, "kv", "kv store", |i| &kv[i].name, kv.len())?;
            let cm_crypto = parse_named_grants(
                cm.get("crypto"),
                c,
                "crypto",
                "crypto grant",
                |i| &crypto[i].name,
                crypto.len(),
            )?;
            let mut cm_boxes = Vec::new();
            if let Some(boxes_list) = cm.get("boxes") {
                for wanted in texts(boxes_list, "codemode's boxes")? {
                    let idx = boxes
                        .iter()
                        .position(|h| h.name == wanted)
                        .ok_or_else(|| format!("codemode names no box {wanted}"))?;
                    if handed.contains(&idx) {
                        return Err(format!("box {wanted} is handed out more than once"));
                    }
                    handed.push(idx);
                    cm_boxes.push(idx);
                }
            }
            let raw_peers = cm
                .get("peers")
                .map_or(Ok(Vec::new()), |p| texts(p, "codemode's peers"))?;
            let cm_peers = parse_peer_grants(&raw_peers, "codemode", &pnames, &plnames)?;
            let reply_labels = label_tags(cm.get("replyLabels"), "codemode replyLabels")?;
            let prelude = match cm.get("prelude") {
                None => None,
                Some(v) => {
                    let raw = text(v, "codemode.prelude")?;
                    if raw.is_empty() || Path::new(&raw).is_absolute() || !raw.ends_with(".ts") {
                        return Err("codemode.prelude must be a relative .ts file path".into());
                    }
                    let resolved = real(&base.join(&raw))?;
                    if !resolved.is_file() {
                        return Err(format!(
                            "codemode.prelude {} is not a regular file",
                            resolved.display()
                        ));
                    }
                    let source = fs::read_to_string(&resolved)
                        .map_err(|e| format!("{}: {e}", resolved.display()))?;
                    guarded.push(resolved.clone());
                    Some((resolved, source))
                }
            };
            let cap = opt_whole_range(
                cm.get("cap"),
                1..=(tts_kernel::region::MAX_BYTES as u64),
                || "codemode.cap must be a positive integer within VM memory bounds".into(),
            )?
            .map_or(tts_vm::DEFAULT_CAP_BYTES, |n| n as usize);
            let fuel = opt_whole_range(cm.get("fuel"), 1..=(i64::MAX as u64), || {
                "codemode.fuel must be a positive integer".into()
            })?
            .unwrap_or(tts_vm::DEFAULT_FUEL_LIMIT);
            Some(CodeModeConfig {
                http: cm_http,
                kv: cm_kv,
                crypto: cm_crypto,
                boxes: cm_boxes,
                peers: cm_peers,
                reply_labels,
                prelude,
                cap,
                fuel,
            })
        }
    };
    for (_, write) in paths.iter().filter(|(w, _)| *w) {
        if let Some(k) = guarded
            .iter()
            .find(|k| write.starts_with(k) || k.starts_with(write))
        {
            return Err(format!(
                "the write path {} reaches {}",
                write.display(),
                k.display()
            ));
        }
        if let Some((_, inner)) = paths
            .iter()
            .find(|(_, p)| p != write && p.starts_with(write))
        {
            return Err(format!(
                "the write path {} holds the granted path {}",
                write.display(),
                inner.display()
            ));
        }
    }
    Ok(Manifest {
        line: config.line,
        depth: config.json_depth,
        flags,
        processes,
        pools,
        listen,
        schedule,
        boxes,
        resolved_node,
        http,
        kv,
        crypto,
        codemode,
        deadline: Duration::from_millis(deadline),
        waiting: waiting as usize,
        snapshot_every,
        compact_every,
        bound,
        #[cfg(target_os = "linux")]
        resource_mode,
        #[cfg(target_os = "linux")]
        active_resource,
        #[cfg(target_os = "linux")]
        min_landlock_abi: _min_landlock_abi,
        descriptors,
    })
}
