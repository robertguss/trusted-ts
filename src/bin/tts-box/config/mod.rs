//! Manifest loading, path-guard validation, and process/pool/box/listener/schedule configuration (`contract/boxes.md` §5).

mod manifest_load;
pub(crate) mod network_config;

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use network_config::{CryptoGrant, KvStoreSpec, ScheduleEntry};

use super::listen::http_resp::{ListenTarget, Listener};
use super::net::http::HttpOrigin;
use super::supervise::RestartPolicy;

pub(crate) use super::sandbox::{Bound, ResourceMode};
pub(crate) use manifest_load::read_for_doctor;
pub use manifest_load::read_with_db;
pub(crate) use manifest_load::read_with_db_and_guards;
pub(crate) use manifest_load::reload_listen_network_policies;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PeerGrant {
    Static(usize),
    Pool(usize),
}

pub struct Process {
    pub name: String,
    pub program: PathBuf,
    pub description: Option<String>,
    pub boxes: Vec<usize>,
    pub http: Vec<usize>,
    pub kv: Vec<usize>,
    pub crypto: Vec<usize>,
    pub peers: Vec<PeerGrant>,
    pub timer: bool,
    pub allow_labels: Vec<String>,
}

pub struct Pool {
    pub name: String,
    pub kind: String,
    pub program: PathBuf,
    pub cap: Option<u64>,
    pub http: Vec<usize>,
    pub kv: Vec<usize>,
    pub crypto: Vec<usize>,
    pub peers: Vec<PeerGrant>,
    pub timer: bool,
    pub allow_labels: Vec<String>,
}

pub struct Boxed {
    pub name: String,
    pub folder: PathBuf,
    pub lockfile: String,
    pub flags: Vec<OsString>,
    pub restart: Option<RestartPolicy>,
    pub allow_labels: Vec<String>,
}

#[derive(Clone)]
pub(crate) struct CodeModeConfig {
    pub(crate) http: Vec<usize>,
    pub(crate) kv: Vec<usize>,
    pub(crate) crypto: Vec<usize>,
    pub(crate) boxes: Vec<usize>,
    pub(crate) peers: Vec<PeerGrant>,
    pub(crate) reply_labels: Vec<String>,
    pub(crate) prelude: Option<PathBuf>,
    pub(crate) cap: usize,
    pub(crate) fuel: u64,
}

pub struct Manifest {
    pub flags: Vec<String>,
    pub processes: Vec<Process>,
    pub pools: Vec<Pool>,
    pub listen: Vec<Listener>,
    pub(crate) schedule: Vec<ScheduleEntry>,
    pub boxes: Vec<Boxed>,
    pub(crate) resolved_node: Option<PathBuf>,
    pub http: Vec<HttpOrigin>,
    pub(crate) kv: Vec<KvStoreSpec>,
    pub(crate) crypto: Vec<CryptoGrant>,
    pub(crate) codemode: Option<CodeModeConfig>,
    pub deadline: Duration,
    pub waiting: usize,
    pub snapshot_every: u64,
    pub compact_every: Option<u64>,
    pub(crate) bound: Bound,
    #[cfg(target_os = "linux")]
    pub(crate) resource_mode: ResourceMode,
    #[cfg(target_os = "linux")]
    pub(crate) active_resource: Result<Option<super::sandbox::cgroup::ActiveResourceMode>, String>,
    #[cfg(target_os = "linux")]
    pub(crate) min_landlock_abi: u8,
    pub descriptors: u64,
    pub line: usize,
    pub depth: usize,
}

impl Manifest {
    #[cfg(target_os = "linux")]
    pub(crate) fn has_scoped_tcp(&self) -> bool {
        self.boxes.iter().flat_map(|b| &b.flags).any(|flag| {
            let flag = flag.as_encoded_bytes();
            flag.starts_with(b"--connect-tcp=") || flag.starts_with(b"--bind-tcp=")
        })
    }

    pub(crate) fn has_mcp_listen(&self) -> bool {
        self.listen
            .iter()
            .any(|l| matches!(l.target, ListenTarget::Mcp { .. }))
    }

    pub(crate) fn has_codemode_listen(&self) -> bool {
        self.listen
            .iter()
            .any(|l| matches!(l.target, ListenTarget::CodeMode { .. }))
    }

    pub(crate) fn effective_codemode(&self) -> CodeModeConfig {
        if let Some(cm) = &self.codemode {
            return cm.clone();
        }
        let boxes = (0..self.boxes.len())
            .filter(|idx| !self.processes.iter().any(|p| p.boxes.contains(idx)))
            .collect();
        CodeModeConfig {
            http: (0..self.http.len()).collect(),
            kv: (0..self.kv.len()).collect(),
            crypto: (0..self.crypto.len()).collect(),
            boxes,
            peers: (0..self.processes.len()).map(PeerGrant::Static).collect(),
            reply_labels: Vec::new(),
            prelude: None,
            cap: tts_vm::DEFAULT_CAP_BYTES,
            fuel: tts_vm::DEFAULT_FUEL_LIMIT,
        }
    }

    pub(crate) fn codemode_policy_spec(
        &self,
        cfg: &CodeModeConfig,
    ) -> Result<tts_dx::codemode::CodeModePolicySpec, String> {
        let prelude = cfg
            .prelude
            .as_ref()
            .map(|p| fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display())))
            .transpose()?;
        let peers = cfg
            .peers
            .iter()
            .map(|g| match *g {
                PeerGrant::Static(i) => (
                    self.processes[i].name.clone(),
                    self.processes[i].allow_labels.clone(),
                ),
                PeerGrant::Pool(i) => (
                    format!("{}:*", self.pools[i].name),
                    self.pools[i].allow_labels.clone(),
                ),
            })
            .collect();
        Ok(tts_dx::codemode::CodeModePolicySpec {
            http: cfg
                .http
                .iter()
                .map(|&i| (self.http[i].name.clone(), self.http[i].allow_labels.clone()))
                .collect(),
            kv: cfg
                .kv
                .iter()
                .map(|&i| (self.kv[i].name.clone(), self.kv[i].allow_labels.clone()))
                .collect(),
            crypto: cfg
                .crypto
                .iter()
                .map(|&i| {
                    (
                        self.crypto[i].name.clone(),
                        self.crypto[i].allow_labels.clone(),
                    )
                })
                .collect(),
            boxes: cfg
                .boxes
                .iter()
                .map(|&i| {
                    (
                        self.boxes[i].name.clone(),
                        self.boxes[i].allow_labels.clone(),
                    )
                })
                .collect(),
            peers,
            reply_labels: cfg.reply_labels.clone(),
            prelude,
            default_cap: cfg.cap,
            default_fuel: cfg.fuel,
        })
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

#[cfg(test)]
mod tests {
    use super::super::json::{DEPTH, Json};
    use super::super::listen::http_resp::{ListenParse, RouteOverride};
    use super::super::listen::rate_limit::{RateLimitKey, RateLimitSpec};
    use super::manifest_load::parse_process_description;
    use super::network_config::{
        CryptoGrant, is_valid_route_prefix, parse_http_circuit_breaker, parse_kv_entries,
        parse_listen_allow_cidrs, parse_listen_cidr_list, parse_listen_mode,
        parse_listen_rate_limit, parse_listen_routes, parse_schedule_entries,
    };
    use super::reload_listen_network_policies;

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
        let b_json = Json::parse(r#""base64""#, DEPTH).unwrap();
        assert_eq!(
            parse_listen_mode(Some(&t_json), "web").unwrap(),
            ListenParse::Text
        );
        assert_eq!(
            parse_listen_mode(Some(&j_json), "web").unwrap(),
            ListenParse::Json
        );
        assert_eq!(
            parse_listen_mode(Some(&b_json), "web").unwrap(),
            ListenParse::Base64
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
        let procs: Vec<String> = ["wh", "api", "v2"]
            .into_iter()
            .map(str::to_string)
            .collect();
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

        let kv_ok = Json::parse(r#"[{"name":"s"}]"#, DEPTH).unwrap();
        let parsed_kv = parse_kv_entries(Some(&kv_ok)).unwrap();
        assert_eq!(parsed_kv.len(), 1);
        assert_eq!(parsed_kv[0].max_keys, 10_000);
        assert_eq!(parsed_kv[0].max_value_bytes, 65_536);
        assert_eq!(parsed_kv[0].max_total_bytes, 16_777_216);
        let redacted = CryptoGrant {
            name: "k".to_string(),
            env_name: "E".to_string(),
            secret: "super-secret-value".to_string(),
            prev_env_name: None,
            prev_secret: None,
            allow_labels: Vec::new(),
        };
        assert_eq!(format!("{redacted:?}"), "CryptoGrant(..)");
    }
}
