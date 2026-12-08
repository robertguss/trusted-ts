use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

const SYSTEM: &[(&str, bool)] = &[
    ("/usr/lib", true),
    ("/System/Library/dyld", true),
    ("/System/Cryptexes/OS", true),
    (
        "/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld",
        true,
    ),
    ("/System/Volumes/Preboot/Cryptexes/OS/usr/lib", true),
    ("/System/Library/Frameworks", true),
    ("/System/Library/PrivateFrameworks", true),
    ("/System/Library/CoreServices", true),
    ("/System/Library/OpenSSL", true),
    ("/private/var/db/dyld", true),
    ("/private/var/db/timezone", true),
    ("/usr/share/zoneinfo", true),
    ("/private/etc/localtime", false),
    ("/private/etc/ssl", true),
    ("/dev/zero", false),
    ("/dev/urandom", false),
    ("/dev/random", false),
];

const DEVICES: [&str; 2] = ["/dev/null", "/dev/dtracehelper"];
const BREW: [&str; 5] = [
    "lib",
    "opt",
    "Cellar",
    "etc/openssl@3",
    "etc/ca-certificates",
];
const MIB: u64 = 1024 * 1024;

pub(crate) struct SeatbeltSpec<'a> {
    pub(crate) program: &'a str,
    pub(crate) folder: &'a str,
    pub(crate) runtime: &'a [(String, bool)],
    pub(crate) read: &'a [(String, bool)],
    pub(crate) write: &'a [(String, bool)],
    pub(crate) devices: &'a [String],
    pub(crate) install: bool,
    pub(crate) net: bool,
    pub(crate) listen: bool,
    pub(crate) connect_tcp: &'a [u16],
    pub(crate) bind_tcp: &'a [u16],
}

pub(crate) fn roots(program: &Path, node_lib: Option<PathBuf>) -> Vec<(PathBuf, bool)> {
    let mut paths: Vec<_> = SYSTEM
        .iter()
        .map(|(path, tree)| (PathBuf::from(path), *tree))
        .collect();
    if let Some(prefix) = ["/opt/homebrew", "/usr/local"]
        .into_iter()
        .map(Path::new)
        .find(|prefix| program.starts_with(prefix))
    {
        paths.extend(BREW.map(|path| (prefix.join(path), true)));
    }
    paths.extend(
        node_lib
            .filter(|lib| fs::symlink_metadata(lib).is_ok_and(|meta| meta.is_dir()))
            .map(|lib| (lib, true)),
    );
    paths
}

pub(crate) fn devices() -> impl Iterator<Item = &'static Path> {
    DEVICES.into_iter().map(Path::new)
}

pub(crate) fn validate_flags(flags: &[(&str, Option<u64>)]) -> Result<(), String> {
    if let Some((name, _)) = flags.iter().find(|(_, value)| value.is_some()) {
        return Err(format!("{name} is unavailable in macos-seatbelt"));
    }
    Ok(())
}

pub(crate) fn heap_mib(limit: u64) -> u64 {
    (limit / MIB).max(1)
}

pub(crate) fn exceeds_footprint(limit: u64, usage: u64) -> bool {
    usage > limit
}

pub(crate) fn build_profile(spec: &SeatbeltSpec<'_>) -> (String, Vec<(String, String)>) {
    let mut profile = String::from(
        "(version 1)\n(deny default)\n(allow file-read-metadata)\n\
         (allow file-read-data (literal \"/\"))\n\
         (allow process-info* (target self))\n\
         (allow signal (target self))\n(allow sysctl-read)\n\
         (allow sysctl-write (sysctl-name \"kern.tcsm_enable\"))\n\
         (allow mach-priv-task-port (target self))\n\
         (allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\")\n\
           (global-name \"com.apple.system.logger\"))\n\
         (allow process-exec (literal (param \"PROG\")))\n\
         (allow file-read-data file-map-executable (literal (param \"PROG\")))\n",
    );
    let mut params = vec![("PROG".into(), spec.program.into())];
    let mut path_rule = |path: &str, tree| {
        let key = format!("P{}", params.len() - 1);
        let filter = if tree { "subpath" } else { "literal" };
        let rule = format!("({filter} (param \"{key}\"))");
        params.push((key, path.to_owned()));
        rule
    };
    for (path, tree) in std::iter::once((spec.folder, true)).chain(
        spec.runtime
            .iter()
            .map(|(path, tree)| (path.as_str(), *tree)),
    ) {
        let rule = path_rule(path, tree);
        let _ = writeln!(profile, "(allow file-read-data file-map-executable {rule})");
    }
    for (path, tree) in spec.read {
        let rule = path_rule(path, *tree);
        let _ = writeln!(profile, "(allow file-read-data {rule})");
    }
    for (path, tree) in spec.write {
        let rule = path_rule(path, *tree);
        let _ = writeln!(
            profile,
            "(allow file-read-data file-write-data file-write-create file-write-unlink {rule})\n\
             (deny file-map-executable {rule})"
        );
    }
    for path in spec.devices {
        let rule = path_rule(path, false);
        let _ = writeln!(
            profile,
            "(allow file-read-data file-write-data file-ioctl {rule})"
        );
    }
    profile.push_str(
        "(deny file-write-create (require-not (vnode-type REGULAR-FILE DIRECTORY SYMLINK)))\n",
    );
    if spec.install || spec.net {
        profile.push_str(
            "(allow network-outbound (remote unix-socket (path-literal \"/private/var/run/mDNSResponder\")))\n\
             (allow mach-lookup (global-name \"com.apple.SystemConfiguration.configd\")\n\
               (global-name \"com.apple.dnssd.service\"))\n",
        );
    }
    if spec.install {
        profile.push_str("(allow network-outbound (remote tcp \"*:443\") (remote udp \"*:53\"))\n");
    }
    if spec.net {
        profile.push_str("(allow network-outbound (remote tcp \"*:*\") (remote udp \"*:*\"))\n");
        if spec.listen {
            profile.push_str(
                "(allow network-bind network-inbound (local tcp \"*:*\") (local udp \"*:*\"))\n",
            );
        }
    }
    for port in spec.connect_tcp {
        let _ = writeln!(
            profile,
            "(allow network-outbound (remote tcp \"*:{port}\"))"
        );
    }
    for port in spec.bind_tcp {
        let _ = writeln!(
            profile,
            "(allow network-bind network-inbound (local tcp \"*:{port}\"))"
        );
    }
    (profile, params)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn spec() -> SeatbeltSpec<'static> {
        SeatbeltSpec {
            program: "/bin/node",
            folder: "/box",
            runtime: &[],
            read: &[],
            write: &[],
            devices: &[],
            install: false,
            net: false,
            listen: false,
            connect_tcp: &[],
            bind_tcp: &[],
        }
    }

    #[test]
    fn confines_files_and_processes_with_parameterized_paths() {
        let injected = "/tmp/\") (allow default) \\\n雪";
        let read = [(injected.into(), false)];
        let write = [(format!("{injected}/data"), true)];
        let devices = ["/dev/null".into()];
        let (profile, params) = build_profile(&SeatbeltSpec {
            program: "/bin/Node\n24",
            folder: injected,
            read: &read,
            write: &write,
            devices: &devices,
            ..spec()
        });
        assert!(profile.starts_with("(version 1)\n(deny default)\n"));
        assert!(profile.contains("(allow file-read-metadata)"));
        assert!(profile.contains("(allow file-read-data (literal \"/\"))"));
        assert!(profile.contains("(allow process-info* (target self))"));
        assert!(!profile.contains("(subpath \"/\")"));
        assert!(profile.contains("(allow process-exec (literal (param \"PROG\")))"));
        assert!(profile.contains("(allow signal (target self))"));
        assert!(!profile.contains("coreservicesd"));
        assert!(!profile.contains("process-fork"));
        assert!(!profile.contains("allow default"));
        assert!(!profile.contains(injected));
        assert!(
            profile.contains("(allow file-read-data file-map-executable (subpath (param \"P0\")))")
        );
        assert!(profile.contains("(allow file-read-data (literal (param \"P1\")))"));
        assert!(profile.contains("(allow file-read-data file-write-data file-write-create file-write-unlink (subpath (param \"P2\")))"));
        assert!(profile.contains(
            "(allow file-read-data file-write-data file-ioctl (literal (param \"P3\")))"
        ));
        assert!(profile.contains(
            "(deny file-write-create (require-not (vnode-type REGULAR-FILE DIRECTORY SYMLINK)))"
        ));
        for forbidden in [
            "file-write-mode",
            "file-write-owner",
            "file-write-xattr",
            "file-write-times",
            "file-write*",
        ] {
            assert!(!profile.contains(forbidden));
        }
        let expected = [
            ("PROG", "/bin/Node\n24"),
            ("P0", injected),
            ("P1", injected),
            ("P2", write[0].0.as_str()),
            ("P3", "/dev/null"),
        ];
        assert_eq!(
            params
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect::<Vec<_>>(),
            expected
        );
    }

    #[test]
    fn writable_paths_override_executable_runtime_and_folder_rules() {
        let runtime = [("/runtime".into(), true)];
        let read = [("/box/data".into(), true), ("/data".into(), false)];
        let write = [("/box/data".into(), true), ("/runtime/cache".into(), false)];
        let (profile, _) = build_profile(&SeatbeltSpec {
            runtime: &runtime,
            read: &read,
            write: &write,
            ..spec()
        });
        for key in ["P0", "P1"] {
            let allow =
                format!("(allow file-read-data file-map-executable (subpath (param \"{key}\")))");
            for (filter, writable) in [("subpath", "P4"), ("literal", "P5")] {
                let deny = format!("(deny file-map-executable ({filter} (param \"{writable}\")))");
                assert!(profile.find(&allow).unwrap() < profile.find(&deny).unwrap());
            }
        }
        assert!(profile.contains("(allow file-read-data (subpath (param \"P2\")))"));
        assert!(profile.contains("(allow file-read-data (literal (param \"P3\")))"));
        assert!(!profile.contains("file-map-executable (subpath (param \"P2\")"));
        assert!(!profile.contains("file-map-executable (literal (param \"P3\")"));
    }

    #[test]
    fn distinguishes_network_modes_and_does_not_open_ungranted_ports() {
        let profile = |s| build_profile(&s).0;
        let off = profile(spec());
        assert!(!off.contains("network-"));
        assert!(!off.contains("mDNSResponder"));
        assert!(!off.contains("com.apple.dnssd.service"));

        let install = profile(SeatbeltSpec {
            install: true,
            ..spec()
        });
        assert!(install.contains("(remote tcp \"*:443\") (remote udp \"*:53\")"));
        assert!(
            install
                .contains("(remote unix-socket (path-literal \"/private/var/run/mDNSResponder\"))")
        );
        assert!(install.contains("com.apple.SystemConfiguration.configd"));
        assert!(!install.contains("network-bind"));
        assert!(!install.contains("network-inbound"));

        let ports = profile(SeatbeltSpec {
            connect_tcp: &[443, 8443],
            bind_tcp: &[8080],
            ..spec()
        });
        assert!(ports.contains("(allow network-outbound (remote tcp \"*:443\"))"));
        assert!(ports.contains("(allow network-outbound (remote tcp \"*:8443\"))"));
        assert!(ports.contains("(allow network-bind network-inbound (local tcp \"*:8080\"))"));
        assert!(!ports.contains("(remote ip)"));
        assert!(!ports.contains("mDNSResponder"));

        let net = profile(SeatbeltSpec {
            net: true,
            ..spec()
        });
        assert!(net.contains("(remote tcp \"*:*\") (remote udp \"*:*\")"));
        assert!(!net.contains("(remote ip)"));
        assert!(net.contains("mDNSResponder"));
        assert!(!net.contains("network-bind"));
        assert!(!net.contains("network-inbound"));
        let listen = profile(SeatbeltSpec {
            net: true,
            listen: true,
            ..spec()
        });
        assert!(listen.contains("(local tcp \"*:*\") (local udp \"*:*\")"));
        assert!(!listen.contains("(local ip)"));
    }

    #[test]
    fn system_and_homebrew_roots_are_path_scoped() {
        let paths = |program| roots(Path::new(program), None);
        let system = paths("/usr/bin/node");
        assert!(system.contains(&("/usr/lib".into(), true)));
        assert!(system.contains(&("/private/etc/localtime".into(), false)));
        assert!(system.contains(&("/System/Cryptexes/OS".into(), true)));
        assert!(system.contains(&("/System/Library/OpenSSL".into(), true)));
        assert!(
            !system
                .iter()
                .any(|(p, _)| p.starts_with("/opt/homebrew") || p.starts_with("/usr/local"))
        );
        assert_eq!(paths("/opt/homebrew-fake/bin/node"), system);
        for prefix in ["/opt/homebrew", "/usr/local"] {
            let prefix = Path::new(prefix);
            let program = prefix.join("Cellar/node/bin/node");
            let selected = roots(&program, None);
            assert!(selected.starts_with(&system));
            for suffix in [
                "lib",
                "opt",
                "Cellar",
                "etc/openssl@3",
                "etc/ca-certificates",
            ] {
                assert!(selected.contains(&(prefix.join(suffix), true)));
            }
        }
        assert_eq!(
            devices().collect::<Vec<_>>(),
            [Path::new("/dev/null"), Path::new("/dev/dtracehelper")]
        );
    }

    #[test]
    fn implicit_node_lib_requires_a_real_directory() {
        let prefix =
            std::env::temp_dir().join(format!("tts-seatbelt-node-lib-{}", std::process::id()));
        fs::create_dir(&prefix).unwrap();
        let program = prefix.join("bin/node");
        let lib = prefix.join("lib");
        let target = prefix.join("elsewhere");
        fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &lib).unwrap();
        let entry = (lib.clone(), true);
        let symlink_is_granted = roots(&program, Some(lib.clone())).contains(&entry);
        fs::remove_file(&lib).unwrap();
        fs::create_dir(&lib).unwrap();
        let directory_is_granted = roots(&program, Some(lib)).contains(&entry);
        fs::remove_dir_all(&prefix).unwrap();
        assert!(!symlink_is_granted);
        assert!(directory_is_granted);
    }

    #[test]
    fn refuses_raw_linux_limits_and_enforces_the_exact_footprint_cap() {
        let flags = [
            "--memory",
            "--tasks",
            "--cpu-weight",
            "--address-space",
            "--min-landlock-abi",
        ];
        for name in flags {
            assert!(validate_flags(&[(name, None)]).is_ok());
            assert_eq!(
                validate_flags(&[(name, Some(1))]),
                Err(format!("{name} is unavailable in macos-seatbelt"))
            );
        }
        let cap = 192 * 1024 * 1024 + 17;
        assert_eq!(heap_mib(cap), 192);
        assert_eq!(heap_mib(1), 1);
        assert!(!exceeds_footprint(cap, cap - 1));
        assert!(!exceeds_footprint(cap, cap));
        assert!(exceeds_footprint(cap, cap + 1));
    }
}
