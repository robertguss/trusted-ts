#![cfg(target_os = "linux")]

use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Read};
use std::net::{TcpListener, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::net::{UnixDatagram, UnixListener};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio, id};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread::sleep;
use std::time::{Duration, Instant};

use tts_kernel::seccomp::NEVER;

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
static NEXT: AtomicUsize = AtomicUsize::new(0);

fn fresh(name: &str) -> PathBuf {
    let unique = format!(
        "lock-{}-{}-{name}",
        id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(unique);
    fs::create_dir_all(&folder).unwrap();
    folder
}

fn short_dir(name: &str) -> PathBuf {
    let unique = format!(
        "tts-{name}-{}-{}",
        id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    );
    let folder = std::env::temp_dir().join(unique);
    fs::create_dir_all(&folder).unwrap();
    folder
}

fn node() -> &'static str {
    static NODE: OnceLock<String> = OnceLock::new();
    NODE.get_or_init(|| {
        let found = Command::new("node")
            .args(["-p", "process.execPath"])
            .output()
            .unwrap();
        String::from_utf8(found.stdout).unwrap().trim().to_string()
    })
}

fn reach() -> &'static Path {
    static REACH: OnceLock<PathBuf> = OnceLock::new();
    REACH.get_or_init(|| {
        let built = fresh("reach").join("reach");
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/reach.c");
        let compiled = Command::new("cc")
            .arg("-o")
            .arg(&built)
            .arg(source)
            .status();
        assert!(compiled.unwrap().success());
        built
    })
}

fn launch(folder: &Path, flags: &[String]) -> Command {
    let mut command = Command::new(BOX);
    command.arg("run").arg(id().to_string()).arg(folder);
    command.args(flags).arg("--").stdin(Stdio::null());
    command
}

fn said(mut command: Command) -> String {
    let output = command.output().unwrap();
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(error.is_empty(), "{error}");
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

fn js(flags: &[String], script: &str) -> String {
    let mut command = launch(&fresh("box"), flags);
    command.arg(node()).args(["-e", script]);
    said(command)
}

fn free(script: &str) -> String {
    let mut command = Command::new(node());
    command.args(["-e", script]).stdin(Stdio::null());
    said(command)
}

fn native(flags: &[String], arguments: &[&str]) -> String {
    let mut command = launch(&fresh("box"), flags);
    command.arg(reach()).args(arguments);
    said(command)
}

fn unlocked(arguments: &[&str]) -> String {
    let mut command = Command::new(reach());
    command.args(arguments).stdin(Stdio::null());
    said(command)
}

fn scoped(properties: &[&str]) -> Command {
    // SAFETY: `getuid()` is an infallible thread-safe read of the real UID.
    let uid = unsafe { libc::getuid() };
    let runtime = format!("/run/user/{uid}");
    let mut command = Command::new("systemd-run");
    command.args(["--user", "--scope", "-q", "--collect"]);
    for property in properties {
        command.args(["-p", property]);
    }
    command.arg("--").stdin(Stdio::null());
    if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
        command.env("XDG_RUNTIME_DIR", runtime);
    }
    command
}

fn grouped(properties: &[&str], memory: &str) -> Command {
    let mut command = scoped(properties);
    command.arg(BOX).arg("run").arg(id().to_string());
    command.arg(fresh("box")).arg(format!("--memory={memory}"));
    command.arg("--").arg(node());
    command
}

fn flag(name: &str, path: &Path) -> String {
    format!("--{name}={}", path.display())
}

fn reading(path: &Path) -> String {
    format!(
        "try {{ console.log(require('fs').readFileSync({:?}, 'utf8')) }} catch (error) {{ console.log(error.code) }}",
        path.display().to_string()
    )
}

fn writing(path: &Path) -> String {
    format!(
        "try {{ require('fs').writeFileSync({:?}, 'x'); console.log('written') }} catch (error) {{ console.log(error.code) }}",
        path.display().to_string()
    )
}

fn alive(pid: &str) -> bool {
    let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) else {
        return false;
    };
    !stat.rsplit(')').next().unwrap().trim().starts_with('Z')
}

fn gone_within_a_second(pid: &str) -> bool {
    let start = Instant::now();
    while alive(pid) {
        if start.elapsed() > Duration::from_secs(1) {
            return false;
        }
        sleep(Duration::from_millis(10));
    }
    true
}

#[test]
fn the_launcher_reports_a_landlock_version_it_can_lock_with() {
    let mut command = Command::new(BOX);
    command.arg("status").stdin(Stdio::null());
    let report = said(command);
    let version = report.lines().next().unwrap().strip_prefix("landlock ");
    assert!(version.unwrap().parse::<u32>().unwrap() >= 6, "{report}");
    assert!(
        report
            .lines()
            .skip(1)
            .all(|line| Path::new(line.strip_prefix("read ").unwrap()).exists())
    );
}

#[test]
fn a_box_reads_only_the_files_its_grant_names() {
    let home = fresh("home");
    let (canary, neighbour) = (home.join("canary"), home.join("neighbour"));
    fs::write(&canary, "secret").unwrap();
    fs::write(&neighbour, "other").unwrap();
    let listing = format!(
        "try {{ console.log(require('fs').readdirSync({:?}).length) }} catch (error) {{ console.log(error.code) }}",
        home.display().to_string()
    );
    assert_eq!(js(&[], &reading(&canary)), "EACCES");
    assert_eq!(js(&[], &listing), "EACCES");
    assert_eq!(free(&listing), "2");
    let granted = [flag("read", &canary)];
    assert_eq!(js(&granted, &reading(&canary)), "secret");
    assert_eq!(js(&granted, &reading(&neighbour)), "EACCES");
}

#[test]
fn a_box_writes_only_under_the_paths_its_grant_names() {
    let (open, shut) = (fresh("open"), fresh("shut"));
    assert_eq!(js(&[], &writing(&shut.join("f"))), "EACCES");
    assert_eq!(
        js(
            &[],
            "try { require('fs').writeFileSync('f', 'x'); console.log('written') } catch (error) { console.log(error.code) }"
        ),
        "EACCES"
    );
    let granted = [flag("write", &open)];
    assert_eq!(js(&granted, &writing(&open.join("f"))), "written");
    assert_eq!(js(&granted, &writing(&shut.join("f"))), "EACCES");
    assert_eq!(fs::read_to_string(open.join("f")).unwrap(), "x");
    assert!(!shut.join("f").exists());
}

#[test]
fn a_box_sees_only_the_environment_variables_its_grant_names() {
    let seen = |flags: &[String]| {
        let mut command = launch(&fresh("box"), flags);
        command.arg(node()).args([
            "-p",
            "process.env.CANARY + ' ' + Object.keys(process.env).length",
        ]);
        command.env("CANARY", "secret");
        said(command)
    };
    assert_eq!(seen(&[]), "undefined 0");
    assert_eq!(seen(&["--env=CANARY".to_string()]), "secret 1");
}

#[test]
fn a_box_reaches_a_listener_only_when_its_grant_turns_the_network_on() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    let folder = short_dir("sock");
    let path = folder.join("s");
    let unix = UnixListener::bind(&path).unwrap();
    tcp.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    unix.set_nonblocking(true).unwrap();
    let script = format!(
        r#"const net = require('net'), dgram = require('dgram');
const connect = (options) => new Promise((done) => {{
  try {{ const socket = net.connect(options); socket.on('connect', () => {{ socket.destroy(); done('open') }}); socket.on('error', (error) => done(error.code)) }} catch (error) {{ done(error.code) }} }});
const send = () => new Promise((done) => {{
  try {{ const socket = dgram.createSocket('udp4'); socket.on('error', (error) => done(error.code)); socket.send('x', {udp}, '127.0.0.1', (error) => {{ socket.close(); done(error ? error.code : 'open') }}) }} catch (error) {{ done(error.code) }} }});
const listen = () => new Promise((done) => {{
  try {{ const server = net.createServer(); server.on('error', (error) => done(error.code)); server.listen(0, '127.0.0.1', () => server.close(() => done('open'))) }} catch (error) {{ done(error.code) }} }});
(async () => console.log(await connect({{ port: {tcp}, host: '127.0.0.1' }}), await send(), await connect({{ path: {unix:?} }}), await listen()))()"#,
        tcp = tcp.local_addr().unwrap().port(),
        udp = udp.local_addr().unwrap().port(),
        unix = path.display().to_string(),
    );
    let quiet = |error: std::io::Error| error.kind() == ErrorKind::WouldBlock;
    let mut packet = [0u8; 8];
    assert_eq!(js(&[], &script), "ENOSYS ENOSYS ENOSYS ENOSYS");
    assert!(tcp.accept().is_err_and(quiet));
    assert!(udp.recv(&mut packet).is_err_and(quiet));
    assert!(unix.accept().is_err_and(quiet));
    assert_eq!(
        js(&["--net".to_string()], &script),
        "open open EPERM ENOSYS"
    );
    assert!(tcp.accept().is_ok());
    let both = ["--net".to_string(), "--listen".to_string()];
    assert_eq!(js(&both, &script), "open open EPERM open");
    assert!(tcp.accept().is_ok());
    assert!(udp.recv(&mut packet).is_ok());
    assert!(unix.accept().is_err_and(quiet));
    assert_eq!(free(&script), "open open open open");
    drop(unix);
    let _ = fs::remove_dir_all(&folder);
}

#[test]
fn an_install_connects_by_tcp_to_port_443_and_to_no_other_port() {
    let tcp = TcpListener::bind("127.0.0.1:0").unwrap();
    tcp.set_nonblocking(true).unwrap();
    let script = format!(
        r#"const net = require('net');
const connect = (port) => new Promise((done) => {{
  const socket = net.connect({{ port, host: '127.0.0.1' }}); socket.on('connect', () => {{ socket.destroy(); done('open') }}); socket.on('error', (error) => done(error.code)) }});
const listen = () => new Promise((done) => {{
  const server = net.createServer(); server.on('error', (error) => done(error.code)); server.listen(0, '127.0.0.1', () => server.close(() => done('open'))) }});
(async () => console.log(await connect({port}), await connect(443), await listen()))()"#,
        port = tcp.local_addr().unwrap().port(),
    );
    let open = js(&["--net".to_string(), "--listen".to_string()], &script);
    let [first, https, third] = open.split(' ').collect::<Vec<_>>()[..] else {
        panic!("{open}");
    };
    assert_eq!((first, third), ("open", "open"));
    assert_ne!(https, "EACCES");
    assert!(tcp.accept().is_ok());
    assert_eq!(
        js(&["--install".to_string()], &script),
        format!("EACCES {https} EACCES")
    );
    assert!(
        tcp.accept()
            .is_err_and(|error| error.kind() == ErrorKind::WouldBlock)
    );
}

#[test]
fn a_box_starts_no_other_program() {
    let script = "const ran = (command, ...rest) => require('child_process').spawnSync(command, rest).status === 0;
console.log(ran('/bin/sh', '-c', 'true'), ran(process.execPath, '-e', '0'), ran('/usr/bin/sudo', '-n', 'true'))";
    assert_eq!(js(&[], script), "false false false");
    assert_eq!(free(script), "true true true");
}

#[test]
fn native_code_in_a_box_makes_no_socket_that_leaves_it() {
    let families = [
        libc::AF_INET,
        libc::AF_INET6,
        libc::AF_UNIX,
        libc::AF_NETLINK,
    ];
    for family in families.map(|family| family.to_string()) {
        assert_eq!(unlocked(&["socket", "64", &family]), "ok");
        for entry in ["64", "x32", "int80"] {
            let locked = native(&[], &["socket", entry, &family]);
            assert!(locked.starts_with("refused"), "{entry} {family}: {locked}");
        }
    }
    assert_eq!(native(&[], &["socketpair"]), "ok");
}

#[test]
fn native_code_in_a_box_reaches_no_socket_file_through_a_pair() {
    let folder = short_dir("pair");
    let (datagram, stream) = (folder.join("datagram"), folder.join("stream"));
    let heard = UnixDatagram::bind(&datagram).unwrap();
    let listener = UnixListener::bind(&stream).unwrap();
    heard.set_nonblocking(true).unwrap();
    listener.set_nonblocking(true).unwrap();
    let run = |locked: bool, kind: i32, to: &Path| {
        let wanted = ["pair", &kind.to_string(), to.to_str().unwrap()];
        if locked {
            native(&[], &wanted)
        } else {
            unlocked(&wanted)
        }
    };
    assert_eq!(run(false, libc::SOCK_DGRAM, &datagram), "ok");
    assert_eq!(heard.recv(&mut [0; 8]).unwrap(), 1);
    assert_eq!(
        run(true, libc::SOCK_DGRAM, &datagram),
        format!("refused {}", libc::EPERM)
    );
    for kind in [libc::SOCK_STREAM, libc::SOCK_SEQPACKET] {
        for to in [&datagram, &stream] {
            let locked = run(true, kind, to);
            assert!(locked.starts_with("refused"), "{kind}: {locked}");
        }
    }
    assert!(heard.recv(&mut [0; 8]).is_err());
    assert!(listener.accept().is_err());
    let _ = fs::remove_dir_all(&folder);
}

#[test]
fn native_code_in_a_box_touches_nothing_outside_it() {
    let file = fresh("file").join("f");
    fs::write(&file, "x").unwrap();
    let path = file.to_str().unwrap();
    let granted = [flag("write", file.parent().unwrap())];
    let installing = [granted[0].clone(), "--install".to_string()];
    for wanted in [
        &["queue"][..],
        &["mqueue"],
        &["keyring"],
        &["signal"],
        &["chmod", path],
        &["utimes", path],
        &["setown"],
    ] {
        assert_eq!(unlocked(wanted), "ok", "{wanted:?}");
        for flags in [&granted[..], &installing] {
            let locked = native(flags, wanted);
            assert!(locked.starts_with("refused"), "{wanted:?}: {locked}");
        }
    }
}

#[test]
fn native_code_in_a_box_makes_no_process_and_no_namespace() {
    for wanted in ["fork", "clone", "clone3", "clone-untraced"] {
        assert_eq!(unlocked(&[wanted]), "ok", "{wanted}");
    }
    for wanted in [
        "fork",
        "clone",
        "clone3",
        "clone-namespace",
        "clone-untraced",
        "unshare",
    ] {
        let locked = native(&[], &[wanted]);
        assert!(locked.starts_with("refused"), "{wanted}: {locked}");
    }
    let names = [
        "fcntl",
        "ioctl",
        "prctl",
        "prlimit",
        "socketpair",
        "sockopt-level",
        "sockopt-name",
        "socket-domain",
        "socket-type",
        "socket-proto",
    ];
    let free = names.map(|name| format!("{name} ok")).join("\n");
    let denied = names
        .map(|name| format!("{name} refused {}", libc::EPERM))
        .join("\n");
    assert_eq!(unlocked(&["high-bits", "net"]), free);
    assert_eq!(
        native(&["--net".to_string()], &["high-bits", "net"]),
        denied
    );
}

#[test]
fn a_box_cannot_pass_or_raise_its_limits() {
    let limits = [
        "--address-space=268435456".to_string(),
        "--descriptors=64".to_string(),
    ];
    assert_eq!(
        native(&limits, &["address-space"]),
        "limit 268435456 268435456\nsoft refused 22\nhard refused 1\nprivate refused 12\nshared refused 12"
    );
    assert!(native(&[], &["address-space"]).ends_with("\nprivate ok\nshared ok"));
    assert_eq!(
        native(&limits, &["descriptors"]),
        "limit 64 64\nsoft refused 22\nhard refused 1\nheld 63\nmore refused 24"
    );
    assert!(native(&[], &["descriptors"]).ends_with("\nheld 129\nmore ok"));
}

#[test]
fn a_box_cannot_set_its_core_dump_filter_back() {
    assert_eq!(unlocked(&["dump-filter"]), "ok");
    assert_eq!(native(&[], &["dump-filter"]), "refused 13");
}

#[test]
fn every_thread_of_a_box_shares_its_descriptors() {
    assert_eq!(unlocked(&["thread", "own"]), "ok");
    assert_eq!(native(&[], &["thread", "shared"]), "ok");
    assert_eq!(native(&[], &["thread", "own"]), "refused 1");
}

#[test]
fn a_box_cannot_make_a_socket_buffer_or_a_pipe_larger() {
    let free = "send ok\nreceive ok\nkeepalive ok\npipe ok\nretries ok";
    assert_eq!(unlocked(&["buffers", "tcp"]), free);
    assert_eq!(
        native(&["--net".to_string()], &["buffers", "tcp"]),
        "send refused 1\nreceive refused 1\nkeepalive ok\npipe refused 1\nretries ok"
    );
}

#[test]
fn a_box_is_refused_every_call_the_contract_never_allows() {
    let numbers = NEVER.map(|number| number.to_string());
    let mut wanted = vec!["raw"];
    wanted.extend(numbers.iter().map(String::as_str));
    let answers = native(&[], &wanted);
    let refused = numbers.map(|number| format!("{number} refused {}", libc::ENOSYS));
    assert_eq!(answers.lines().collect::<Vec<_>>(), refused);
}

#[test]
fn a_box_ends_when_the_process_that_started_it_ends() {
    let (folder, marks) = (fresh("box"), fresh("marks"));
    let up = marks.join("up");
    let started = |wait: &str| {
        let script = format!(
            "require('fs').writeFileSync('{}', 'x'); setInterval(() => {{}}, 1000)",
            up.display()
        );
        let line = format!(
            "{BOX} run $$ {} {} -- {} -e \"{script}\" </dev/null >/dev/null 2>&1 & echo $!; {wait}",
            folder.display(),
            flag("write", &marks),
            node(),
        );
        let output = Command::new("sh").args(["-c", &line]).output().unwrap();
        String::from_utf8(output.stdout).unwrap().trim().to_string()
    };
    let pid = started(&format!(
        "while [ ! -e {} ]; do sleep 0.01; done",
        up.display()
    ));
    assert!(up.exists());
    assert!(gone_within_a_second(&pid));
    assert!(gone_within_a_second(&started("true")));
}

#[test]
fn a_box_cannot_use_a_descriptor_its_starter_left_open() {
    let canary = fresh("home").join("canary");
    fs::write(&canary, "secret").unwrap();
    let open = File::open(&canary).unwrap();
    let descriptor = open.as_raw_fd();
    let script = "try { require('fs').readSync(200, Buffer.alloc(8)); console.log('read') } catch (error) { console.log(error.code) }";
    let kept = move || {
        // SAFETY: `dup2` is async-signal-safe and duplicates open `descriptor` onto fd 200 in the forked child.
        match unsafe { libc::dup2(descriptor, 200) } {
            200 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    };
    let mut command = launch(&fresh("box"), &[]);
    command.arg(node()).args(["-e", script]);
    let mut direct = Command::new(node());
    direct.args(["-e", script]).stdin(Stdio::null());
    // SAFETY: `kept` only invokes async-signal-safe `dup2` and `errno` inspection between `fork` and `exec`.
    unsafe {
        command.pre_exec(kept);
        direct.pre_exec(kept);
    }
    assert_eq!(said(direct), "read");
    assert_eq!(said(command), "EBADF");
}

#[test]
fn the_launcher_starts_nothing_when_it_cannot_lock_safely() {
    let folder = fresh("box");
    let refused = |mut command: Command, reason: &str| {
        let output = command.output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{error}");
        assert!(output.stdout.is_empty());
        assert!(error.contains(reason), "{error}");
    };
    let run = [
        "run",
        &id().to_string(),
        folder.to_str().unwrap(),
        "--",
        node(),
        "-p",
        "1",
    ];

    let (mut master, mut slave) = (0, 0);
    let (name, shape, size) = (std::ptr::null_mut(), std::ptr::null(), std::ptr::null());
    // SAFETY: `master` and `slave` are valid stack `c_int` out-pointers, optional pointers are null,
    // and on `0` return both descriptors are freshly opened and transferred to `OwnedFd`.
    let (_master, terminal) = unsafe {
        assert_eq!(libc::openpty(&mut master, &mut slave, name, shape, size), 0);
        (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave))
    };
    let mut on_a_terminal = Command::new(BOX);
    on_a_terminal.args(run).stdin(terminal);
    refused(on_a_terminal, "terminal");

    let mut as_root = Command::new("sudo");
    as_root.arg("-n").arg(BOX).args(run).stdin(Stdio::null());
    as_root.current_dir(env!("CARGO_TARGET_TMPDIR"));
    refused(as_root, "root");

    let mut without_landlock = Command::new(reach());
    without_landlock
        .args(["without-landlock", BOX])
        .args(run)
        .stdin(Stdio::null());
    refused(without_landlock, "Landlock");

    let mut orphan = Command::new(BOX);
    orphan.args([
        "run",
        "2",
        folder.to_str().unwrap(),
        "--",
        node(),
        "-p",
        "1",
    ]);
    orphan.stdin(Stdio::null());
    refused(orphan, "not the parent");

    let path = folder.to_str().unwrap();
    let wrong = [
        (vec!["box"], "not an absolute path"),
        (vec![path, "--read=file"], "not an absolute path"),
        (
            vec![path, "--install", "--net"],
            "cannot be used with --net",
        ),
        (vec![path, "--listen"], "--listen needs --net"),
        (
            vec![path, "--address-space=0"],
            "not a whole number above 0",
        ),
        (
            vec![path, "--address-space=abc"],
            "not a whole number above 0",
        ),
        (vec![path, "--address-space="], "not a whole number above 0"),
        (
            vec![path, "--address-space=1", "--address-space=2"],
            "given twice",
        ),
        (vec![path, "--descriptors=0"], "not a whole number above 0"),
        (
            vec![path, "--descriptors=8", "--descriptors=8"],
            "given twice",
        ),
        (vec![path, "--memory=0"], "not a whole number above 0"),
        (vec![path, "--memory=x"], "not a whole number above 0"),
        (vec![path, "--memory=1", "--memory=1"], "given twice"),
    ];
    for (arguments, reason) in wrong {
        let mut command = Command::new(BOX);
        command.arg("run").arg(id().to_string()).args(arguments);
        command.args(["--", node(), "-p", "1"]).stdin(Stdio::null());
        refused(command, reason);
    }
}

#[test]
fn the_launcher_starts_a_box_only_in_a_memory_group_that_holds_its_limit() {
    let limited = ["MemoryMax=268435456", "MemorySwapMax=0"];
    let refused = |mut command: Command, reasons: &[&str]| {
        let output = command.args(["-p", "1"]).output().unwrap();
        let error = String::from_utf8_lossy(&output.stderr);
        assert_eq!(output.status.code(), Some(2), "{error}");
        assert!(output.stdout.is_empty());
        assert_eq!(error.lines().count(), 1, "{error}");
        for reason in reasons {
            assert!(error.contains(reason), "{error}");
        }
    };
    refused(
        grouped(&limited, "134217728"),
        &["memory.max", "268435456", "134217728"],
    );
    refused(
        grouped(&limited[..1], "268435456"),
        &["memory.swap.max", "max"],
    );
    let mut alone = launch(&fresh("box"), &["--memory=268435456".to_string()]);
    alone.arg(node());
    refused(alone, &["memory.max"]);

    let script = "const fs = require('fs');
const group = '/sys/fs/cgroup' + fs.readFileSync('/proc/self/cgroup', 'utf8').trim().slice(3);
let wrote = 'written';
try { fs.writeFileSync(group + '/memory.max', 'max') } catch (error) { wrote = error.code }
console.log(fs.readFileSync(group + '/memory.max', 'utf8').trim(), wrote)";
    let mut held = grouped(&limited, "268435456");
    held.args(["-e", script]);
    assert_eq!(said(held), "268435456 EACCES");
    let mut free = scoped(&limited);
    free.arg(node()).args(["-e", script]);
    assert_eq!(said(free), "max written");
    assert_eq!(js(&[], &reading(Path::new("/proc/self/cgroup"))), "EACCES");

    let mut rounded = grouped(&["MemoryMax=1000000000", "MemorySwapMax=0"], "1000000000");
    rounded.args(["-e", script]);
    assert_eq!(said(rounded), "999997440 EACCES");
}

#[test]
fn a_box_runs_threads_under_its_limits_at_the_lowest_priority_and_is_first_to_be_killed() {
    let limits = [
        "--address-space=3221225472".to_string(),
        "--descriptors=128".to_string(),
    ];
    let mut command = launch(&fresh("box"), &limits);
    command.arg(node()).args(["-e", "const { Worker } = require('worker_threads');
new Worker('require(\"worker_threads\").parentPort.postMessage(42)', { eval: true }).on('message', (value) => { console.log(value); process.stdin.resume() })"]);
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    output.read_line(&mut line).unwrap();
    assert_eq!(line, "42\n");
    let about = |file: &str| fs::read_to_string(format!("/proc/{}/{file}", child.id())).unwrap();
    let stat = about("stat");
    let fields: Vec<&str> = stat
        .rsplit(')')
        .next()
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(fields[16], "19");
    assert_eq!(about("oom_score_adj"), "1000\n");
    assert_eq!(about("coredump_filter"), "00000000\n");
    let limits = about("limits");
    let limit = |name: &str| {
        let line = limits.lines().find(|line| line.starts_with(name)).unwrap();
        let mut fields = line[name.len()..].split_whitespace();
        (fields.next().unwrap(), fields.next().unwrap())
    };
    assert_eq!(limit("Max core file size"), ("0", "0"));
    assert_eq!(limit("Max address space"), ("3221225472", "3221225472"));
    assert_eq!(limit("Max open files"), ("128", "128"));
    drop(child.stdin.take());
    let mut rest = String::new();
    output.read_to_string(&mut rest).unwrap();
    assert!(child.wait().unwrap().success());
}

#[test]
fn port_scoped_tcp_grants_allow_only_named_ports_and_refuse_udp() {
    let allowed = TcpListener::bind("127.0.0.1:0").unwrap();
    let other = TcpListener::bind("127.0.0.1:0").unwrap();
    let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    allowed.set_nonblocking(true).unwrap();
    other.set_nonblocking(true).unwrap();
    udp.set_nonblocking(true).unwrap();
    let p_ok = allowed.local_addr().unwrap().port();
    let p_no = other.local_addr().unwrap().port();
    let p_udp = udp.local_addr().unwrap().port();

    // Reserve a free port for --bind-tcp testing, then release it for the box to bind.
    let probe = TcpListener::bind("127.0.0.1:0").unwrap();
    let p_bind = probe.local_addr().unwrap().port();
    drop(probe);

    let connect_script = format!(
        r#"const net = require('net'), dgram = require('dgram');
const connect = (port) => new Promise((done) => {{
  const s = net.connect({{ port, host: '127.0.0.1' }});
  s.on('connect', () => {{ s.destroy(); done('open'); }});
  s.on('error', (e) => done(e.code));
}});
const listen = (port) => new Promise((done) => {{
  try {{
    const srv = net.createServer();
    srv.on('error', (e) => done(e.code));
    srv.listen(port, '127.0.0.1', () => srv.close(() => done('open')));
  }} catch (e) {{ done(e.code); }}
}});
const udp = () => new Promise((done) => {{
  try {{
    const s = dgram.createSocket('udp4');
    s.on('error', (e) => done(e.code));
    s.send('x', {p_udp}, '127.0.0.1', (e) => {{ s.close(); done(e ? e.code : 'open'); }});
  }} catch (e) {{ done(e.code); }}
}});
(async () => console.log(await connect({p_ok}), await connect({p_no}), await listen({p_bind}), await udp()))()"#
    );
    assert_eq!(
        js(&[format!("--connect-tcp={p_ok}")], &connect_script),
        "open EACCES EACCES EPERM"
    );
    assert!(allowed.accept().is_ok());
    assert!(other.accept().is_err());

    let bind_script = format!(
        r#"const net = require('net'), dgram = require('dgram');
const listen = (port) => new Promise((done) => {{
  const srv = net.createServer();
  srv.on('error', (e) => done(e.code));
  srv.listen(port, '127.0.0.1', () => srv.close(() => done('open')));
}});
const connect = (port) => new Promise((done) => {{
  const s = net.connect({{ port, host: '127.0.0.1' }});
  s.on('connect', () => {{ s.destroy(); done('open'); }});
  s.on('error', (e) => done(e.code));
}});
const udp = () => new Promise((done) => {{
  try {{
    const s = dgram.createSocket('udp4');
    s.on('error', (e) => done(e.code));
    s.bind(0, '127.0.0.1', () => {{ s.close(); done('open'); }});
  }} catch (e) {{ done(e.code); }}
}});
(async () => console.log(await listen({p_bind}), await listen(0), await listen({p_no}), await connect({p_ok}), await udp()))()"#
    );
    assert_eq!(
        js(&[format!("--bind-tcp={p_bind}")], &bind_script),
        "open EACCES EACCES EACCES EPERM"
    );

    // Same port in both --bind-tcp and --connect-tcp supports both bind and loopback connect.
    let loopback_script = format!(
        r#"const net = require('net');
const srv = net.createServer((c) => c.end('pong'));
srv.listen({p_bind}, '127.0.0.1', () => {{
  const client = net.connect({{ port: {p_bind}, host: '127.0.0.1' }});
  let data = '';
  client.on('data', (d) => data += d);
  client.on('end', () => srv.close(() => console.log(data)));
}});"#
    );
    assert_eq!(
        js(
            &[
                format!("--bind-tcp={p_bind}"),
                format!("--connect-tcp={p_bind}"),
            ],
            &loopback_script
        ),
        "pong"
    );

    // Invalid flag combinations exit with status 2.
    let folder = fresh("box");
    let path = folder.to_str().unwrap();
    for bad in [
        vec![path, "--connect-tcp=0"],
        vec![path, "--connect-tcp=65536"],
        vec![path, "--connect-tcp=80", "--connect-tcp=80"],
        vec![path, "--bind-tcp=0"],
        vec![path, "--connect-tcp=80", "--net"],
        vec![path, "--connect-tcp=80", "--install"],
        vec![path, "--bind-tcp=80", "--net"],
        vec![path, "--tasks=64"],
        vec![path, "--cpu-weight=100"],
        vec![path, "--memory=268435456", "--cpu-weight=10001"],
    ] {
        let mut command = Command::new(BOX);
        command
            .arg("run")
            .arg(id().to_string())
            .args(&bad)
            .args(["--", node(), "-p", "1"])
            .stdin(Stdio::null());
        let out = command.output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{bad:?}");
    }
}

#[test]
fn tasks_and_cpu_weight_are_verified_and_enforced_in_a_memory_group() {
    let props = [
        "MemoryMax=268435456",
        "MemorySwapMax=0",
        "TasksMax=20",
        "CPUWeight=25",
    ];
    let mut wrong_tasks = grouped(&props, "268435456");
    // Insert --tasks=32 before `--` by building via scoped directly:
    let check_refused = |extra_flag: &str, needle: &str| {
        let mut cmd = scoped(&props);
        cmd.arg(BOX)
            .arg("run")
            .arg(id().to_string())
            .arg(fresh("box"))
            .arg("--memory=268435456")
            .arg(extra_flag)
            .args(["--", node(), "-p", "1"]);
        let out = cmd.output().unwrap();
        let err = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.code(), Some(2), "{err}");
        assert!(err.contains(needle), "{err}");
    };
    let _ = &mut wrong_tasks;
    check_refused("--tasks=32", "pids.max: holds 20, not 32");
    check_refused("--cpu-weight=50", "cpu.weight: holds 25, not 50");

    let script = r#"const fs = require('fs');
const { Worker } = require('worker_threads');
const group = '/sys/fs/cgroup' + fs.readFileSync('/proc/self/cgroup', 'utf8').trim().slice(3);
const pidsMax = fs.readFileSync(group + '/pids.max', 'utf8').trim();
const cpuWeight = fs.readFileSync(group + '/cpu.weight', 'utf8').trim();
const workers = [];
let hitCap = false;
for (let i = 0; i < 30; i++) {
  try {
    workers.push(new Worker('setInterval(() => {}, 1000)', { eval: true }));
  } catch {
    hitCap = true;
    break;
  }
}
console.log(pidsMax, cpuWeight, hitCap || workers.length < 20);
process.exit(0);
"#;
    let mut cmd = scoped(&props);
    cmd.arg(BOX)
        .arg("run")
        .arg(id().to_string())
        .arg(fresh("box"))
        .args(["--memory=268435456", "--tasks=20", "--cpu-weight=25", "--"])
        .arg(node())
        .args(["-e", script]);
    assert_eq!(said(cmd), "20 25 true");
}
