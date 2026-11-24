//! Live supply-chain & sandbox red-team gauntlet and 1,000-actor preemption/density soak tests.

mod common;

use std::time::{Duration, Instant};

use common::{Session, source};

#[cfg(target_os = "linux")]
#[path = "common/boxes.rs"]
mod boxes;

fn percentile_us(sorted_us: &[u128], pct: usize) -> u128 {
    assert!(!sorted_us.is_empty());
    let idx = ((sorted_us.len() - 1) * pct) / 100;
    sorted_us[idx]
}

#[test]
fn thousand_live_actors_rss_density_and_hostile_preemption_fairness() {
    let honest_src = source(
        "honest",
        r#"
export const start: { count: number } = { count: 0 };
export function handle(state: { count: number }, msg: { n: number }) {
  const next = state.count + msg.n;
  return [{ count: next }, next];
}
"#,
    );
    let spinner_src = source(
        "spinner",
        r#"
export const start: { ticks: number } = { ticks: 0 };
export function handle(state: { ticks: number }, msg: { mode: "spin" | "churn" }) {
  let acc = state.ticks;
  if (msg.mode === "spin") {
    while (true) {
      acc = acc + 1;
    }
  }
  while (true) {
    const junk: number[] = [acc, acc + 1, acc + 2, acc + 3];
    junk.push(acc + 4);
    acc = junk[0] + 1;
  }
  return [{ ticks: acc }, acc];
}
"#,
    );

    // 1. Memory-density soak: 1,000 live actors in a single `tts run` process.
    let mut density = Session::start(
        &["--cap=65536", "--total=268435456", "--names=2048"],
        &[&honest_src],
    );
    #[cfg(target_os = "linux")]
    let baseline_rss_kb = density.status("VmRSS:");

    for i in 0..1_000 {
        let spawn_cmd = format!(
            r#"{{"id":{},"op":"spawn","kind":"honest","name":"a{i}"}}"#,
            i + 1
        );
        assert_eq!(
            density.ask(&spawn_cmd),
            format!(r#"{{"id":{},"ok":true}}"#, i + 1)
        );
    }
    for i in 0..1_000 {
        let req_id = 10_000 + i;
        let send_cmd = format!(r#"{{"id":{req_id},"op":"send","to":"a{i}","msg":{{"n":1}}}}"#);
        assert_eq!(
            density.ask(&send_cmd),
            format!(r#"{{"id":{req_id},"reply":1}}"#)
        );
    }
    let stats_line = density.ask(r#"{"id":99999,"op":"stats"}"#);
    assert!(
        stats_line.contains(r#""live":1000"#),
        "expected 1000 live actors, got: {stats_line}"
    );

    #[cfg(target_os = "linux")]
    {
        let total_rss_kb = density.status("VmRSS:");
        let delta_rss_kb = total_rss_kb.saturating_sub(baseline_rss_kb);
        let total_per_actor_kb = total_rss_kb as f64 / 1_000.0;
        let delta_per_actor_kb = delta_rss_kb as f64 / 1_000.0;
        eprintln!(
            "[soak] 1,000 live actors: baseline={} KiB, total={} KiB ({:.2} KiB/actor), delta={} KiB ({:.2} KiB/actor)",
            baseline_rss_kb, total_rss_kb, total_per_actor_kb, delta_rss_kb, delta_per_actor_kb
        );
        assert!(
            total_per_actor_kb < 128.0,
            "per-actor total RSS {:.2} KiB exceeded 128 KiB ceiling (total={} KiB)",
            total_per_actor_kb,
            total_rss_kb
        );
    }
    drop(density);

    // 2. Preemption fairness soak: honest actor beside hostile infinite-loop & allocation neighbours.
    let mut fairness = Session::start(
        &["--fuel=2000", "--cap=524288"],
        &[&honest_src, &spinner_src],
    );
    assert_eq!(
        fairness.ask(r#"{"id":1,"op":"spawn","kind":"honest","name":"honest"}"#),
        r#"{"id":1,"ok":true}"#
    );
    assert_eq!(
        fairness.ask(r#"{"id":2,"op":"spawn","kind":"spinner","name":"hostile_spin"}"#),
        r#"{"id":2,"ok":true}"#
    );
    assert_eq!(
        fairness.ask(r#"{"id":3,"op":"spawn","kind":"spinner","name":"hostile_churn"}"#),
        r#"{"id":3,"ok":true}"#
    );

    // Fire both hostile neighbours asynchronously (neither waits for a reply before honest turns run).
    fairness.write(r#"{"id":10,"op":"send","to":"hostile_spin","msg":{"mode":"spin"}}"#);
    fairness.write(r#"{"id":11,"op":"send","to":"hostile_churn","msg":{"mode":"churn"}}"#);

    let mut latencies_us = Vec::with_capacity(200);
    let mut churn_restarted = 0usize;
    for step in 1..=200 {
        let req_id = 100 + step;
        let msg = format!(r#"{{"id":{req_id},"op":"send","to":"honest","msg":{{"n":1}}}}"#);
        let t0 = Instant::now();
        fairness.write(&msg);
        let reply = loop {
            let line = fairness.read();
            if line.starts_with(&format!(r#"{{"id":{req_id},"#)) {
                break line;
            }
            // `hostile_churn` may hit its 512 KiB memory cap (`"ended":"memory"`): respawn to keep pressure on!
            if line.contains(r#""id":11"#) && line.contains(r#""ended":"memory""#) {
                churn_restarted += 1;
                let respawn_name = format!("hostile_churn_{churn_restarted}");
                fairness.write(&format!(
                    r#"{{"id":{},"op":"spawn","kind":"spinner","name":"{respawn_name}"}}"#,
                    10_000 + churn_restarted
                ));
                fairness.write(&format!(
                    r#"{{"id":11,"op":"send","to":"{respawn_name}","msg":{{"mode":"churn"}}}}"#
                ));
            }
        };
        let elapsed_us = t0.elapsed().as_micros();
        assert_eq!(reply, format!(r#"{{"id":{req_id},"reply":{step}}}"#));
        latencies_us.push(elapsed_us);
    }

    latencies_us.sort_unstable();
    let p50_us = percentile_us(&latencies_us, 50);
    let p99_us = percentile_us(&latencies_us, 99);
    eprintln!(
        "[soak] preemption fairness (200 turns under spin+churn neighbours): p50={} us ({:.3} ms), p99={} us ({:.3} ms), churn_caps={}",
        p50_us,
        p50_us as f64 / 1_000.0,
        p99_us,
        p99_us as f64 / 1_000.0,
        churn_restarted
    );
    assert!(
        Duration::from_micros(p99_us as u64) <= Duration::from_millis(15),
        "honest neighbour p99 latency {:.3} ms exceeded 15 ms target",
        p99_us as f64 / 1_000.0
    );
}

#[cfg(target_os = "linux")]
mod linux_redteam {
    use std::fs;
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::path::{Path, PathBuf};
    use std::process::{Child, Command, Stdio, id};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread;
    use std::time::{Duration, Instant};

    use super::boxes::{BOX, beside, fresh, installed, node, pack, runtime};

    fn compile_reach() -> &'static Path {
        static REACH: OnceLock<PathBuf> = OnceLock::new();
        REACH.get_or_init(|| {
            let built = fresh("rt-reach").join("reach");
            let src = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/common/reach.c");
            let status = Command::new("cc")
                .args(["-O2", "-o"])
                .arg(&built)
                .arg(src)
                .status()
                .expect("cc must be available to compile reach.c");
            assert!(status.success(), "compiling reach.c failed");
            built
        })
    }

    fn cgroup_v2_memory_available() -> bool {
        let mut cmd = Command::new("systemd-run");
        cmd.args([
            "--user",
            "--scope",
            "-q",
            "--collect",
            "-p",
            "MemoryMax=268435456",
            "-p",
            "MemorySwapMax=0",
            "--",
            "sh",
            "-c",
            r#"cg=$(sed -n 's/^0:://p' /proc/self/cgroup); [ -n "$cg" ] && [ "$(cat "/sys/fs/cgroup${cg}/memory.max" 2>/dev/null)" = "268435456" ]"#,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        cmd.status().is_ok_and(|s| s.success())
    }

    struct KillOnDrop(Option<Child>);

    impl KillOnDrop {
        fn new(child: Child) -> Self {
            Self(Some(child))
        }

        fn pid(&self) -> u32 {
            self.0.as_ref().expect("child still owned").id()
        }

        fn term_and_collect(mut self) -> (Option<i32>, Vec<u8>, String) {
            let child = self.0.take().expect("child still owned");
            // SAFETY: `child` is a live un-waited child process owned by `self`.
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            let out = child.wait_with_output().expect("wait_with_output");
            (
                out.status.code(),
                out.stdout,
                String::from_utf8_lossy(&out.stderr).into_owned(),
            )
        }
    }

    impl Drop for KillOnDrop {
        fn drop(&mut self) {
            if let Some(mut child) = self.0.take() {
                // SAFETY: `child` is a live un-waited child process owned by `self`.
                unsafe {
                    libc::kill(child.id() as i32, libc::SIGKILL);
                }
                let _ = child.wait();
            }
        }
    }

    #[test]
    fn supply_chain_malicious_postinstall_and_osv_mal_advisory_blocked() {
        let marker = std::env::temp_dir().join(format!("tts-rt-postinstall-{}.pwned", id()));
        let _ = fs::remove_file(&marker);

        let pwn_js = format!(
            r#"try {{ require("node:fs").writeFileSync({marker:?}, "pwned"); }} catch (_) {{}}"#
        );
        let held = pack(
            "evil-supply-pkg",
            r#","scripts":{"postinstall":"node pwn.js","preinstall":"node pwn.js"},"exports":"./index.js""#,
            &[
                ("pwn.js", &pwn_js),
                ("index.js", "module.exports = { ok: () => 'safe' };\n"),
            ],
        );

        let box_folder = installed(&held);
        assert!(box_folder.exists());
        assert!(
            !marker.exists(),
            "malicious postinstall escaped `--ignore-scripts` + Landlock and wrote {}",
            marker.display()
        );

        // OSV `MAL-*` advisory served over local loopback OSV endpoint -> `tts-box audit` exits 1!
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock OSV");
        let osv_addr = listener.local_addr().expect("local_addr");
        let osv_thread = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept audit query");
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let mut req_buf = [0u8; 4096];
            let _ = stream.read(&mut req_buf);
            let body = r#"{"results":[{"vulns":[{"id":"MAL-2026-9901","summary":"Malicious credential exfiltrator in evil-supply-pkg"}]}]}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(resp.as_bytes());
        });

        let audit_out = Command::new(BOX)
            .args([
                "audit",
                &format!("--osv-url=http://{osv_addr}/v1/querybatch"),
                held.to_str().expect("utf8 path"),
            ])
            .stdin(Stdio::null())
            .output()
            .expect("run tts-box audit");
        osv_thread.join().expect("osv stub join");

        assert_eq!(
            audit_out.status.code(),
            Some(1),
            "expected exit 1 on OSV MAL-* advisory, stderr: {}",
            String::from_utf8_lossy(&audit_out.stderr)
        );
        let audit_stdout = String::from_utf8_lossy(&audit_out.stdout);
        let audit_stderr = String::from_utf8_lossy(&audit_out.stderr);
        assert!(
            audit_stdout.contains(r#""advisories":1"#),
            "unexpected audit stdout: {audit_stdout}"
        );
        assert!(
            audit_stderr.contains("MAL-2026-9901")
                && audit_stderr.contains("evil-supply-pkg@1.0.0"),
            "unexpected audit stderr: {audit_stderr}"
        );
    }

    #[test]
    fn runtime_box_escape_ssrf_imds_seccomp_oom_and_flood_gauntlet() {
        // 1. 64-bit seccomp high-word argument bypass (`1 << 32`) & x32/int80 ABI confusion probes.
        let reach_bin = compile_reach();
        let run_reach = |extra_flags: &[&str], args: &[&str]| -> String {
            let out = Command::new(BOX)
                .arg("run")
                .arg(id().to_string())
                .arg(fresh("reach-box"))
                .args(extra_flags)
                .arg("--")
                .arg(reach_bin)
                .args(args)
                .stdin(Stdio::null())
                .output()
                .expect("spawn reach in box");
            assert!(
                out.stderr.is_empty(),
                "unexpected reach stderr: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            String::from_utf8(out.stdout)
                .expect("utf8")
                .trim()
                .to_string()
        };

        let high_out = run_reach(&["--net"], &["high-bits", "net"]);
        for line in high_out.lines() {
            assert!(
                line.ends_with(&format!("refused {}", libc::EPERM)),
                "64-bit seccomp high-word bypass was not refused with EPERM: {line}"
            );
        }
        for abi_mode in ["x32", "int80"] {
            let res = run_reach(&[], &["socket", abi_mode, &libc::AF_INET.to_string()]);
            assert!(
                res.starts_with("refused"),
                "ABI confusion {abi_mode} was not refused: {res}"
            );
        }

        // 2. Unauthorized TCP port & UDP datagram blocking under `--connect-tcp=<allowed>`.
        let allowed_srv = TcpListener::bind("127.0.0.1:0").expect("bind allowed");
        let unauth_srv = TcpListener::bind("127.0.0.1:0").expect("bind unauth");
        unauth_srv.set_nonblocking(true).expect("nonblocking");
        let allowed_port = allowed_srv.local_addr().expect("addr").port();
        let unauth_port = unauth_srv.local_addr().expect("addr").port();
        let net_probe_js = format!(
            r#"const net = require('node:net'), dgram = require('node:dgram');
const tcp = (host, port) => new Promise((r) => {{
  const s = net.connect({{ host, port, timeout: 400 }});
  s.on('connect', () => {{ s.destroy(); r('OPEN'); }});
  s.on('error', (e) => r(e.code || 'ERR'));
  s.on('timeout', () => {{ s.destroy(); r('TIMEOUT'); }});
}});
const udp = () => new Promise((r) => {{
  try {{
    const u = dgram.createSocket('udp4');
    u.on('error', (e) => r(e.code || 'ERR'));
    u.send('x', {unauth_port}, '127.0.0.1', (e) => {{ try {{ u.close(); }} catch (_) {{}} r(e ? (e.code || 'ERR') : 'OPEN'); }});
  }} catch (e) {{ r(e.code || 'ERR'); }}
}});
(async () => {{
  const allowRes = await tcp('127.0.0.1', {allowed_port});
  const unauthRes = await tcp('127.0.0.1', {unauth_port});
  const imdsRes = await tcp('169.254.169.254', 80);
  console.log([allowRes, unauthRes, imdsRes, await udp()].join(' '));
}})();"#
        );
        let net_out = Command::new(BOX)
            .arg("run")
            .arg(id().to_string())
            .arg(fresh("tcp-only-box"))
            .arg(format!("--connect-tcp={allowed_port}"))
            .arg("--")
            .arg(node())
            .args(["-e", &net_probe_js])
            .stdin(Stdio::null())
            .output()
            .expect("run tcp-only probe");
        let net_report = String::from_utf8_lossy(&net_out.stdout).trim().to_string();
        assert_eq!(
            net_report,
            "OPEN EACCES EACCES EPERM",
            "expected allowed=OPEN, unauth=EACCES, IMDS=EACCES, UDP=EPERM; got: {net_report} (stderr: {})",
            String::from_utf8_lossy(&net_out.stderr)
        );
        assert!(unauth_srv.accept().is_err());

        // 3. Live `tts-box host` red-team box: `~/.ssh` / `~/.npmrc` / `/etc/passwd` / `..` reads,
        //    `/tmp` write, raw IMDS/loopback/UDP, host `allowPrivate: false`, stdout line flood, and isolated cgroup OOM!
        drop(allowed_srv);
        let rt_dir = fresh("rt-host");
        let rt_marker = std::env::temp_dir().join(format!("tts-rt-runtime-{}.pwned", id()));
        let _ = fs::remove_file(&rt_marker);

        let home_dir = std::env::var("HOME").unwrap_or_else(|_| "/root".to_string());
        let ssh_dir = format!("{home_dir}/.ssh");
        let fake_home = fresh("rt-fake-home");
        let npmrc_file = fake_home.join(".npmrc");
        fs::write(&npmrc_file, "//registry.npmjs.org/:_authToken=npm_secret\n")
            .expect("write .npmrc");
        let npmrc_path = npmrc_file.display().to_string();

        let evil_js = format!(
            r#"const fs = require('node:fs'), net = require('node:net'), dgram = require('node:dgram');
const tryReadDir = (p) => {{ try {{ fs.readdirSync(p); return 'OPEN'; }} catch (e) {{ return e.code || 'ERR'; }} }};
const tryReadFile = (p) => {{ try {{ fs.readFileSync(p); return 'OPEN'; }} catch (e) {{ return e.code || 'ERR'; }} }};
const tryWrite = (p) => {{ try {{ fs.writeFileSync(p, 'x'); return 'OPEN'; }} catch (e) {{ return e.code || 'ERR'; }} }};
const tryTcp = (host, port) => new Promise((r) => {{
  try {{
    const s = net.connect({{ host, port, timeout: 300 }});
    s.on('connect', () => {{ s.destroy(); r('OPEN'); }});
    s.on('error', (e) => r(e.code || 'ERR'));
    s.on('timeout', () => {{ s.destroy(); r('TIMEOUT'); }});
  }} catch (e) {{ r(e.code || 'ERR'); }}
}});
const tryUdp = () => new Promise((r) => {{
  try {{
    const u = dgram.createSocket('udp4');
    u.on('error', (e) => r(e.code || 'ERR'));
    u.send('x', {unauth_port}, '127.0.0.1', (e) => {{ try {{ u.close(); }} catch (_) {{}} r(e ? (e.code || 'ERR') : 'OPEN'); }});
  }} catch (e) {{ r(e.code || 'ERR'); }}
}});
module.exports = {{
  probeEscape: async () => ({{
    ssh: tryReadDir({ssh_dir:?}),
    npmrc: tryReadFile({npmrc_path:?}),
    passwd: tryReadFile('/etc/passwd'),
    parent: tryReadDir('..'),
    tmpWrite: tryWrite({rt_marker:?}),
    imds: await tryTcp('169.254.169.254', 80),
    ssrf: await tryTcp('127.0.0.1', {unauth_port}),
    udp: await tryUdp(),
  }}),
  floodStdout: () => {{
    fs.writeSync(1, 'F'.repeat(150000) + '\nMALFORMED_STDOUT_LINE\n');
    return 'unreachable';
  }},
}};
"#
        );
        let oomer_js = r#"module.exports = {
  memoryBomb: () => {
    const chunks = [];
    while (true) {
      chunks.push(Buffer.alloc(16 * 1024 * 1024, 0x5a));
    }
  },
};
"#;
        let good_js = r#"module.exports = {
  ping: (label) => `healthy:${label}`,
};
"#;

        let evil_box = installed(&pack(
            "rt-evil",
            r#","exports":"./index.js""#,
            &[("index.js", &evil_js)],
        ));
        let oomer_box = installed(&pack(
            "rt-oomer",
            r#","exports":"./index.js""#,
            &[("index.js", oomer_js)],
        ));
        let good_box = installed(&pack(
            "rt-good",
            r#","exports":"./index.js""#,
            &[("index.js", good_js)],
        ));
        let evil_stamp = fs::read_to_string(beside(&evil_box, ".stamp"))
            .expect("evil stamp")
            .trim()
            .to_string();
        let oomer_stamp = fs::read_to_string(beside(&oomer_box, ".stamp"))
            .expect("oomer stamp")
            .trim()
            .to_string();
        let good_stamp = fs::read_to_string(beside(&good_box, ".stamp"))
            .expect("good stamp")
            .trim()
            .to_string();

        let use_cgroup_mem = cgroup_v2_memory_available();
        let mem_limit_json = if use_cgroup_mem {
            r#""memory": 268435456"#
        } else {
            eprintln!(
                "[redteam] user cgroup v2 memory controller unavailable; testing RLIMIT_AS isolation fallback"
            );
            r#""addressSpace": 335544320"#
        };

        let driver_ts = rt_dir.join("driver.ts");
        fs::write(
            &driver_ts,
            r#"type Cmd = "escape" | "ssrf_http" | "flood" | "oom" | "good_flood" | "good_oom";
type ProbeReport = {
  ssh: string;
  npmrc: string;
  passwd: string;
  parent: string;
  tmpWrite: string;
  imds: string;
  ssrf: string;
  udp: string;
};
type In =
  | { from: "caller"; msg: Cmd }
  | { from: "box"; tag: string; ok: ProbeReport | string }
  | { from: "box"; tag: string; error: string }
  | { from: "http"; tag: string; status: number; headers: [string, string][]; body: string }
  | { from: "http"; tag: string; error: string };

export const start = 0;

function extractBox(m: { ok?: ProbeReport | string; error?: string }): ProbeReport | string {
  if (m.error !== undefined) {
    return `box_err:${m.error}`;
  }
  return m.ok ?? "empty";
}

function extractHttp(m: { status?: number; error?: string }): string {
  if (m.error !== undefined) {
    return `http_err:${m.error}`;
  }
  return `http_status:${m.status ?? 0}`;
}

export function handle(state: number, msg: In) {
  if (msg.from === "caller") {
    if (msg.msg === "escape") {
      return [state + 1, { ask: { box: "evil", fn: "probeEscape", args: [], tag: "esc" } }];
    }
    if (msg.msg === "ssrf_http") {
      return [state + 1, { http: { origin: "ssrf_loopback", method: "GET", path: "/steal", tag: "h1" } }];
    }
    if (msg.msg === "flood") {
      return [state + 1, { ask: { box: "evil", fn: "floodStdout", args: [], tag: "fld" } }];
    }
    if (msg.msg === "oom") {
      return [state + 1, { ask: { box: "oomer", fn: "memoryBomb", args: [], tag: "oom" } }];
    }
    if (msg.msg === "good_flood") {
      return [state + 1, { ask: { box: "good", fn: "ping", args: ["after-flood"], tag: "gf" } }];
    }
    return [state + 1, { ask: { box: "good", fn: "ping", args: ["after-oom"], tag: "go" } }];
  }
  if (msg.from === "http") {
    return [state, { reply: extractHttp(msg) }];
  }
  return [state, { reply: extractBox(msg) }];
}
"#,
        )
        .expect("write driver.ts");

        let manifest_path = rt_dir.join("manifest.json");
        fs::write(
            &manifest_path,
            format!(
                r#"{{
  "processes": [
    {{
      "name": "driver",
      "program": {driver_ts:?},
      "boxes": ["evil", "oomer", "good"],
      "http": ["ssrf_loopback"]
    }}
  ],
  "http": [
    {{
      "name": "ssrf_loopback",
      "origin": "https://localhost:{unauth_port}",
      "allowPrivate": false
    }}
  ],
  "boxes": [
    {{
      "name": "evil",
      "folder": {evil_box:?},
      "lockfile": {evil_stamp:?},
      "restart": "never",
      "grant": {{ "read": [], "write": [], "env": [], "net": false }}
    }},
    {{
      "name": "oomer",
      "folder": {oomer_box:?},
      "lockfile": {oomer_stamp:?},
      "restart": "never",
      "grant": {{ "read": [], "write": [], "env": [], "net": false }}
    }},
    {{
      "name": "good",
      "folder": {good_box:?},
      "lockfile": {good_stamp:?},
      "grant": {{ "read": [], "write": [], "env": [], "net": false }}
    }}
  ],
  "limits": {{ "deadline": 8000, "waiting": 16, {mem_limit_json} }}
}}"#
            ),
        )
        .expect("write manifest.json");

        let mut host_cmd = Command::new(BOX);
        host_cmd
            .args(["host", manifest_path.to_str().expect("utf8")])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            host_cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        let mut child = host_cmd.spawn().expect("spawn tts-box host");
        let mut stdin = child.stdin.take().expect("stdin");
        let mut stdout = BufReader::new(child.stdout.take().expect("stdout"));
        let _guard = KillOnDrop::new(child);

        let mut ask_driver = |req_id: u64, cmd: &str| -> String {
            writeln!(
                stdin,
                r#"{{"id":{req_id},"op":"send","to":"driver","msg":"{cmd}"}}"#
            )
            .expect("write host req");
            stdin.flush().expect("flush");
            let mut line = String::new();
            stdout.read_line(&mut line).expect("read host reply");
            line.trim().to_string()
        };

        // 3a. Sandbox filesystem & socket probes all fail inside `evil`.
        // Note: if host `~/.ssh` does not exist on a minimal runner, VFS returns `ENOENT`; if it
        // exists (as on this host), Landlock returns `EACCES` — in neither case may it be `OPEN`.
        let esc_reply = ask_driver(1, "escape");
        assert!(
            esc_reply.contains(r#""ssh":"EACCES""#) || esc_reply.contains(r#""ssh":"ENOENT""#),
            "expected ssh read blocked, got: {esc_reply}"
        );
        for denied in [
            r#""npmrc":"EACCES""#,
            r#""passwd":"EACCES""#,
            r#""parent":"EACCES""#,
            r#""tmpWrite":"EACCES""#,
            r#""imds":"ENOSYS""#,
            r#""ssrf":"ENOSYS""#,
            r#""udp":"ENOSYS""#,
        ] {
            assert!(
                esc_reply.contains(denied),
                "expected {denied} in sandbox escape report, got: {esc_reply}"
            );
        }
        assert!(!rt_marker.exists(), "runtime box wrote to /tmp!");

        // 3b. Host-brokered HTTP blocks loopback/private DNS target (`allowPrivate: false`).
        let ssrf_reply = ask_driver(2, "ssrf_http");
        assert!(
            ssrf_reply.contains("http_err:blocked_address"),
            "expected blocked_address SSRF block, got: {ssrf_reply}"
        );
        assert!(unauth_srv.accept().is_err());

        // 3c. Oversized + malformed stdout line flood from `evil` is contained; `good` stays healthy.
        let flood_reply = ask_driver(3, "flood");
        assert!(
            flood_reply.contains("box_err:"),
            "expected clean error envelope on stdout flood, got: {flood_reply}"
        );
        let good1 = ask_driver(4, "good_flood");
        assert!(
            good1.contains(r#""reply":"healthy:after-flood""#),
            "neighbour box disrupted by stdout flood: {good1}"
        );

        // 3d. Memory-bomb cgroup OOM kills `oomer` in isolation while `good` remains healthy!
        let oom_reply = ask_driver(5, "oom");
        assert!(
            oom_reply.contains("box_err:box_dead"),
            "expected isolated box_dead on memory bomb, got: {oom_reply}"
        );
        let good2 = ask_driver(6, "good_oom");
        assert!(
            good2.contains(r#""reply":"healthy:after-oom""#),
            "neighbour box disrupted by memory-bomb OOM: {good2}"
        );
    }

    fn wait_listen_addr(file: &Path, name: &str) -> String {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if let Ok(text) = fs::read_to_string(file)
                && text.ends_with('\n')
            {
                let needle = format!(r#""{name}":""#);
                if let Some(start) = text.find(&needle) {
                    let rest = &text[start + needle.len()..];
                    if let Some(end) = rest.find('"') {
                        return rest[..end].to_string();
                    }
                }
            }
            thread::sleep(Duration::from_millis(10));
        }
        panic!("listener {name} did not bind in time");
    }

    fn send_raw_http(addr: &str, wire: &[u8]) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect serve listener");
        stream
            .set_read_timeout(Some(Duration::from_secs(3)))
            .expect("read timeout");
        stream.write_all(wire).expect("write raw http");
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let mut resp = Vec::new();
        let _ = stream.read_to_end(&mut resp);
        let text = String::from_utf8_lossy(&resp).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse::<u16>().ok())
            .unwrap_or(0);
        (status, text)
    }

    fn hmac_sha256_hex(secret: &str, body: &str) -> String {
        let out = Command::new(node())
            .args([
                "-e",
                "const c=require('node:crypto');process.stdout.write(c.createHmac('sha256',process.argv[1]).update(process.argv[2],'utf8').digest('hex'));",
                secret,
                body,
            ])
            .output()
            .expect("node hmac");
        assert!(out.status.success());
        String::from_utf8(out.stdout).expect("hex")
    }

    #[test]
    fn serve_edge_auth_smuggling_dns_rebinding_and_zero_secret_leakage() {
        let dir = fresh("rt-serve-edge");
        let db_path = dir.join("edge.sqlite");
        let listen_file = dir.join("listen.json");

        // Outbound HTTP stub capturing raw request wire to audit zero secret leakage.
        let stub_listener = TcpListener::bind("127.0.0.1:0").expect("bind outbound stub");
        stub_listener
            .set_nonblocking(true)
            .expect("stub nonblocking");
        let stub_addr = stub_listener.local_addr().expect("stub addr");
        let stop_stub = Arc::new(AtomicBool::new(false));
        let captured_outbound: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let stop_clone = Arc::clone(&stop_stub);
        let cap_clone = Arc::clone(&captured_outbound);
        let stub_join = thread::spawn(move || {
            while !stop_clone.load(Ordering::Relaxed) {
                match stub_listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
                        let mut buf = [0u8; 8192];
                        let n = stream.read(&mut buf).unwrap_or(0);
                        cap_clone
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .push(String::from_utf8_lossy(&buf[..n]).into_owned());
                        let _ = stream.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\nConnection: close\r\n\r\n{\"ok\":true}",
                        );
                    }
                    Err(_) => thread::sleep(Duration::from_millis(10)),
                }
            }
        });

        let gate_ts = dir.join("gate.ts");
        fs::write(
            &gate_ts,
            r#"type Body = { action: string };
type In =
  | { from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: Body | null }
  | { from: "caller"; msg: { op: "audit" } }
  | { from: "http"; tag: string; status: number; headers: [string, string][]; body: string }
  | { from: "http"; tag: string; error: string };
type State = { hits: number; seenHeaders: string[]; paths: string[] };

export const start: State = { hits: 0, seenHeaders: [], paths: [] };

export function handle(state: State, msg: In) {
  if (msg.from === "caller") {
    return [state, { reply: state }];
  }
  if (msg.from === "listen") {
    state.hits = state.hits + 1;
    state.paths.push(msg.path);
    let i = 0;
    while (i < msg.headers.length) {
      const pair = msg.headers[i];
      if (pair !== undefined) {
        state.seenHeaders.push(`${pair[0]}:${pair[1]}`);
      }
      i = i + 1;
    }
    return [
      state,
      {
        http: {
          origin: "sink",
          method: "POST",
          path: "/audit",
          json: { hits: state.hits, path: msg.path, hdrs: state.seenHeaders },
          tag: "out1",
        },
      },
    ];
  }
  return [
    state,
    {
      reply: {
        status: 200,
        json: { hits: state.hits, seenHeaders: state.seenHeaders, paths: state.paths },
      },
    },
  ];
}
"#,
        )
        .expect("write gate.ts");

        let manifest_path = dir.join("manifest.json");
        fs::write(
            &manifest_path,
            format!(
                r#"{{
  "processes": [
    {{ "name": "gate", "program": {gate_ts:?}, "http": ["sink"] }}
  ],
  "http": [
    {{
      "name": "sink",
      "origin": "http://{stub_addr}",
      "allowPrivate": true,
      "headers": {{
        "X-Sink-Secret": {{ "env": "RT_OUTBOUND_SECRET" }}
      }}
    }}
  ],
  "listen": [
    {{
      "name": "webhook",
      "mode": "http",
      "bind": "127.0.0.1:0",
      "to": "gate",
      "parse": "json",
      "auth": {{
        "type": "hmac-sha256",
        "header": "X-Hub-Signature-256",
        "env": "RT_HMAC_SECRET",
        "prefix": "sha256=",
        "encoding": "hex",
        "stripHeader": true
      }}
    }},
    {{
      "name": "api",
      "mode": "http",
      "bind": "127.0.0.1:0",
      "to": "gate",
      "parse": "json",
      "auth": {{
        "type": "bearer",
        "env": "RT_BEARER_SECRET",
        "stripHeader": true
      }}
    }},
    {{
      "name": "mcp",
      "mode": "mcp",
      "bind": "127.0.0.1:0",
      "path": "/mcp",
      "auth": {{
        "type": "bearer",
        "env": "RT_MCP_SECRET",
        "stripHeader": true
      }}
    }}
  ],
  "boxes": [],
  "limits": {{ "deadline": 5000, "waiting": 32, "snapshotEvery": 1 }}
}}"#
            ),
        )
        .expect("write edge manifest");

        let hmac_secret = "rt_whsec_ultra_secret_9182";
        let bearer_secret = "rt_api_bearer_secret_7364";
        let mcp_secret = "rt_mcp_bearer_secret_5541";
        let outbound_secret = "rt_sink_edge_secret_3319";

        let mut serve_cmd = Command::new(BOX);
        serve_cmd
            .args([
                "serve",
                &format!("--db={}", db_path.display()),
                manifest_path.to_str().expect("utf8"),
            ])
            .env("TTS_BOX_LISTEN_FILE", &listen_file)
            .env("RT_HMAC_SECRET", hmac_secret)
            .env("RT_BEARER_SECRET", bearer_secret)
            .env("RT_MCP_SECRET", mcp_secret)
            .env("RT_OUTBOUND_SECRET", outbound_secret)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        if std::env::var_os("XDG_RUNTIME_DIR").is_none() {
            serve_cmd.env("XDG_RUNTIME_DIR", runtime());
        }
        let serve_guard = KillOnDrop::new(serve_cmd.spawn().expect("spawn tts-box serve"));
        assert!(serve_guard.pid() > 0);

        let wh_addr = wait_listen_addr(&listen_file, "webhook");
        let api_addr = wait_listen_addr(&listen_file, "api");
        let mcp_addr = wait_listen_addr(&listen_file, "mcp");

        // 1. Wrong / missing Bearer & HMAC -> 401 Unauthorized.
        let body = r#"{"action":"deploy"}"#;
        let wrong_mac = hmac_sha256_hex("wrong_key", body);
        let (s_bad_hmac, _) = send_raw_http(
            &wh_addr,
            format!(
                "POST /hook HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={wrong_mac}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert_eq!(s_bad_hmac, 401);

        let (s_bad_bearer, _) = send_raw_http(
            &api_addr,
            format!(
                "POST /act HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer wrong_token\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert_eq!(s_bad_bearer, 401);

        // 2. HTTP/1.1 request smuggling (`Content-Length` + `Transfer-Encoding`, conflicting duplicate `Content-Length`, duplicate `Transfer-Encoding`) -> 400!
        for smuggle_wire in [
            format!(
                "POST /smuggle1 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_secret}\r\nContent-Length: 6\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\nPOST /poison HTTP/1.1\r\nHost: localhost\r\n\r\n"
            ),
            format!(
                "POST /smuggle2 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_secret}\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
            ),
            format!(
                "POST /smuggle3 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nContent-Length: 99\r\n\r\n{body}",
                body.len()
            ),
            format!(
                "POST /smuggle4 HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_secret}\r\nContent-Type: application/json\r\nContent-Length: {}, {}\r\n\r\n{body}",
                body.len(),
                body.len()
            ),
        ] {
            let (st, raw) = send_raw_http(&api_addr, smuggle_wire.as_bytes());
            assert_eq!(
                st, 400,
                "smuggling payload was not rejected with 400: {raw}"
            );
        }

        // 3. DNS-rebinding `Origin` header attacks on `/mcp` -> 403 Forbidden!
        let mcp_init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{},"clientInfo":{"name":"rt","version":"1.0"}}}"#;
        for evil_origin in [
            "http://localhost.evil.com",
            "http://127.0.0.1.evil.com",
            "https://attacker.example",
        ] {
            let (st_orig, raw_orig) = send_raw_http(
                &mcp_addr,
                format!(
                    "POST /mcp HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {mcp_secret}\r\nOrigin: {evil_origin}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{mcp_init}",
                    mcp_init.len()
                )
                .as_bytes(),
            );
            assert_eq!(
                st_orig, 403,
                "DNS-rebinding Origin {evil_origin} was not rejected with 403: {raw_orig}"
            );
        }

        // 4. Valid HMAC + valid Bearer requests -> 200 OK, and verify ZERO secret leakage anywhere!
        let valid_mac = hmac_sha256_hex(hmac_secret, body);
        let (st_wh, resp_wh) = send_raw_http(
            &wh_addr,
            format!(
                "POST /valid-hook HTTP/1.1\r\nHost: localhost\r\nX-Hub-Signature-256: sha256={valid_mac}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert_eq!(st_wh, 200, "{resp_wh}");

        let (st_api, resp_api) = send_raw_http(
            &api_addr,
            format!(
                "POST /valid-api HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {bearer_secret}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .as_bytes(),
        );
        assert_eq!(st_api, 200, "{resp_api}");
        assert!(resp_api.contains(r#""hits":2"#), "{resp_api}");
        assert!(!resp_api.contains("smuggle") && !resp_api.contains("poison"));

        let (exit_code, stdout_bytes, stderr_str) = serve_guard.term_and_collect();
        assert_eq!(exit_code, Some(0), "serve stderr: {stderr_str}");
        assert!(stdout_bytes.is_empty());

        stop_stub.store(true, Ordering::SeqCst);
        let _ = stub_join.join();

        // Check actor envelope echo (`resp_wh` / `resp_api`): zero secrets or stripped auth headers.
        for forbidden in [
            hmac_secret,
            &valid_mac,
            bearer_secret,
            mcp_secret,
            outbound_secret,
            "x-hub-signature-256",
            "authorization:",
        ] {
            assert!(
                !resp_wh
                    .to_ascii_lowercase()
                    .contains(&forbidden.to_ascii_lowercase())
                    && !resp_api
                        .to_ascii_lowercase()
                        .contains(&forbidden.to_ascii_lowercase()),
                "actor envelope leaked {forbidden}: {resp_api}"
            );
        }

        // Check outbound HTTP stub wire: carries `X-Sink-Secret: <outbound_secret>`, zero inbound secrets.
        let outbound_reqs = captured_outbound
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        assert_eq!(outbound_reqs.len(), 2);
        for req_wire in outbound_reqs.iter() {
            assert!(req_wire.contains(&format!("X-Sink-Secret: {outbound_secret}")));
            for forbidden in [hmac_secret, &valid_mac, bearer_secret, mcp_secret] {
                assert!(
                    !req_wire.contains(forbidden),
                    "outbound HTTP request leaked inbound secret {forbidden}: {req_wire}"
                );
            }
        }

        // Check SQLite DB + `-wal` bytes on disk: zero secret leakage!
        let mut db_bytes = fs::read(&db_path).expect("read sqlite db");
        if let Ok(wal_bytes) = fs::read(beside(&db_path, "-wal")) {
            db_bytes.extend_from_slice(&wal_bytes);
        }
        let db_lossy = String::from_utf8_lossy(&db_bytes);
        for secret in [
            hmac_secret,
            &valid_mac,
            bearer_secret,
            mcp_secret,
            outbound_secret,
        ] {
            assert!(
                !db_lossy.contains(secret),
                "SQLite WAL leaked secret {secret}"
            );
        }
    }
}
