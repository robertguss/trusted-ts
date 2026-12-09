use std::collections::BTreeSet;
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use rusqlite::Connection;
use tts_wal::{
    KvCondition, KvOperation, KvRequest, KvWrite, PendingKvOp, PendingWalTurn, WalStore,
};

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");
const WAIT: Duration = Duration::from_secs(10);

struct Project {
    path: PathBuf,
}

impl Project {
    fn new(config: &str, programs: &[(&str, &str)]) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "tts-async-wal-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("manifest.json"), config).unwrap();
        for (name, code) in programs {
            fs::write(path.join(name), code).unwrap();
        }
        Self { path }
    }

    fn db(&self) -> PathBuf {
        self.path.join("history.db")
    }

    fn launch(&self, mode: &str) -> Command {
        let mut cmd = Command::new(BOX);
        cmd.args([mode, &format!("--db={}", self.db().display())])
            .arg(self.path.join("manifest.json"))
            .env("TTS_BOX_LISTEN_FILE", self.path.join("listeners.json"))
            .env(
                "TTS_PHASE34_AES_KEY",
                "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
            );
        cmd
    }

    fn verify(&self) {
        let output = Command::new(BOX)
            .args(["wal", "verify", "--json"])
            .arg(self.path.join("manifest.json"))
            .arg(self.db())
            .output()
            .unwrap();
        let report = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && report.contains(r#""ok":true"#),
            "{report} {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(report.contains(r#""chain":"verified""#), "{report}");
    }

    fn connect(&self) -> Connection {
        let db = Connection::open(self.db()).unwrap();
        db.busy_timeout(WAIT).unwrap();
        db
    }

    fn listener(&self) -> SocketAddr {
        wait_for(|| {
            let text = fs::read_to_string(self.path.join("listeners.json")).ok()?;
            text.trim()
                .strip_prefix(r#"{"edge":""#)?
                .strip_suffix(r#""}"#)?
                .parse()
                .ok()
        })
    }
}

impl Drop for Project {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct Host {
    child: Child,
    input: ChildStdin,
    rx: Receiver<String>,
}

impl Host {
    fn start(p: &Project, mode: &str) -> Self {
        let mut child = p
            .launch(mode)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let input = child.stdin.take().unwrap();
        let output = child.stdout.take().unwrap();
        let (tx, rx) = mpsc::channel();
        thread::spawn(move || {
            for line in BufReader::new(output).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Self { child, input, rx }
    }

    fn send(&mut self, id: u64, to: &str, msg: &str) {
        writeln!(
            self.input,
            r#"{{"id":{id},"op":"send","to":"{to}","msg":{msg}}}"#
        )
        .unwrap();
    }

    fn answer(&self) -> String {
        self.rx.recv_timeout(WAIT).unwrap()
    }

    fn crash(&mut self) {
        self.child.kill().unwrap();
        assert_eq!(self.child.wait().unwrap().signal(), Some(libc::SIGKILL));
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn wait_for<T>(mut pending: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Some(done) = pending() {
            return done;
        }
        assert!(Instant::now() < deadline, "condition did not become true");
        thread::sleep(Duration::from_millis(5));
    }
}

fn scalar(db: &Connection, sql: &str) -> i64 {
    db.query_row(sql, [], |r| r.get(0)).unwrap()
}

const COUNTER: &str = r#"
type In = {from: "caller"; msg: number} | {from: "peer"; peer: string; msg: number};
export const start = 0;
export function handle(s: number, x: In) {
  return [s + x.msg, {reply: s + x.msg}];
}
"#;

#[test]
fn commit_ack_fences_reply_while_sqlite_is_write_locked() {
    let p = Project::new(
        r#"{"processes":[{"name":"counter","program":"counter.ts"}]}"#,
        &[("counter.ts", COUNTER)],
    );
    let mut host = Host::start(&p, "host");
    host.send(1, "counter", "0");
    assert_eq!(host.answer(), r#"{"id":1,"reply":0}"#);
    let db = p.connect();
    wait_for(|| (scalar(&db, "SELECT count(*) FROM wal_turns") == 1).then_some(()));
    db.execute_batch("BEGIN IMMEDIATE").unwrap();
    host.send(2, "counter", "1");
    host.send(3, "absent", "0");
    let refused = host.answer();
    assert!(refused.starts_with(r#"{"id":3,"error":"#), "{refused}");
    assert_eq!(
        host.rx.recv_timeout(Duration::from_millis(120)),
        Err(mpsc::RecvTimeoutError::Timeout)
    );
    assert_eq!(scalar(&db, "SELECT count(*) FROM wal_turns"), 1);
    db.execute_batch("COMMIT").unwrap();
    assert_eq!(host.answer(), r#"{"id":2,"reply":1}"#);
    host.crash();
    assert_eq!(scalar(&db, "SELECT count(*) FROM wal_turns"), 2);
    p.verify();
}

const HTTP_KV: &str = r#"
type In = {from: "listen"; listener: string; method: string; path: string; headers: [string, string][]; body: string};
type Req =
  | {store: "cache"; op: "putIfAbsent"; key: string; value: string; ttlMs: number}
  | {store: "cache"; op: "cas"; key: string; value: string; expected: string};
type Ans = {ok: {inserted: boolean; current: string} | {swapped: boolean; current: string | null}} | {error: string};
interface Caps { kv(req: Req): Promise<Ans>; timer(ms: number): Promise<{ok: true} | {error: string}> }
export const start = 0;
export async function handle(s: number, x: In, caps: Caps) {
  const added = await caps.kv({store: "cache", op: "putIfAbsent", key: x.path, value: "new", ttlMs: 60000});
  if ("error" in added) return [s, {reply: {status: 500, body: "insert"}}];
  await caps.timer(2);
  const swapped = await caps.kv({store: "cache", op: "cas", key: x.path, expected: "new", value: "done"});
  if ("error" in swapped) return [s, {reply: {status: 500, body: "cas"}}];
  return [s + 1, {reply: {status: 200, body: "ok"}}];
}
"#;

fn request(addr: SocketAddr, path: &str) -> std::io::Result<String> {
    let mut client = TcpStream::connect_timeout(&addr, WAIT)?;
    client.set_read_timeout(Some(WAIT))?;
    client.set_write_timeout(Some(WAIT))?;
    write!(
        client,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
    )?;
    let mut text = String::new();
    client.read_to_string(&mut text)?;
    Ok(text)
}

fn get(addr: SocketAddr, id: usize) -> std::io::Result<bool> {
    let text = request(addr, &format!("/{id}"))?;
    Ok(text.starts_with("HTTP/1.1 200 ") && text.ends_with("\r\n\r\nok"))
}

#[test]
fn concurrent_http_kv_timer_recovery_keeps_every_acknowledged_mutation() {
    let p = Project::new(
        r#"{
        "processes":[{"name":"api","program":"api.ts","kv":["cache"],"timer":true}],
        "kv":[{"name":"cache","maxKeys":1024}],
        "listen":[{"name":"edge","bind":"127.0.0.1:0","mode":"http","to":"api"}],
        "limits":{"waiting":128,"snapshotEvery":50,"compactEvery":100}
    }"#,
        &[("api.ts", HTTP_KV)],
    );
    drop(WalStore::open(&p.db()).unwrap());
    let audit = p.connect();
    audit
        .execute_batch(
            "CREATE TABLE mutations (key TEXT, value TEXT, n INTEGER, PRIMARY KEY (key, value));
         CREATE TRIGGER track_kv_insert AFTER INSERT ON wal_kv BEGIN
           INSERT INTO mutations VALUES (new.k, new.v, 1)
           ON CONFLICT (key, value) DO UPDATE SET n = n + 1;
         END;",
        )
        .unwrap();
    let mut acked = BTreeSet::new();
    for epoch in 0..3 {
        let _ = fs::remove_file(p.path.join("listeners.json"));
        let mut host = Host::start(&p, "serve");
        let addr = p.listener();
        let (tx, rx) = mpsc::channel();
        let wave = thread::scope(|scope| {
            for worker in 0..12 {
                let tx = tx.clone();
                scope.spawn(move || {
                    for n in 0..12 {
                        let id = epoch * 144 + worker * 12 + n;
                        if !matches!(get(addr, id), Ok(true)) {
                            break;
                        }
                        if tx.send(id).is_err() {
                            break;
                        }
                    }
                });
            }
            for _ in 0..21 {
                assert!(acked.insert(rx.recv_timeout(WAIT).unwrap()));
            }
            host.crash();
            rx
        });
        acked.extend(wave.try_iter());
        p.verify();
    }
    let _ = fs::remove_file(p.path.join("listeners.json"));
    let host = Host::start(&p, "serve");
    let _ = p.listener();
    let db = p.connect();
    for id in acked {
        let found: String = db
            .query_row(
                "SELECT v FROM wal_kv WHERE store='cache' AND k=?1",
                [format!("/{id}")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(found, "done");
        let changes: i64 = audit
            .query_row(
                "SELECT count(*) FROM mutations WHERE key = ?1 AND n = 1",
                [format!("/{id}")],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(changes, 2);
    }
    assert_eq!(
        scalar(
            &db,
            "SELECT count(*) FROM wal_kv WHERE v NOT IN ('new','done')"
        ),
        0
    );
    assert_eq!(
        scalar(&audit, "SELECT count(*) FROM mutations WHERE n != 1"),
        0
    );
    drop(host);
    p.verify();
}

const TIMER: &str = r#"
interface Caps {
  peer(to: "other", msg: number): Promise<{ok: number} | {error: string}>;
  timer(ms: number): Promise<{ok: true} | {error: string}>;
}
type In = {from: "caller"; msg: boolean};
export const start = 0;
export function invariant(s: number): boolean { return s >= 0; }
export async function handle(s: number, x: In, caps: Caps) {
  if (!x.msg) return [s, {reply: s}];
  await caps.peer("other", 1);
  for (let n = 0; n < 12; n++) await caps.timer(0);
  await caps.timer(3600000);
  return [s + 1, {reply: s + 1}];
}
"#;

fn timer_project() -> Project {
    Project::new(
        r#"{
        "processes":[{"name":"timer","program":"timer.ts","timer":true,"peers":["other"]},
                     {"name":"other","program":"other.ts"}],
        "limits":{"waiting":64,"snapshotEvery":1000,"compactEvery":10}
    }"#,
        &[("timer.ts", TIMER), ("other.ts", COUNTER)],
    )
}

fn checkpoint_timer(p: &Project, host: &mut Host, iterations: u64) -> Connection {
    host.send(1, "timer", "false");
    assert!(host.answer().contains(r#""reply":0"#));
    host.send(2, "timer", "true");
    let db = p.connect();
    wait_for(|| {
        (scalar(&db, r#"SELECT count(*) FROM wal_turns
        WHERE process='timer' AND effect_kind='timer' AND json_extract(effect_json,'$.afterMs')=3600000"#) > 0
        || scalar(&db, "SELECT count(*) FROM wal_timers") > 0).then_some(())
    });
    let mut latencies = Vec::with_capacity(iterations as usize);
    for id in 3..3 + iterations {
        let start = Instant::now();
        host.send(id, "other", "1");
        let reply = host.answer();
        assert!(reply.contains(&format!(r#""id":{id},"reply":"#)), "{reply}");
        latencies.push(start.elapsed());
    }
    latencies.sort_unstable();
    let p95 = latencies[latencies.len() * 95 / 100];
    assert!(
        p95 < Duration::from_millis(225),
        "timer compaction stalled sibling turns: p95={p95:?}"
    );
    wait_for(|| {
        (scalar(&db, "SELECT count(*) FROM wal_timers WHERE fire_at_ms > 0") == 1).then_some(())
    });
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM wal_turns WHERE process='timer'"),
        0
    );
    assert!(scalar(&db, "SELECT count(*) FROM wal_turns WHERE process='other'") <= 12);
    db
}

#[test]
fn timer_checkpoint_unpins_peer_truncates_and_restores_deadline() {
    let p = timer_project();
    let mut host = Host::start(&p, "host");
    let started_at = tts_wal::kv_now_ms();
    let db = checkpoint_timer(&p, &mut host, 2_000);
    let deadline = scalar(&db, "SELECT fire_at_ms FROM wal_timers");
    assert!((started_at + 3_599_999..=tts_wal::kv_now_ms() + 3_600_000).contains(&deadline));
    let wal = p.path.join("history.db-wal");
    for id in 2_003..2_013 {
        host.send(id, "other", "0");
        host.answer();
        if fs::metadata(&wal).is_ok_and(|m| m.len() == 0) {
            break;
        }
    }
    assert_eq!(fs::metadata(&wal).unwrap().len(), 0);
    host.crash();
    p.verify();
    db.execute(
        "UPDATE wal_timers SET fire_at_ms = ?1",
        [tts_wal::kv_now_ms() - 1],
    )
    .unwrap();
    let mut restarted = Host::start(&p, "host");
    wait_for(|| (scalar(&db, "SELECT count(*) FROM wal_timers") == 0).then_some(()));
    restarted.send(1, "timer", "false");
    assert_eq!(restarted.answer(), r#"{"id":1,"reply":1}"#);
    p.verify();
}

#[test]
fn migrate_refuses_checkpoint_with_suspended_workflow() {
    let p = timer_project();
    let mut host = Host::start(&p, "host");
    let _ = checkpoint_timer(&p, &mut host, 30);
    host.crash();
    fs::write(
        p.path.join("timer.ts"),
        r#"
type PrevState = number;
interface State { n: number }
export function migrate(old: PrevState): State { return {n: old}; }
export const start: State = {n: 0};
export function handle(s: State, x: {from: "caller"; msg: boolean}) {
  return [s, {reply: s.n}];
}
"#,
    )
    .unwrap();
    let refused = p.launch("host").stdin(Stdio::null()).output().unwrap();
    let diagnostic = String::from_utf8_lossy(&refused.stderr);
    assert_eq!(refused.status.code(), Some(2), "{diagnostic}");
    assert!(
        diagnostic.contains("cannot migrate timer") && diagnostic.contains("suspended workflows"),
        "{diagnostic}"
    );
}

fn put(index: u64) -> (PendingWalTurn, Option<PendingKvOp>) {
    let key = format!("key{index:05}");
    let ttl_ms = index.is_multiple_of(4).then_some(120_000);
    (
        PendingWalTurn {
            workflow_id: 1,
            process: "kv".into(),
            kind: "kv".into(),
            cap: None,
            envelope_json: r#"{"from":"caller","msg":"seed"}"#.into(),
            effect_kind: "reply".into(),
            effect_json: r#""seed""#.into(),
        },
        Some(PendingKvOp::Request(KvRequest {
            store: "plain".into(),
            tag: "0".into(),
            op: KvOperation::Write(KvWrite {
                key,
                value: "abc".into(),
                condition: KvCondition::Always,
                ttl_ms,
                max_keys: 20_000,
                max_total_bytes: 220_000,
            }),
        })),
    )
}

const KV: &str = r#"
type Req =
  | {store: "plain" | "sealed"; op: "delete"; key: string}
  | {store: "plain" | "sealed"; op: "putIfAbsent" | "put"; key: string; value: string; ttlMs?: number}
  | {store: "plain" | "sealed"; op: "cas"; key: string; value: string; expected: string | null};
type Ok = {existed: boolean} | {inserted: boolean; current: string} | {swapped: boolean; current: string | null};
interface Caps { kv(req: Req): Promise<{ok: Ok} | {error: string}> }
export const start = 0;
export async function handle(s: number, x: {from: "caller"; msg: Req}, caps: Caps) {
  const result = await caps.kv(x.msg);
  return [s, {reply: result}];
}
"#;

fn exact_bytes(db: &Connection) -> u64 {
    scalar(db, "SELECT COALESCE(SUM(length(CAST(k AS BLOB)) + COALESCE(value_bytes, length(CAST(v AS BLOB)))), 0)
        FROM wal_kv WHERE expires_at_ms IS NULL OR expires_at_ms > CAST(unixepoch('subsec') * 1000 AS INTEGER)") as u64
}

fn quota_request(host: &mut Host, id: u64, req: &str, expected: &str) {
    host.send(id, "kv", req);
    let reply = host.answer();
    assert!(reply.contains(expected), "{reply} lacks {expected}");
}

#[test]
fn kv_counters_match_sql_with_twenty_thousand_rows_and_encryption() {
    let p = Project::new(
        r#"{
        "processes":[{"name":"kv","program":"kv.ts","kv":["plain","sealed"]}],
        "listen":[{"name":"edge","bind":"127.0.0.1:0","mode":"admin"}],
        "kv":[{"name":"plain","maxKeys":20000,"maxTotalBytes":220000},
              {"name":"sealed","encrypted":true,"keyEnv":"TTS_PHASE34_AES_KEY","maxKeys":2,"maxTotalBytes":16}]
    }"#,
        &[("kv.ts", KV)],
    );
    let mut wal = WalStore::open(&p.db()).unwrap();
    for batch in 0..20 {
        let items = (batch * 1000..(batch + 1) * 1000)
            .map(put)
            .collect::<Vec<_>>();
        wal.commit_batch(&items).unwrap();
    }
    let db = p.connect();
    assert_eq!(wal.kv_total_bytes_cached(), exact_bytes(&db));
    assert_eq!(scalar(&db, "SELECT count(*) FROM wal_kv"), 20_000);
    drop(wal);
    db.execute(
        "UPDATE wal_kv SET expires_at_ms = 1 WHERE expires_at_ms IS NOT NULL",
        [],
    )
    .unwrap();
    db.execute("DELETE FROM wal_turns", []).unwrap();
    db.execute("DELETE FROM wal_meta", []).unwrap();
    let mut host = Host::start(&p, "host");
    quota_request(
        &mut host,
        1,
        r#"{"store":"sealed","op":"putIfAbsent","key":"é","value":"p"}"#,
        r#""inserted":true"#,
    );
    quota_request(
        &mut host,
        2,
        r#"{"store":"sealed","op":"cas","key":"é","expected":"p","value":"new"}"#,
        r#""swapped":true"#,
    );
    quota_request(
        &mut host,
        3,
        r#"{"store":"sealed","op":"put","key":"b","value":"1234567890123456"}"#,
        r#""error":"quota_exceeded""#,
    );
    assert_eq!(
        scalar(&db, "SELECT count(*) FROM wal_kv WHERE store='plain'"),
        15_000
    );
    assert_eq!(
        scalar(
            &db,
            "SELECT count(*) FROM wal_kv WHERE store='sealed' AND v!='new' AND value_bytes=3"
        ),
        1
    );
    quota_request(
        &mut host,
        4,
        r#"{"store":"plain","op":"putIfAbsent","key":"key00000","value":"zz"}"#,
        r#""inserted":true"#,
    );
    quota_request(
        &mut host,
        5,
        r#"{"store":"plain","op":"delete","key":"key00001"}"#,
        r#""existed":true"#,
    );
    quota_request(
        &mut host,
        6,
        r#"{"store":"sealed","op":"put","key":"tiny","value":"y","ttlMs":500}"#,
        r#""existed":false"#,
    );
    quota_request(
        &mut host,
        7,
        r#"{"store":"sealed","op":"put","key":"c","value":"z"}"#,
        r#""error":"quota_exceeded""#,
    );
    wait_for(|| {
        (scalar(&db, "SELECT count(*) FROM wal_kv WHERE store='sealed' AND expires_at_ms <= CAST(unixepoch('subsec') * 1000 AS INTEGER)") == 1).then_some(())
    });
    let metrics = request(p.listener(), "/metrics").unwrap();
    assert!(
        metrics
            .lines()
            .any(|line| line == format!("tts_box_kv_bytes {}", exact_bytes(&db))),
        "{metrics}"
    );
    host.crash();
    let wal = WalStore::open(&p.db()).unwrap();
    assert_eq!(wal.kv_total_bytes_cached(), exact_bytes(&db));
    let plan: String = db
        .query_row(
            "EXPLAIN QUERY PLAN DELETE FROM wal_kv WHERE expires_at_ms <= 1 RETURNING store",
            [],
            |r| r.get(3),
        )
        .unwrap();
    assert!(plan.contains("idx_wal_kv_expiry"), "{plan}");
    let lookup: String = db.query_row(
        "EXPLAIN QUERY PLAN SELECT value_bytes FROM wal_kv WHERE store='plain' AND k='key00000'",
        [], |r| r.get(3),
    ).unwrap();
    assert!(lookup.contains("store=? AND k=?"), "{lookup}");
    let source = include_str!("../crates/tts-wal/src/group.rs");
    assert!(!source.contains("SUM(LENGTH("));
}
