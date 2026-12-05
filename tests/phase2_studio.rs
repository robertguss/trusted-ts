use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const TTS_BOX: &str = env!("CARGO_BIN_EXE_tts-box");

const VAULT: &str = r#"
type State = { balance: number; corrupt: boolean };
export const start: State = { balance: 100, corrupt: false };
export function invariant(s: State): boolean { return s.balance >= -1000; }
export function handle(
  state: State,
  msg: { from: "caller"; msg: { delta: number } },
): [State, { reply: { status: number; balance: number } }] {
  const nextBal = state.balance + msg.msg.delta;
  const corrupt = state.corrupt || nextBal < 0;
  const status = corrupt ? 500 : 200;
  return [{ balance: nextBal, corrupt }, { reply: { status, balance: nextBal } }];
}
"#;

fn record_vault(tag: &str) -> (PathBuf, PathBuf) {
    let dir =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("studio-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join("vault.ts"), VAULT).unwrap();
    let manifest = dir.join("manifest.json");
    fs::write(
        &manifest,
        r#"{"processes":[{"name":"vault","program":"vault.ts"}],"boxes":[],"limits":{"snapshotEvery":5}}"#,
    )
    .unwrap();
    let db = dir.join("vault.db");
    let mut host = Command::new(TTS_BOX)
        .arg("host")
        .arg(format!("--db={}", db.display()))
        .arg(&manifest)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut replies = BufReader::new(host.stdout.take().unwrap());
    let stdin = host.stdin.as_mut().unwrap();
    for i in 1..=35 {
        let delta = if i == 27 { -200 } else { 1 };
        writeln!(
            stdin,
            r#"{{"id":{i},"op":"send","to":"vault","msg":{{"delta":{delta}}}}}"#
        )
        .unwrap();
        let mut reply = String::new();
        replies.read_line(&mut reply).unwrap();
        assert!(reply.contains("balance"), "{reply}");
    }
    drop(host.stdin.take());
    assert!(host.wait().unwrap().success());
    (manifest, db)
}

fn http(addr: SocketAddr, method: &str, target: &str, headers: &str, body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let host = if headers.contains("Host:") {
        String::new()
    } else {
        format!("Host: {addr}\r\n")
    };
    let length = if headers.contains("Content-Length:") {
        String::new()
    } else {
        format!("Content-Length: {}\r\n", body.len())
    };
    write!(
        stream,
        "{method} {target} HTTP/1.1\r\n{host}{headers}{length}\r\n{body}"
    )
    .unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    let status = response[9..12].parse().unwrap();
    (status, response)
}

fn wal_bytes(db: &Path) -> (Vec<u8>, Vec<u8>) {
    let log = PathBuf::from(format!("{}-wal", db.display()));
    (fs::read(db).unwrap(), fs::read(log).unwrap_or_default())
}

#[test]
fn studio_replays_forks_and_reproduces_turns_without_changing_the_wal() {
    let (manifest, db) = record_vault("api");
    let before = wal_bytes(&db);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let (served_manifest, served_db) = (manifest.clone(), db.clone());
    std::thread::spawn(move || tts_studio::serve(&listener, &served_manifest, &served_db, false));
    let get = |target: &str| http(addr, "GET", target, "", "");
    let fork = |body: &str| http(addr, "POST", "/api/fork", "", body);

    let (status, page) = get("/");
    assert_eq!(status, 200);
    assert!(
        page.contains("Content-Security-Policy: default-src 'self'"),
        "{page}"
    );
    assert!(page.contains("<title>tts studio</title>"));

    let (_, meta) = get("/api/meta");
    assert!(meta.contains(r#""turns":35"#), "{meta}");
    assert!(
        meta.contains(r#"{"name":"vault","kind":"vault","turns":35,"firstSeq":1,"lastSeq":35}"#)
    );
    assert!(meta.contains(r#""hasInvariant":true"#), "{meta}");

    let (_, turns) = get("/api/turns?process=vault&offset=26&limit=1");
    assert!(
        turns.contains(r#"{"total":35,"offset":26,"turns":[{"seq":27,"#),
        "{turns}"
    );
    let (_, none) = get("/api/turns?process=nobody");
    assert!(
        none.contains(r#"{"total":0,"offset":0,"turns":[]}"#),
        "{none}"
    );

    let (_, state) = get("/api/state?seq=27");
    assert!(
        state.contains(r#""preState":{"balance":126,"corrupt":false}"#),
        "{state}"
    );
    assert!(
        state.contains(r#""postState":{"balance":-74,"corrupt":true}"#),
        "{state}"
    );
    assert!(
        state.contains(
            r#""stateDiff":[{"path":"balance","before":126,"after":-74},{"path":"corrupt","before":false,"after":true}]"#
        ),
        "{state}"
    );

    let (_, kept) = fork(r#"{"seq":27,"msg":{"from":"caller","msg":{"delta":5}}}"#);
    assert!(kept.contains(r#""ok":true,"invariantOk":true"#), "{kept}");
    assert!(
        kept.contains(r#""postState":{"balance":131,"corrupt":false}"#),
        "{kept}"
    );
    assert!(kept.contains(r#""stateDiff":[{"path":"balance","before":126,"after":131}]"#));

    let (_, broken) = fork(r#"{"seq":27,"msg":{"from":"caller","msg":{"delta":-5000}}}"#);
    assert!(
        broken.contains(r#""ok":false,"invariantOk":false"#),
        "{broken}"
    );
    assert!(broken.contains(r#""postState":{"balance":126,"corrupt":false},"stateDiff":[]"#));

    let (_, repro) = get("/api/repro?seq=27");
    assert!(
        repro.contains("export function test_repro_seq_27(): boolean"),
        "{repro}"
    );
    assert!(
        repro.contains("{ balance: 126, corrupt: false }"),
        "{repro}"
    );

    assert_eq!(get("/api/state?seq=999").0, 404);
    assert_eq!(get("/api/state").0, 400);
    assert_eq!(get("/api/repro?seq=999").0, 404);
    assert_eq!(get("/elsewhere").0, 404);
    assert_eq!(http(addr, "POST", "/api/meta", "", "").0, 405);
    assert_eq!(fork("not json").0, 400);
    assert_eq!(fork(r#"{"seq":27}"#).0, 400);
    assert_eq!(
        http(addr, "GET", "/api/meta", "Host: evil.example\r\n", "").0,
        403
    );
    assert_eq!(
        http(
            addr,
            "GET",
            "/api/meta",
            "Origin: http://evil.example\r\n",
            ""
        )
        .0,
        403
    );
    assert_eq!(
        http(addr, "POST", "/api/fork", "Content-Length: 1048577\r\n", "").0,
        413
    );
    assert_eq!(
        http(
            addr,
            "POST",
            "/api/fork",
            "Transfer-Encoding: chunked\r\n",
            ""
        )
        .0,
        400
    );

    assert!(wal_bytes(&db) == before, "the debugger changed the WAL");
}

#[test]
fn metadata_tracks_compaction_and_workflows_have_cursor_pages() {
    let (manifest, db) = record_vault("compaction");
    // Group the rows into one workflow to exercise the indexed cursor.
    let writer = rusqlite::Connection::open(&db).unwrap();
    writer
        .execute("UPDATE wal_turns SET workflow_id=1", [])
        .unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || tts_studio::serve(&listener, &manifest, &db, false));
    let get = |target: &str| http(addr, "GET", target, "", "").1;
    assert!(get("/api/meta").contains(r#""firstSeq":1,"lastSeq":35"#));
    let first = get("/api/workflow?seq=1&limit=2");
    assert!(
        first.contains(r#""hasMore":true"#) && first.contains(r#""seq":2,"#),
        "{first}"
    );
    assert!(!first.contains(r#""seq":3,"#));
    let last = get("/api/workflow?workflow_id=1&limit=2&after_seq=33");
    assert!(
        last.contains(r#""hasMore":false"#) && last.contains(r#""seq":35,"#),
        "{last}"
    );
    assert!(!last.contains(r#""seq":33,"#));
    writer
        .execute("DELETE FROM wal_turns WHERE seq <= 5", [])
        .unwrap();
    let meta = get("/api/meta");
    assert!(
        meta.contains(r#""turns":30,"firstSeq":6,"lastSeq":35"#),
        "{meta}"
    );
}

#[test]
fn tts_box_studio_runs_in_process_and_refuses_a_non_loopback_address() {
    let (manifest, db) = record_vault("cli");

    let refused = Command::new(TTS_BOX)
        .args(["studio", "--listen=0.0.0.0:4319"])
        .args([&manifest, &db])
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(2));
    let message = String::from_utf8_lossy(&refused.stderr);
    assert!(
        message.contains("0.0.0.0:4319 is not a loopback address"),
        "{message}"
    );

    let doctor = Command::new(TTS_BOX)
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    let report = String::from_utf8_lossy(&doctor.stdout);
    assert!(
        report.contains(r#"{"name":"tts_binary","ok":true"#),
        "{report}"
    );
    assert!(!report.contains("tts_studio_binary"), "{report}");

    let mut studio = Command::new(TTS_BOX)
        .args(["studio", "--listen=127.0.0.1:0"])
        .args([&manifest, &db])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut line = String::new();
    BufReader::new(studio.stdout.take().unwrap())
        .read_line(&mut line)
        .unwrap();
    let addr: SocketAddr = line
        .trim()
        .strip_prefix("tts-studio listening on http://")
        .unwrap_or_else(|| panic!("unexpected first line {line:?}"))
        .parse()
        .unwrap();
    let (status, meta) = http(addr, "GET", "/api/meta", "", "");
    studio.kill().unwrap();
    studio.wait().unwrap();
    assert_eq!(status, 200, "{meta}");
    assert!(meta.contains(r#""turns":35"#), "{meta}");
    assert!(
        TcpStream::connect(addr).is_err(),
        "the debugger outlived tts-box"
    );
}
