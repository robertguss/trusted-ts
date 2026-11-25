//! Integration tests for `v0.12.0` PR 12.1 (`feat/slice-12-prove-fast-stdlib-v11`):
//! Engine Contract v11 stdlib builtins (`Object.fromEntries`, `at`, `flat`, `toReversed`,
//! `charAt`, `substring`), persistent `Z3Session` `(push)`/`(pop)` + respawn, content-addressed
//! `VERIFIED` proof cache (`--cache`, `TTS_PROVE_CACHE`), and `tts prove --json`.

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};

use tts::compiler::compile;
use tts::sim::manifest_spec::{JsonVal, parse_json};
use tts_kernel::names::Names;
use tts_prove::smt::{CheckResult, SmtVal, find_z3};
use tts_prove::z3_session::Z3Session;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("tts-s12-test-{tag}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        fs::create_dir_all(&path).expect("create temp dir");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn tts_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_tts"))
}

fn compile_err(src: &str) -> String {
    let mut names = Names::default();
    compile(src, &mut names)
        .err()
        .unwrap_or_else(|| panic!("expected compile refusal on:\n{src}"))
        .message
}

fn wrap_handler(body: &str) -> String {
    format!(
        "export const start = 0;\nexport function handle(state: number, msg: number[]) {{\n  {body}\n  return [state, 0];\n}}\n"
    )
}

fn run_actor_lines(args: &[&str], lines: &[&str]) -> Vec<String> {
    let mut child = Command::new(tts_bin())
        .arg("run")
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn tts run");
    let mut stdin = child.stdin.take().expect("stdin");
    let stdout = child.stdout.take().expect("stdout");
    let mut reader = BufReader::new(stdout);
    let mut replies = Vec::with_capacity(lines.len());
    for line in lines {
        writeln!(stdin, "{line}").expect("write line");
        stdin.flush().expect("flush line");
        let mut out = String::new();
        reader.read_line(&mut out).expect("read reply");
        replies.push(out.trim().to_string());
    }
    drop(stdin);
    let _ = child.wait();
    replies
}

fn run_prove_cmd(args: &[&str], env_cache: Option<&Path>) -> (i32, String, String) {
    let mut cmd = Command::new(tts_bin());
    cmd.arg("prove").args(args);
    if let Some(dir) = env_cache {
        cmd.env("TTS_PROVE_CACHE", dir);
    } else {
        cmd.env_remove("TTS_PROVE_CACHE");
    }
    let out = cmd.output().expect("spawn tts prove");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn slice12_stdlib_compile_refusals_are_enforced() {
    let cases = [
        ("const x = { fromEntries: 1 };", "fromEntries"),
        (
            "const y = { a: 1 }; const z = \"fromEntries\" in y;",
            "fromEntries",
        ),
        (
            "const y = msg.fromEntries([]);",
            "only a declared function or built-in method",
        ),
        (
            "const Object = { a: 1 }; const y = Object.fromEntries([]);",
            "only a declared function or built-in method",
        ),
        ("const f = msg.at;", "at"),
        ("const f = msg.flat;", "flat"),
        ("const f = msg.toReversed;", "toReversed"),
        ("const f = \"abc\".charAt;", "charAt"),
        ("const f = \"abc\".substring;", "substring"),
        ("const y = msg.at?.(0);", "optional call"),
        ("const y = msg.flat?.();", "optional call"),
        ("const y = msg.toReversed?.();", "optional call"),
        ("const y = \"abc\".charAt?.(0);", "optional call"),
        ("const y = \"abc\".substring?.(0);", "optional call"),
        ("const y = Object.fromEntries();", "Object.fromEntries"),
        ("const y = Object.fromEntries([], 1);", "Object.fromEntries"),
        ("const y = msg.at();", "at"),
        ("const y = msg.at(0, 1);", "at"),
        ("const y = msg.flat(1, 2);", "flat"),
        ("const y = msg.toReversed(1);", "toReversed"),
        ("const y = \"abc\".charAt();", "charAt"),
        ("const y = \"abc\".charAt(0, 1);", "charAt"),
        ("const y = \"abc\".substring();", "substring"),
        ("const y = \"abc\".substring(0, 1, 2);", "substring"),
    ];
    for (body, needle) in cases {
        let err = compile_err(&wrap_handler(body));
        assert!(
            err.contains(needle),
            "expected refusal containing {needle:?} for `{body}`, got: {err}"
        );
    }
    let prop_read = "export const start = 0;\nexport function handle(s: number, m: { fromEntries: number }) { return [s, m.fromEntries]; }\n";
    assert!(compile_err(prop_read).contains("fromEntries"));
}

#[test]
fn slice12_stdlib_runtime_faults_and_bounds_match_v11_contract() {
    let tmp = TempDir::new("runtime");
    let actor = tmp.0.join("rt.ts");
    fs::write(
        &actor,
        r#"export interface Msg {
  readonly op: string;
  readonly raw: string;
  readonly arg: string;
}
export const start = 0;
export function handle(state: number, msg: Msg): [number, string] {
  const recv = msg.raw === "__UNDEF__" ? undefined : JSON.parse(msg.raw);
  const arg = msg.arg === "__UNDEF__" ? undefined : JSON.parse(msg.arg);
  switch (msg.op) {
    case "fe_raw":
      return [state + 1, JSON.stringify(Object.fromEntries(recv)) ?? ""];
    case "fe_probe": {
      const built = Object.fromEntries(recv);
      const probe = {};
      return [state + 1, JSON.stringify({
        hasOnly: "only" in built,
        onlyIsUndef: built.only === undefined,
        keyList: Object.keys(built),
        zeta: built.zeta ?? null,
        protoClean: !("polluted" in probe),
      }) ?? ""];
    }
    case "at":
      return [state + 1, JSON.stringify(recv.at(arg)) ?? ""];
    case "flat":
      return [state + 1, JSON.stringify(recv.flat(arg)) ?? ""];
    case "flat_cycle": {
      const cyc = JSON.parse("[1]");
      cyc.push(cyc);
      return [state + 1, JSON.stringify(cyc.flat(1 / 0)) ?? ""];
    }
    case "rev":
      return [state + 1, JSON.stringify(recv.toReversed()) ?? ""];
    case "charAt":
      return [state + 1, JSON.stringify(recv.charAt(arg)) ?? ""];
    case "substr":
      return [state + 1, JSON.stringify(recv.substring(0, arg)) ?? ""];
    case "oom_flat": {
      let row: number[] = [1, 2, 3, 4, 5, 6, 7, 8];
      for (let i = 0; i < 8; i = i + 1) {
        row = row.concat(row);
      }
      return [state + 1, JSON.stringify([row, row, row, row].flat()) ?? ""];
    }
    default:
      return [state, ""];
  }
}
"#,
    )
    .expect("write rt.ts");

    let p = actor.to_str().expect("utf8 path");
    let replies = run_actor_lines(
        &[p],
        &[
            r#"{"id":1,"op":"spawn","kind":"rt","name":"a"}"#,
            r#"{"id":2,"op":"send","to":"a","msg":{"op":"fe_probe","raw":"[[\"only\"],[\"zeta\",42],[\"__proto__\",{\"polluted\":true}],[\"constructor\",\"own\"]]","arg":"0"}}"#,
            r#"{"id":3,"op":"send","to":"a","msg":{"op":"fe_raw","raw":"null","arg":"0"}}"#,
            r#"{"id":4,"op":"spawn","kind":"rt","name":"a2"}"#,
            r#"{"id":5,"op":"send","to":"a2","msg":{"op":"fe_raw","raw":"__UNDEF__","arg":"0"}}"#,
            r#"{"id":6,"op":"spawn","kind":"rt","name":"b"}"#,
            r#"{"id":7,"op":"send","to":"b","msg":{"op":"fe_raw","raw":"123","arg":"0"}}"#,
            r#"{"id":8,"op":"spawn","kind":"rt","name":"c"}"#,
            r#"{"id":9,"op":"send","to":"c","msg":{"op":"fe_raw","raw":"[[]]","arg":"0"}}"#,
            r#"{"id":10,"op":"spawn","kind":"rt","name":"d"}"#,
            r#"{"id":11,"op":"send","to":"d","msg":{"op":"fe_raw","raw":"[[1,\"v\"]]","arg":"0"}}"#,
            r#"{"id":12,"op":"spawn","kind":"rt","name":"e"}"#,
            r#"{"id":13,"op":"send","to":"e","msg":{"op":"at","raw":"123","arg":"0"}}"#,
            r#"{"id":14,"op":"spawn","kind":"rt","name":"f"}"#,
            r#"{"id":15,"op":"send","to":"f","msg":{"op":"at","raw":"[1]","arg":"\"0\""}}"#,
            r#"{"id":16,"op":"spawn","kind":"rt","name":"g"}"#,
            r#"{"id":17,"op":"send","to":"g","msg":{"op":"flat","raw":"[1]","arg":"\"1\""}}"#,
            r#"{"id":18,"op":"spawn","kind":"rt","name":"h"}"#,
            r#"{"id":19,"op":"send","to":"h","msg":{"op":"flat_cycle","raw":"0","arg":"0"}}"#,
            r#"{"id":20,"op":"spawn","kind":"rt","name":"i"}"#,
            r#"{"id":21,"op":"send","to":"i","msg":{"op":"rev","raw":"123","arg":"0"}}"#,
            r#"{"id":22,"op":"spawn","kind":"rt","name":"j"}"#,
            r#"{"id":23,"op":"send","to":"j","msg":{"op":"charAt","raw":"\"ab\"","arg":"\"0\""}}"#,
            r#"{"id":24,"op":"spawn","kind":"rt","name":"k"}"#,
            r#"{"id":25,"op":"send","to":"k","msg":{"op":"substr","raw":"\"ab\"","arg":"\"1\""}}"#,
            r#"{"id":26,"op":"spawn","kind":"rt","name":"u1"}"#,
            r#"{"id":27,"op":"send","to":"u1","msg":{"op":"at","raw":"[77,88]","arg":"__UNDEF__"}}"#,
            r#"{"id":28,"op":"send","to":"u1","msg":{"op":"charAt","raw":"\"xyz\"","arg":"__UNDEF__"}}"#,
        ],
    );
    assert!(
        replies[1].contains(r#"\"hasOnly\":true"#),
        "got {}",
        replies[1]
    );
    assert!(
        replies[1].contains(r#"\"onlyIsUndef\":true"#),
        "got {}",
        replies[1]
    );
    assert!(replies[1].contains(r#"\"zeta\":42"#), "got {}", replies[1]);
    assert!(
        replies[1].contains(r#"\"protoClean\":true"#),
        "got {}",
        replies[1]
    );
    assert!(
        replies[2].contains(r#""reason":"error""#),
        "got {}",
        replies[2]
    );
    assert!(
        replies[4].contains(r#""reason":"error""#),
        "got {}",
        replies[4]
    );
    assert!(
        replies[6].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[6]
    );
    assert!(
        replies[8].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[8]
    );
    assert!(
        replies[10].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[10]
    );
    assert!(
        replies[12].contains(r#""reason":"error""#),
        "got {}",
        replies[12]
    );
    assert!(
        replies[14].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[14]
    );
    assert!(
        replies[16].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[16]
    );
    assert!(
        replies[18].contains(r#""reason":"stack""#),
        "got {}",
        replies[18]
    );
    assert!(
        replies[20].contains(r#""reason":"error""#),
        "got {}",
        replies[20]
    );
    assert!(
        replies[22].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[22]
    );
    assert!(
        replies[24].contains(r#""reason":"unsupported""#),
        "got {}",
        replies[24]
    );
    assert!(
        replies[26].contains(r#""reply":"77""#),
        "got {}",
        replies[26]
    );
    assert!(
        replies[27].contains(r#""reply":"\"x\"""#),
        "got {}",
        replies[27]
    );

    let depth_replies = run_actor_lines(
        &["--depth=4", p],
        &[
            r#"{"id":1,"op":"spawn","kind":"rt","name":"d1"}"#,
            r#"{"id":2,"op":"send","to":"d1","msg":{"op":"flat","raw":"[[[[[[1]]]]]]","arg":"10"}}"#,
        ],
    );
    assert!(
        depth_replies[1].contains(r#""reason":"stack""#),
        "got {}",
        depth_replies[1]
    );

    let oom_replies = run_actor_lines(
        &["--alloc=8192", p],
        &[
            r#"{"id":1,"op":"spawn","kind":"rt","name":"m1"}"#,
            r#"{"id":2,"op":"send","to":"m1","msg":{"op":"oom_flat","raw":"0","arg":"0"}}"#,
        ],
    );
    assert!(
        oom_replies[1].contains(r#""reason":"memory""#),
        "got {}",
        oom_replies[1]
    );
}

#[test]
fn z3_session_reuses_warm_child_and_respawns_after_sigkill() {
    let (z3_bin, _) = find_z3().expect("find z3");
    let mut sess = Z3Session::new(z3_bin);
    assert_eq!(sess.child_pid(), None);

    let r1 = sess
        .query(
            5000,
            "(declare-const x Int)\n(assert (and (> x 10) (< x 5)))",
            &[],
        )
        .expect("query 1");
    assert!(matches!(r1, CheckResult::Unsat));
    let pid1 = sess.child_pid().expect("warm z3 pid");

    let r2 = sess
        .query(
            5000,
            "(declare-const y Int)\n(assert (= y 42))",
            &["y".to_string()],
        )
        .expect("query 2");
    match r2 {
        CheckResult::Sat(m) => assert!(matches!(m.get("y"), Some(SmtVal::Int(42)))),
        _ => panic!("expected Sat(y=42)"),
    }
    assert_eq!(sess.child_pid(), Some(pid1));
    assert_eq!(sess.respawn_count(), 0);

    let batch = sess
        .batch_statuses(
            5000,
            "(declare-const z Int)\n(assert (= z 7))",
            &["(= z 7)".to_string(), "(= z 8)".to_string()],
        )
        .expect("batch");
    assert_eq!(batch, vec!["sat".to_string(), "unsat".to_string()]);
    assert_eq!(sess.child_pid(), Some(pid1));

    let kill_status = Command::new("kill")
        .args(["-9", &pid1.to_string()])
        .status()
        .expect("kill -9 warm z3");
    assert!(kill_status.success());
    std::thread::sleep(std::time::Duration::from_millis(40));

    let r3 = sess
        .query(
            5000,
            "(declare-const w Int)\n(assert (= w 99))",
            &["w".to_string()],
        )
        .expect("query 3 after sigkill");
    match r3 {
        CheckResult::Sat(m) => assert!(matches!(m.get("w"), Some(SmtVal::Int(99)))),
        _ => panic!("expected Sat(w=99) after respawn"),
    }
    assert!(sess.respawn_count() >= 1);
    let pid2 = sess.child_pid().expect("respawned z3 pid");
    assert_ne!(pid1, pid2);
}

#[test]
fn slice12_stdlib_prove_and_taint_propagation() {
    let tmp = TempDir::new("prove-stdlib");
    let verified = tmp.0.join("verified_s12.ts");
    fs::write(
        &verified,
        r#"export interface State { readonly count: number; readonly tag: string; }
export interface Msg { readonly pairs: [string, string][]; readonly nums: number[]; readonly text: string; }
export const start: State = { count: 0, tag: "init" };
export function invariant(s: State): boolean { return s.count >= 0; }
export function handle(state: State, msg: Msg): [State, string] {
  const obj = Object.fromEntries(msg.pairs);
  const rev = msg.nums.toReversed();
  const fl = [[1, 2], rev].flat();
  const pick = fl.at(0) ?? 0;
  const ch = msg.text.charAt(0);
  const sub = msg.text.substring(0, 2);
  const keyList = Object.keys(obj);
  const delta = pick >= 0 ? 1 : 1;
  return [{ count: state.count + delta, tag: ch + sub + keyList.length }, sub];
}
"#,
    )
    .expect("write verified_s12.ts");

    let (code, out, err) = run_prove_cmd(&["--json", verified.to_str().unwrap()], None);
    assert_eq!(code, 0, "stderr: {err}\nstdout: {out}");
    let root = parse_json(out.trim()).expect("valid json");
    assert!(out.trim().contains(r#""ok":true"#), "got {out}");
    let actors = root.get("actors").and_then(JsonVal::as_arr).unwrap();
    assert_eq!(
        actors[0].get("status").and_then(JsonVal::as_str),
        Some("VERIFIED")
    );

    let leak_exprs = [
        r#"JSON.stringify(Object.fromEntries([["k", msg.secret]])) ?? """#,
        r#"[msg.secret].at(0) ?? """#,
        r#"JSON.stringify([[msg.secret]].flat()) ?? """#,
        r#"JSON.stringify([msg.secret].toReversed()) ?? """#,
        r#"msg.secret.charAt(0)"#,
        r#"msg.secret.substring(0, 1)"#,
    ];
    for (idx, expr) in leak_exprs.iter().enumerate() {
        let leak_ts = tmp.0.join(format!("leak_{idx}.ts"));
        fs::write(
            &leak_ts,
            format!(
                "export type Secret = string & {{ readonly __label?: \"pii\" }};\n\
                 export interface Msg {{ readonly secret: Secret; }}\n\
                 export const start = 0;\n\
                 export function handle(s: number, msg: Msg): [number, string] {{\n\
                   return [s + 1, {expr}];\n\
                 }}\n"
            ),
        )
        .unwrap();
        let (lcode, lout, lerr) = run_prove_cmd(&["--json", leak_ts.to_str().unwrap()], None);
        assert_eq!(
            lcode, 1,
            "expected taint refusal for {expr}: {lout} / {lerr}"
        );
        assert!(
            lout.contains(r#""status":"TAINT_REFUSED""#),
            "expected TAINT_REFUSED for {expr}, got {lout}"
        );
    }
}

#[test]
fn prove_cache_invalidation_corrupt_recovery_and_json_contract() {
    let tmp = TempDir::new("prove-cache");
    let (bad_code, _, bad_err) = run_prove_cmd(&["--cache=", "corpus/verified_escrow.ts"], None);
    assert_eq!(bad_code, 2);
    assert!(bad_err.contains("--cache=<dir>"), "got {bad_err}");

    let helper = tmp.0.join("helper.ts");
    let actor = tmp.0.join("actor.ts");
    let manifest = tmp.0.join("manifest.json");
    let cache_dir = tmp.0.join("cache");
    let cert1 = tmp.0.join("cert1.md");
    let cert2 = tmp.0.join("cert2.md");

    fs::write(
        &helper,
        "export function stepDelta(): number { return 1; }\n",
    )
    .unwrap();
    fs::write(
        &actor,
        "import { stepDelta } from \"./helper.ts\";\n\
         export interface State { readonly n: number; }\n\
         export interface Msg { readonly from: \"ext\"; readonly val: number; }\n\
         export const start: State = { n: 0 };\n\
         export function invariant(s: State): boolean { return s.n >= 0; }\n\
         export function handle(s: State, m: Msg): [State, { readonly reply: number }] {\n\
           const d = m.val > 0 ? stepDelta() : 0;\n\
           return [{ n: s.n + d }, { reply: s.n + d }];\n\
         }\n",
    )
    .unwrap();
    fs::write(
        &manifest,
        r#"{"processes":[{"name":"worker","program":"actor.ts","replyLabels":["public"]}],"boxes":[],"http":[]}"#,
    )
    .unwrap();

    let mf = manifest.to_str().unwrap();
    let cflag = format!("--cache={}", cache_dir.display());
    let cert1_flag = format!("--cert={}", cert1.display());
    let cert2_flag = format!("--cert={}", cert2.display());

    let (c1, o1, e1) = run_prove_cmd(&[&cflag, &cert1_flag, "--json", mf], None);
    assert_eq!(c1, 0, "miss failed: {e1} / {o1}");
    assert_eq!(o1.lines().count(), 1);
    let j1 = parse_json(o1.trim()).expect("json 1");
    assert_eq!(j1.get("ok").and_then(JsonVal::as_bool), Some(true));
    assert_eq!(j1.get("unwind").and_then(JsonVal::as_u64), Some(16));
    assert!(
        j1.get("z3Version")
            .and_then(JsonVal::as_str)
            .is_some_and(|s| !s.is_empty())
    );
    assert_eq!(j1.get("cached").and_then(JsonVal::as_u64), Some(0));
    assert!(o1.contains(r#""cached":false"#), "got {o1}");

    let (c2, o2, e2) = run_prove_cmd(&[&cflag, &cert2_flag, "--json", mf], None);
    assert_eq!(c2, 0, "hit failed: {e2} / {o2}");
    let j2 = parse_json(o2.trim()).expect("json 2");
    assert_eq!(j2.get("cached").and_then(JsonVal::as_u64), Some(1));
    assert!(o2.contains(r#""cached":true"#), "got {o2}");
    assert_eq!(fs::read(&cert1).unwrap(), fs::read(&cert2).unwrap());

    let (c3, o3, _) = run_prove_cmd(&["--json", mf], Some(&cache_dir));
    assert_eq!(c3, 0);
    assert_eq!(
        parse_json(o3.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(1)
    );

    for entry in fs::read_dir(&cache_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.extension().and_then(|e| e.to_str()) == Some("json") {
            fs::write(&p, "{corrupt-not-json").unwrap();
        }
    }
    let (c4, o4, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(c4, 0);
    assert_eq!(
        parse_json(o4.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );
    let (_, o5, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(
        parse_json(o5.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(1)
    );

    let (_, ou, _) = run_prove_cmd(&[&cflag, "--unwind=8", "--json", mf], None);
    assert_eq!(
        parse_json(ou.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );
    let (_, ot, _) = run_prove_cmd(&[&cflag, "--timeout=5000", "--json", mf], None);
    assert_eq!(
        parse_json(ot.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );

    fs::write(
        &helper,
        "export function stepDelta(): number { return 2; }\n",
    )
    .unwrap();
    let (_, oh, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(
        parse_json(oh.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );
    let (_, oh2, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(
        parse_json(oh2.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(1)
    );

    let updated_actor = fs::read_to_string(&actor)
        .unwrap()
        .replace("const d = ", "const d: number = ");
    fs::write(&actor, updated_actor).unwrap();
    let (_, oa, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(
        parse_json(oa.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );
    let (_, oa2, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(
        parse_json(oa2.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(1)
    );

    fs::write(
        &manifest,
        r#"{"processes":[{"name":"worker","program":"actor.ts","replyLabels":["internal"]}],"boxes":[],"http":[]}"#,
    )
    .unwrap();
    let (_, om, _) = run_prove_cmd(&[&cflag, "--json", mf], None);
    assert_eq!(
        parse_json(om.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );

    let broken = tmp.0.join("broken.ts");
    fs::write(
        &broken,
        "export const start = 0;\nexport function invariant(s: number): boolean { return s >= 0; }\n\
         export function handle(s: number, m: number): [number, number] { return [s - 1, m]; }\n",
    )
    .unwrap();
    let bf = broken.to_str().unwrap();
    let (bc1, bo1, _) = run_prove_cmd(&[&cflag, "--json", bf], None);
    assert_eq!(bc1, 1);
    assert!(bo1.contains(r#""status":"FALSIFIED""#), "got {bo1}");
    let (bc2, bo2, _) = run_prove_cmd(&[&cflag, "--json", bf], None);
    assert_eq!(bc2, 1);
    assert_eq!(
        parse_json(bo2.trim())
            .unwrap()
            .get("cached")
            .and_then(JsonVal::as_u64),
        Some(0)
    );
}

#[test]
fn slice12_symexec_all_branches_and_loop_cache_roundtrip() {
    let tmp = TempDir::new("symexec-branches");
    let rich = tmp.0.join("rich_s12.ts");
    fs::write(
        &rich,
        r#"export type KeyTag = "k1" | "k2";
export interface State {
  readonly count: number;
  readonly savedPairs: [KeyTag, number][];
  readonly matrix: number[][];
}
export interface Msg {
  readonly nested: number[][][];
  readonly nums: number[];
  readonly text: string;
  readonly idx: number;
  readonly depth: number;
}
export const start: State = { count: 0, savedPairs: [["k1", 1]], matrix: [[1, 2]] };
export function invariant(s: State): boolean { return s.count >= 0; }
export function handle(state: State, msg: Msg): [State, string] {
  const exactObj = Object.fromEntries([["alpha", 1], ["beta", 2], ["alpha", 3]]);
  const fromState = Object.fromEntries(state.savedPairs);
  const exArr = [10, 20, 30];
  const a0 = exArr.at(0) ?? 0;
  const aNeg = exArr.at(-1) ?? 0;
  const aOut = exArr.at(99) ?? 0;
  const aInf = exArr.at(1 / 0) ?? 0;
  const aNaN = exArr.at(0 / 0) ?? 0;
  const aSym = exArr.at(msg.idx) ?? 0;

  const dynNums = msg.nums.slice(0);
  dynNums.push(7);
  const d0 = dynNums.at(0) ?? 0;
  const dNeg = dynNums.at(-1) ?? 0;
  const dSym = dynNums.at(msg.idx) ?? 0;

  const s0 = msg.text.at(0) ?? "";
  const sNeg = msg.text.at(-1) ?? "";
  const sSym = msg.text.at(msg.idx) ?? "";

  const exNested = [[1, [2]], [3]];
  const f0 = exNested.flat(0);
  const f2 = exNested.flat(2);
  const fNeg = exNested.flat(-1);
  const fNaN = exNested.flat(0 / 0);
  const fInf = exNested.flat(1 / 0);
  const fSym = exNested.flat(msg.depth);
  const fMsg = msg.nested.flat(2);
  const fState = state.matrix.flat(1);
  const revEx = exArr.toReversed();

  const chNeg = msg.text.charAt(-1);
  const chSym = msg.text.charAt(msg.idx);
  const subSwap = "abcd".substring(3, 1);
  const subSym = msg.text.substring(msg.idx, msg.depth);

  const bonus = (a0 + aNeg + aOut + aInf + aNaN + aSym + d0 + dNeg + dSym) >= 0 ? 1 : 1;
  const lens = f0.length + f2.length + fNeg.length + fNaN.length + fInf.length
    + fSym.length + fMsg.length + fState.length + revEx.length
    + Object.keys(exactObj).length + Object.keys(fromState).length;
  const nextCount = state.count + bonus + (lens >= 0 ? 0 : 0);
  return [
    { count: nextCount, savedPairs: state.savedPairs, matrix: state.matrix },
    s0 + sNeg + sSym + chNeg + chSym + subSwap + subSym,
  ];
}
"#,
    )
    .unwrap();
    let (rc, rout, rerr) = run_prove_cmd(&["--json", rich.to_str().unwrap()], None);
    assert_eq!(rc, 0, "rich_s12 failed: {rerr} / {rout}");
    assert!(rout.contains(r#""ok":true"#), "got {rout}");

    let fault_actors = [
        (
            "fe_null.ts",
            "export const start = 0;\nexport function handle(s: number, m: [string, number][] | null): [number, string] {\n  return [s + 1, JSON.stringify(Object.fromEntries(m as [string, number][])) ?? \"\"];\n}\n",
        ),
        (
            "fe_null_clean.ts",
            "export const start = 0;\nexport function handle(s: number, m: string): [number, string] {\n  const v = m === \"x\" ? null : JSON.parse(m);\n  return [s + 1, JSON.stringify(Object.fromEntries(v)) ?? \"\"];\n}\n",
        ),
        (
            "fe_bad_exact.ts",
            "export const start = 0;\nexport function handle(s: number, m: number): [number, string] {\n  return [s + 1, JSON.stringify(Object.fromEntries([[m, 1]])) ?? \"\"];\n}\n",
        ),
        (
            "fe_bad_sym.ts",
            "export const start = 0;\nexport function handle(s: number, m: [number, number][]): [number, string] {\n  return [s + 1, JSON.stringify(Object.fromEntries(m)) ?? \"\"];\n}\n",
        ),
        (
            "at_bad.ts",
            "export const start = 0;\nexport function handle(s: number, m: string): [number, string] {\n  const v = JSON.parse(m);\n  return [s + 1, JSON.stringify(v.at(v)) ?? \"\"];\n}\n",
        ),
        (
            "flat_bad.ts",
            "export const start = 0;\nexport function handle(s: number, m: string): [number, string] {\n  const v = JSON.parse(m);\n  return [s + 1, JSON.stringify(v.flat(v)) ?? \"\"];\n}\n",
        ),
    ];
    for (name, src) in &fault_actors[1..] {
        let p = tmp.0.join(name);
        fs::write(&p, src).unwrap();
        let (fc, fout, ferr) = run_prove_cmd(&["--json", p.to_str().unwrap()], None);
        assert_eq!(fc, 1, "{name} expected exit 1, got {fc}: {ferr} / {fout}");
        assert!(fout.contains(r#""status":"FALSIFIED""#), "{name}: {fout}");
    }

    let lcache = tmp.0.join("loop-cache");
    let lc1 = tmp.0.join("loop1.md");
    let lc2 = tmp.0.join("loop2.md");
    let cflag = format!("--cache={}", lcache.display());
    let f1 = format!("--cert={}", lc1.display());
    let f2 = format!("--cert={}", lc2.display());
    let (lc_a, lo_a, le_a) =
        run_prove_cmd(&[&cflag, &f1, "--json", "corpus/loop_invariant.ts"], None);
    assert_eq!(lc_a, 0, "{le_a} / {lo_a}");
    assert!(lo_a.contains(r#""cached":0"#));
    let (lc_b, lo_b, le_b) =
        run_prove_cmd(&[&cflag, &f2, "--json", "corpus/loop_invariant.ts"], None);
    assert_eq!(lc_b, 0, "{le_b} / {lo_b}");
    assert!(lo_b.contains(r#""cached":1"#));
    assert_eq!(fs::read(&lc1).unwrap(), fs::read(&lc2).unwrap());
}
