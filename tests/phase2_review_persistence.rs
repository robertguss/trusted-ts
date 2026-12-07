mod common;

use std::{fs, process::Command};

use common::{Session, TTS, source};
use tts_wal::WalStore;

const BOX: &str = env!("CARGO_BIN_EXE_tts-box");

#[test]
fn reserved_snapshot_keys_do_not_alias_collections() {
    let mut session = Session::of(
        &[],
        r#"
export const start = 0;
export function handle(s: number, msg: string) {
  const obj = Object.fromEntries([[msg, msg === "omit" ? undefined : []]]);
  if (msg === "omit") return [[Object.fromEntries([["__tts_map", undefined]])], 0];
  return [new Map([["nested", [obj]]]), obj];
}
"#,
    );
    for name in ["__tts_map", "__tts_set"] {
        assert_eq!(
            session.send(&format!("\"{name}\"")),
            format!(r#""reply":{{"{name}":[]}}"#)
        );
        assert_eq!(
            session.ask(r#"{"id":1,"op":"snapshot","name":"p"}"#),
            r#"{"id":1,"error":"bad_reply"}"#
        );
    }
    assert_eq!(session.send(r#""omit""#), r#""reply":0"#);
    assert_eq!(
        session.ask(r#"{"id":2,"op":"snapshot","name":"p"}"#),
        r#"{"id":2,"state":[{}]}"#
    );
}

#[test]
fn repro_restores_dynamic_properties_and_nested_collections() {
    let actor = source(
        "actor",
        r#"
type State = { "content-type": Map<string, Set<string>> };
export const start: State = { "content-type": new Map() };
export function handle(s: State, msg: { from: "caller"; msg: number }) {
  const { "content-type": map } = s;
  const set = map.get("header");
  if (set === undefined || !set.has("value") || !Object.keys(s).includes("constructor")) throw "lost state";
  return [s, { reply: msg.msg }];
}
"#,
    );
    let dir = actor.parent().unwrap();
    let mf = dir.join("manifest.json");
    fs::write(
        &mf,
        r#"{"processes":[{"name":"actor","program":"actor.ts"}],"boxes":[]}"#,
    )
    .unwrap();
    let db = dir.join("test.db");
    let mut store = WalStore::open(&db).unwrap();
    store.save_snapshot_with_schema("actor", 0, "actor", None, r#"{"constructor":1,"content-type":{"__tts_map":[["header",{"__tts_set":["value"]}]]}}"#, "").unwrap();
    store
        .record_turn(
            1,
            "actor",
            "actor",
            None,
            r#"{"from":"caller","msg":1}"#,
            "reply",
            "1",
        )
        .unwrap();
    drop(store);
    let generated = dir.join("repro.test.ts");
    let out = Command::new(BOX)
        .args([
            "repro",
            "--seq=1",
            &format!("--out={}", generated.display()),
        ])
        .arg(mf)
        .arg(db)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let reference = Command::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/node_modules/.bin/tsc"
    ))
    .args(tts::compiler::TSC_FLAGS)
    .arg(&generated)
    .output()
    .unwrap();
    assert!(
        reference.status.success(),
        "{}",
        String::from_utf8_lossy(&reference.stdout)
    );
    let out = Command::new(TTS)
        .args(["test", "--compare-node"])
        .arg(&generated)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}\n{}\n{}",
        fs::read_to_string(generated).unwrap(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn mcp_setup_accepts_open_and_recursive_inputs() {
    for ty in [
        "Record<string, number>",
        "{ children: Node[]; pair?: [string, Record<string, number>] }",
    ] {
        let actor = source(
            "actor",
            &format!(
                r#"type Node = {ty};
export const start = 0;
export function handle(s: number, msg: {{ from: "caller"; msg: Node }}) {{ return [s, msg]; }}"#
            ),
        );
        let mf = actor.with_extension("json");
        for (mode, listen) in [
            ("mcp", ""),
            (
                "host",
                r#","listen":[{"name":"m","bind":"127.0.0.1:0","mode":"mcp"}]"#,
            ),
        ] {
            fs::write(&mf, format!(r#"{{"processes":[{{"name":"actor","program":"actor.ts"}}],"boxes":[]{listen}}}"#)).unwrap();
            let out = Command::new(BOX).arg(mode).arg(&mf).output().unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(out.status.success(), "{stderr}");
        }
    }
}
