//! Zero-external-dependency Language Server Protocol (`tts lsp`, `contract.md` §10.5).

mod analysis;
mod prove_worker;
mod rpc;

use std::collections::HashMap;
use std::ffi::OsString;
use std::io::{self, BufRead, BufReader, BufWriter, Write};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

use self::analysis::{
    DocState, LspRange, analyze_document, apply_content_changes, build_code_actions_json,
    build_hover_json, publish_diagnostics_notification,
};
use self::prove_worker::ProveWorker;
use self::rpc::{format_rpc_id, read_message, rpc_error, rpc_result, uri_to_path, write_message};

const INITIALIZE_RESULT: &str = concat!(
    r#"{"capabilities":{"textDocumentSync":{"openClose":true,"change":1,"save":{"includeText":true}},"#,
    r#""hoverProvider":true,"codeActionProvider":{"codeActionKinds":["quickfix"]}},"#,
    r#""serverInfo":{"name":"tts-lsp","version":""#,
    env!("CARGO_PKG_VERSION"),
    r#""}}"#,
);

pub fn cli(arguments: &[OsString]) -> i32 {
    if !arguments.is_empty() {
        eprintln!("usage: tts lsp");
        return 2;
    }
    let stdin = io::stdin();
    let stdout = io::stdout();
    serve_io(BufReader::new(stdin), BufWriter::new(stdout))
}

fn send_msg<W: Write>(writer: &Arc<Mutex<W>>, payload: &str) -> bool {
    let mut out = writer.lock().unwrap_or_else(PoisonError::into_inner);
    write_message(&mut *out, payload).is_ok()
}

fn parse_range(val: &JsonVal) -> Option<LspRange> {
    let start = val.get("start")?;
    let end = val.get("end")?;
    Some(LspRange {
        start_line: start.get("line")?.as_u64()? as u32,
        start_col: start.get("character")?.as_u64()? as u32,
        end_line: end.get("line")?.as_u64()? as u32,
        end_col: end.get("character")?.as_u64()? as u32,
    })
}

fn path_for_uri(uri: &str) -> PathBuf {
    uri_to_path(uri).unwrap_or_else(|| PathBuf::from("untitled.ts"))
}

fn handle_document_update<W: Write + Send + 'static>(
    uri: String,
    version: i64,
    text: String,
    docs: &Arc<Mutex<HashMap<String, DocState>>>,
    writer: &Arc<Mutex<W>>,
    worker: Option<&ProveWorker>,
) -> bool {
    let path = path_for_uri(&uri);
    let analysis = analyze_document(&path, &text);
    let notif = publish_diagnostics_notification(&uri, &analysis.fast_diags);
    {
        let mut guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
        guard.insert(
            uri.clone(),
            DocState {
                uri: uri.clone(),
                path: path.clone(),
                version,
                text: text.clone(),
                fast_diags: analysis.fast_diags,
                taint_audit: analysis.taint_audit,
                meta: analysis.meta,
                proof_report: None,
            },
        );
    }
    if !send_msg(writer, &notif) {
        return false;
    }
    if let Some(w) = worker {
        if analysis.provable_actor {
            w.enqueue(uri, path, version, text);
        } else {
            w.cancel_uri(&uri);
        }
    }
    true
}

pub fn serve_io<R: BufRead, W: Write + Send + 'static>(mut reader: R, writer: W) -> i32 {
    let docs: Arc<Mutex<HashMap<String, DocState>>> = Arc::new(Mutex::new(HashMap::new()));
    let writer = Arc::new(Mutex::new(writer));
    let mut worker = ProveWorker::spawn(Arc::clone(&docs), Arc::clone(&writer));
    let mut shutdown_requested = false;

    loop {
        let raw = match read_message(&mut reader) {
            Ok(Some(msg)) => msg,
            Ok(None) => break,
            Err(_) => break,
        };
        let Ok(msg) = parse_json(&raw) else {
            continue;
        };
        let Some(method) = msg.get("method").and_then(JsonVal::as_str) else {
            continue;
        };
        let id_json = msg.get("id").and_then(format_rpc_id);
        let params = msg.get("params");

        match method {
            "initialize" => {
                if let Some(id) = id_json
                    && !send_msg(&writer, &rpc_result(&id, INITIALIZE_RESULT))
                {
                    break;
                }
            }
            "initialized" | "$/cancelRequest" | "$/setTrace" => {}
            "shutdown" => {
                shutdown_requested = true;
                if let Some(w) = worker.as_mut() {
                    w.shutdown();
                }
                if let Some(id) = id_json
                    && !send_msg(&writer, &rpc_result(&id, "null"))
                {
                    break;
                }
            }
            "exit" => {
                if let Some(w) = worker.as_mut() {
                    w.shutdown();
                }
                return i32::from(!shutdown_requested);
            }
            "textDocument/didOpen" => {
                if let Some(td) = params.and_then(|p| p.get("textDocument"))
                    && let (Some(uri), Some(text)) = (
                        td.get("uri").and_then(JsonVal::as_str),
                        td.get("text").and_then(JsonVal::as_str),
                    )
                {
                    let version = td.get("version").and_then(JsonVal::as_u64).unwrap_or(0) as i64;
                    if !handle_document_update(
                        uri.to_string(),
                        version,
                        text.to_string(),
                        &docs,
                        &writer,
                        worker.as_ref(),
                    ) {
                        break;
                    }
                }
            }
            "textDocument/didChange" => {
                if let Some(p) = params
                    && let Some(td) = p.get("textDocument")
                    && let Some(uri) = td.get("uri").and_then(JsonVal::as_str)
                    && let Some(changes) = p.get("contentChanges").and_then(JsonVal::as_arr)
                {
                    let (version, mut text) = {
                        let guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
                        let prev = guard.get(uri);
                        let next_v = td
                            .get("version")
                            .and_then(JsonVal::as_u64)
                            .map(|v| v as i64)
                            .unwrap_or_else(|| prev.map_or(1, |d| d.version + 1));
                        (next_v, prev.map_or_else(String::new, |d| d.text.clone()))
                    };
                    apply_content_changes(&mut text, changes);
                    if !handle_document_update(
                        uri.to_string(),
                        version,
                        text,
                        &docs,
                        &writer,
                        worker.as_ref(),
                    ) {
                        break;
                    }
                }
            }
            "textDocument/didSave" => {
                if let Some(p) = params
                    && let Some(td) = p.get("textDocument")
                    && let Some(uri) = td.get("uri").and_then(JsonVal::as_str)
                {
                    let (version, text) = {
                        let guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
                        let prev = guard.get(uri);
                        let next_v = prev.map_or(1, |d| d.version + 1);
                        let txt = p
                            .get("text")
                            .and_then(JsonVal::as_str)
                            .map(str::to_string)
                            .or_else(|| prev.map(|d| d.text.clone()))
                            .or_else(|| std::fs::read_to_string(path_for_uri(uri)).ok());
                        (next_v, txt)
                    };
                    if let Some(text) = text
                        && !handle_document_update(
                            uri.to_string(),
                            version,
                            text,
                            &docs,
                            &writer,
                            worker.as_ref(),
                        )
                    {
                        break;
                    }
                }
            }
            "textDocument/didClose" => {
                if let Some(uri) = params
                    .and_then(|p| p.get("textDocument"))
                    .and_then(|td| td.get("uri"))
                    .and_then(JsonVal::as_str)
                {
                    if let Some(w) = worker.as_ref() {
                        w.cancel_uri(uri);
                    }
                    {
                        let mut guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
                        guard.remove(uri);
                    }
                    let notif = publish_diagnostics_notification(uri, &[]);
                    if !send_msg(&writer, &notif) {
                        break;
                    }
                }
            }
            "textDocument/codeAction" => {
                if let Some(id) = id_json {
                    let result = params
                        .and_then(|p| {
                            let uri = p.get("textDocument")?.get("uri")?.as_str()?;
                            let range = parse_range(p.get("range")?)?;
                            let guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
                            let doc = guard.get(uri)?;
                            Some(build_code_actions_json(doc, range))
                        })
                        .unwrap_or_else(|| "[]".to_string());
                    if !send_msg(&writer, &rpc_result(&id, &result)) {
                        break;
                    }
                }
            }
            "textDocument/hover" => {
                if let Some(id) = id_json {
                    let result = params
                        .and_then(|p| {
                            let uri = p.get("textDocument")?.get("uri")?.as_str()?;
                            let pos = p.get("position")?;
                            let line = pos.get("line")?.as_u64()? as u32;
                            let col = pos.get("character")?.as_u64()? as u32;
                            let guard = docs.lock().unwrap_or_else(PoisonError::into_inner);
                            let doc = guard.get(uri)?;
                            Some(build_hover_json(doc, line, col))
                        })
                        .unwrap_or_else(|| "null".to_string());
                    if !send_msg(&writer, &rpc_result(&id, &result)) {
                        break;
                    }
                }
            }
            _ => {
                if let Some(id) = id_json
                    && !send_msg(&writer, &rpc_error(&id, -32601, "method not found"))
                {
                    break;
                }
            }
        }
    }

    if let Some(w) = worker.as_mut() {
        w.shutdown();
    }
    0
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use tts_engine::compiler::meta::{CrossingEffect, HandleReturnSite, TaintVal};
    use tts_prove::smt::find_z3;
    use tts_prove::symexec::verify_actor_program_with_session;
    use tts_prove::z3_session::Z3Session;

    use super::analysis::{
        LspDiag, LspRange, analyze_document, apply_content_changes, build_code_actions_json,
        build_hover_json, merged_diagnostics, proof_diagnostics,
    };
    use super::rpc::{json_quote, read_message};
    use super::*;

    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn frame(body: &str) -> Vec<u8> {
        format!("Content-Length: {}\r\n\r\n{body}", body.len()).into_bytes()
    }

    #[test]
    fn serve_io_handles_protocol_edges_did_save_and_quickfixes() {
        let dir = std::env::temp_dir().join(format!("tts-lsp-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("actor.ts");
        let manifest = dir.join("manifest.json");
        std::fs::write(
            &manifest,
            r#"{"processes":[{"name":"a","program":"actor.ts"}]}"#,
        )
        .unwrap();
        let init_src = "export const start: number = 0;\nexport function handle(s: number, msg: { x: number | null }): [number, boolean] {\n  const a = msg.x!;\n  const b = a != s;\n  const c: number = \"bad\";\n  return [s, b];\n}\n";
        std::fs::write(&file, init_src).unwrap();
        let uri = format!("file://{}", file.display());

        let mut input = Vec::new();
        input.extend(frame("not-json"));
        input.extend(frame(r#"{"jsonrpc":"2.0"}"#));
        input.extend(frame(
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
        ));
        input.extend(frame(
            r#"{"jsonrpc":"2.0","method":"$/cancelRequest","params":{}}"#,
        ));
        input.extend(frame(
            r#"{"jsonrpc":"2.0","id":2,"method":"unknown/method","params":{}}"#,
        ));
        input.extend(frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didOpen","params":{{"textDocument":{{"uri":{},"version":1,"text":{}}}}}}}"#,
            json_quote(&uri),
            json_quote(init_src),
        )));
        input.extend(frame(&format!(
            r#"{{"jsonrpc":"2.0","id":3,"method":"textDocument/codeAction","params":{{"textDocument":{{"uri":{}}},"range":{{"start":{{"line":2,"character":0}},"end":{{"line":4,"character":20}}}},"context":{{"diagnostics":[]}}}}}}"#,
            json_quote(&uri),
        )));
        input.extend(frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didChange","params":{{"textDocument":{{"uri":{},"version":2}},"contentChanges":[{{"range":{{"start":{{"line":3,"character":14}},"end":{{"line":3,"character":16}}}},"text":"!=="}}]}}}}"#,
            json_quote(&uri),
        )));
        input.extend(frame(&format!(
            r#"{{"jsonrpc":"2.0","method":"textDocument/didSave","params":{{"textDocument":{{"uri":{}}}}}}}"#,
            json_quote(&uri),
        )));
        input.extend(frame(&format!(
            r#"{{"jsonrpc":"2.0","id":4,"method":"textDocument/hover","params":{{"textDocument":{{"uri":{}}},"position":{{"line":0,"character":0}}}}}}"#,
            json_quote("file:///nonexistent.ts"),
        )));
        input.extend(frame(
            r#"{"jsonrpc":"2.0","id":5,"method":"textDocument/codeAction","params":{"textDocument":{"uri":"file:///nonexistent.ts"},"range":{"start":{"line":0,"character":0},"end":{"line":0,"character":1}}}}"#,
        ));
        input.extend(frame(r#"{"jsonrpc":"2.0","method":"exit"}"#));

        let out_buf = Arc::new(Mutex::new(Vec::new()));
        let code = serve_io(Cursor::new(input), SharedBuf(Arc::clone(&out_buf)));
        assert_eq!(code, 1);

        let bytes = out_buf.lock().unwrap().clone();
        let mut cursor = Cursor::new(bytes);
        let mut msgs = Vec::new();
        while let Some(m) = read_message(&mut cursor).unwrap() {
            msgs.push(m);
        }
        assert!(msgs.iter().any(|m| m.contains("-32601")));
        assert!(msgs.iter().any(|m| m.contains("Replace '!=' with '!=='")));
        assert!(msgs.iter().any(|m| m.contains("Remove non-null assertion")));
        assert!(msgs.iter().any(|m| m.contains(r#""id":4,"result":null"#)));
        assert!(msgs.iter().any(|m| m.contains(r#""id":5,"result":[]"#)));

        let eof_buf = Arc::new(Mutex::new(Vec::new()));
        assert_eq!(
            serve_io(Cursor::new(Vec::<u8>::new()), SharedBuf(eof_buf)),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn analysis_covers_incremental_edits_effects_and_proof_hover() {
        let mut buf = "hello\nworld\n".to_string();
        let ch = parse_json(
            r#"[{"range":{"start":{"line":1,"character":0},"end":{"line":1,"character":5}},"text":"rust"},{"text":"full"}]"#,
        )
        .unwrap();
        apply_content_changes(&mut buf, ch.as_arr().unwrap());
        assert_eq!(buf, "full");

        let dir = std::env::temp_dir().join(format!("tts-lsp-eff-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let actor_path = dir.join("svc.ts");
        let manifest = dir.join("manifest.json");
        std::fs::write(
            &manifest,
            r#"{"processes":[{"name":"svc","program":"svc.ts"}]}"#,
        )
        .unwrap();
        let src = r#"export const start: { total: number } = { total: 0 };
export function invariant(s: { total: number }): boolean { return s.total >= 0; }
export function handle(s: { total: number }, msg: { n: number }): [{ total: number }, number] {
  if (!Number.isInteger(msg.n) || msg.n < 0) return [s, s.total];
  let rem = msg.n;
  let acc = s.total;
  while (rem > 0) {
    acc = acc + 1;
    rem = rem - 1;
  }
  return [{ total: acc }, acc];
}
"#;
        std::fs::write(&actor_path, src).unwrap();
        let fast = analyze_document(&actor_path, src);
        let mut meta = fast.meta.unwrap();
        let t = TaintVal::from_labels(["secret".to_string()].into_iter().collect());
        for eff in [
            CrossingEffect::Unclassified(t.clone()),
            CrossingEffect::HostReply {
                is_stop: true,
                taint: t.clone(),
            },
            CrossingEffect::HostAsk {
                box_name: Some("b".into()),
                taint: t.clone(),
            },
            CrossingEffect::HostHttp {
                origin_name: Some("o".into()),
                taint: t.clone(),
            },
            CrossingEffect::HostPeer {
                to_name: Some("p".into()),
                taint: t.clone(),
            },
            CrossingEffect::HostKv {
                store_name: Some("k".into()),
                taint: t.clone(),
            },
            CrossingEffect::HostCrypto {
                key_name: Some("c".into()),
                taint: t.clone(),
            },
            CrossingEffect::ToolCall {
                tool_name: "tool".into(),
                taint: t,
            },
            CrossingEffect::HostTimer,
        ] {
            meta.handle_returns.push(HandleReturnSite {
                file: actor_path.to_string_lossy().into_owned(),
                line: 11,
                col: 3,
                effect: eff,
                next_state_taint: TaintVal::default(),
            });
        }
        let mut names = tts_kernel::names::Names::default();
        let (_, compiled) = tts_engine::compiler::check_diag::check_and_compile_in_memory(
            &actor_path,
            Some(src),
            &mut names,
        );
        let (prog, pmeta) = compiled.unwrap();
        let mut session = Z3Session::new(find_z3().unwrap().0);
        let report = verify_actor_program_with_session(
            "svc",
            "svc",
            &prog,
            &names,
            &pmeta,
            &mut session,
            4,
            5_000,
        )
        .unwrap();
        let doc = DocState {
            uri: format!("file://{}", actor_path.display()),
            path: actor_path.clone(),
            version: 1,
            text: src.to_string(),
            fast_diags: vec![LspDiag {
                range: LspRange {
                    start_line: 1,
                    start_col: 0,
                    end_line: 1,
                    end_col: 5,
                },
                severity: 1,
                code: "refused".to_string(),
                source: "tts",
                message: "WithStatement is not allowed".to_string(),
                hint: Some("avoid with".to_string()),
                candidate_invariants: Vec::new(),
            }],
            taint_audit: fast.taint_audit,
            meta: Some(meta),
            proof_report: Some((1, report.clone())),
        };
        let pdiags = proof_diagnostics(&doc.path, &doc.text, doc.meta.as_ref(), &report);
        assert!(!pdiags.is_empty());
        assert!(merged_diagnostics(&doc).len() > 1);
        let actions = build_code_actions_json(
            &doc,
            LspRange {
                start_line: 0,
                start_col: 0,
                end_line: 11,
                end_col: 10,
            },
        );
        assert!(actions.contains("tts fix hint") && actions.contains("Insert /** @invariant "));
        let miss_actions = build_code_actions_json(
            &doc,
            LspRange {
                start_line: 0,
                start_col: 0,
                end_line: 0,
                end_col: 1,
            },
        );
        assert_eq!(miss_actions, "[]");
        let helper_path = dir.join("bad_dep.ts");
        std::fs::write(
            &helper_path,
            "export function f(): boolean { return 1 == 1; }\n",
        )
        .unwrap();
        let imp_path = dir.join("imp.ts");
        let imp_src = "import { f } from \"./bad_dep.ts\";\nexport const start: number = 0;\nexport function handle(s: number, _m: number): [number, boolean] { return [s, f()]; }\n";
        std::fs::write(&imp_path, imp_src).unwrap();
        let imp_fast = analyze_document(&imp_path, imp_src);
        assert!(
            imp_fast
                .fast_diags
                .iter()
                .any(|d| d.message.contains("bad_dep.ts"))
        );
        let hover = build_hover_json(&doc, 10, 0);
        for needle in [
            "box:b",
            "http:o",
            "peer:p",
            "kv:k",
            "crypto:c",
            "tool:tool",
            "timer",
            "candidate",
        ] {
            assert!(hover.contains(needle), "missing {needle} in {hover}");
        }
        let empty_doc = DocState {
            uri: "file:///empty.ts".to_string(),
            path: PathBuf::from("/empty.ts"),
            version: 1,
            text: String::new(),
            fast_diags: Vec::new(),
            taint_audit: None,
            meta: None,
            proof_report: None,
        };
        assert_eq!(build_hover_json(&empty_doc, 0, 0), "null");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
