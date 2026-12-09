//! Verified Code Mode preamble synthesis, taint policy, compilation, and MCP schema (`contract/boxes.md` §7.4).

use std::collections::{BTreeMap, BTreeSet};

use tts_kernel::crypto::sha256_hex;
use tts_vm::{
    CompiledEval, DEFAULT_ALLOC_LIMIT, DEFAULT_CAP_BYTES, DEFAULT_DEPTH_LIMIT, DEFAULT_FUEL_LIMIT,
    EvalError, EvalErrorCode, EvalOptions, TaintPolicy, Vm, json_quote,
};

use crate::sync::{peer_target, union_literals};

#[derive(Clone, Debug)]
pub struct CodeModePolicySpec {
    pub http: Vec<(String, Vec<String>)>,
    pub kv: Vec<(String, Vec<String>)>,
    pub crypto: Vec<(String, Vec<String>)>,
    pub boxes: Vec<(String, Vec<String>)>,
    pub peers: Vec<(String, Vec<String>)>,
    pub reply_labels: Vec<String>,
    pub prelude: Option<String>,
    pub default_cap: usize,
    pub default_fuel: u64,
}

impl Default for CodeModePolicySpec {
    fn default() -> Self {
        Self {
            http: Vec::new(),
            kv: Vec::new(),
            crypto: Vec::new(),
            boxes: Vec::new(),
            peers: Vec::new(),
            reply_labels: Vec::new(),
            prelude: None,
            default_cap: DEFAULT_CAP_BYTES,
            default_fuel: DEFAULT_FUEL_LIMIT,
        }
    }
}

pub fn render_caps_preamble(spec: &CodeModePolicySpec) -> String {
    let mut out = String::from(
        "export type ListenHeader = [string, string];\n\
export type KvOk = { readonly value: string | null } | { readonly existed: boolean } | { readonly inserted: boolean; readonly current: string } | { readonly swapped: boolean; readonly current: string | null } | { readonly keys: string[]; readonly entries?: [string, string][] };\n\
export type KvAns = { readonly ok: KvOk } | { readonly error: string };\n\
export type CryptoKeylessReq = { readonly op: \"sha256\"; readonly data: string } | { readonly op: \"ctEqual\"; readonly a: string; readonly b: string };\n\
export type CryptoAns = { readonly ok: { readonly hex: string; readonly base64: string } | { readonly valid: boolean } } | { readonly error: string };\n\
export type HttpJson = null | boolean | number | string | HttpJson[] | { [key: string]: HttpJson };\n\
export type HttpCapAns = { readonly ok: { readonly status: number; readonly headers: ListenHeader[]; readonly body: HttpJson } } | { readonly error: string };\n\
export type BoxAns = { readonly ok: HttpJson } | { readonly error: string; readonly code?: string; readonly text?: string };\n\
export type PeerAns = { readonly ok: HttpJson } | { readonly error: string };\n",
    );
    let http_names: Vec<String> = spec.http.iter().map(|(n, _)| n.clone()).collect();
    let kv_names: Vec<String> = spec.kv.iter().map(|(n, _)| n.clone()).collect();
    let crypto_names: Vec<String> = spec.crypto.iter().map(|(n, _)| n.clone()).collect();
    let box_names: Vec<String> = spec.boxes.iter().map(|(n, _)| n.clone()).collect();
    let peer_names: Vec<String> = spec.peers.iter().map(|(n, _)| n.clone()).collect();

    if !http_names.is_empty() {
        out.push_str(&format!(
            "export type CodeModeHttpOrigin = {};\n",
            union_literals(&http_names)
        ));
    }
    if !kv_names.is_empty() {
        out.push_str(&format!(
            "export type CodeModeKvStore = {};\n",
            union_literals(&kv_names)
        ));
        out.push_str(
            "export type CodeModeKvReq =\n\
  | { readonly store: CodeModeKvStore; readonly op: \"get\" | \"delete\"; readonly key: string }\n\
  | { readonly store: CodeModeKvStore; readonly op: \"put\" | \"putIfAbsent\"; readonly key: string; readonly value: string; readonly ttlMs?: number }\n\
  | { readonly store: CodeModeKvStore; readonly op: \"cas\"; readonly key: string; readonly expected: string | null; readonly value: string; readonly ttlMs?: number }\n\
  | { readonly store: CodeModeKvStore; readonly op: \"list\"; readonly prefix?: string; readonly limit?: number; readonly includeValues?: boolean };\n",
        );
    }
    if !crypto_names.is_empty() {
        out.push_str(&format!(
            "export type CodeModeCryptoKey = {};\n",
            union_literals(&crypto_names)
        ));
    }
    if !box_names.is_empty() {
        out.push_str(&format!(
            "export type CodeModeBoxName = {};\n",
            union_literals(&box_names)
        ));
    }
    if !peer_names.is_empty() {
        let ty = peer_names
            .iter()
            .map(|p| peer_target(p))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(" | ");
        out.push_str(&format!("export type CodeModePeerTarget = {ty};\n"));
    }

    let mut methods = String::new();
    if !http_names.is_empty() {
        methods.push_str(
            "  http(req: { readonly origin: CodeModeHttpOrigin; readonly method: \"GET\" | \"POST\" | \"PUT\" | \"PATCH\" | \"DELETE\" | \"HEAD\"; readonly path: string; readonly headers?: ListenHeader[]; readonly body?: string; readonly bodyBase64?: string; readonly json?: HttpJson; readonly parse?: \"text\" | \"json\" | \"base64\" }): Promise<HttpCapAns>;\n",
        );
    }
    if !kv_names.is_empty() {
        methods.push_str("  kv(req: CodeModeKvReq): Promise<KvAns>;\n");
    }
    methods.push_str("  crypto(req: CryptoKeylessReq");
    if !crypto_names.is_empty() {
        methods.push_str(
            " | { readonly op: \"hmacSign\"; readonly key: CodeModeCryptoKey; readonly data: string } | { readonly op: \"hmacVerify\"; readonly key: CodeModeCryptoKey; readonly data: string; readonly signature: string; readonly encoding?: \"hex\" | \"base64\" }",
        );
    }
    methods.push_str("): Promise<CryptoAns>;\n");
    if !box_names.is_empty() {
        methods.push_str(
            "  ask(box: CodeModeBoxName, fn: string, args: HttpJson[]): Promise<BoxAns>;\n",
        );
    }
    if !peer_names.is_empty() {
        methods.push_str("  peer(to: CodeModePeerTarget, msg: HttpJson): Promise<PeerAns>;\n");
    }
    out.push_str(&format!("export interface Caps {{\n{methods}}}\n"));
    out
}

pub fn render_full_preamble(spec: &CodeModePolicySpec) -> String {
    let mut out = render_caps_preamble(spec);
    if let Some(prelude) = &spec.prelude {
        out.push_str(prelude);
        if !prelude.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}

pub fn build_taint_policy(spec: &CodeModePolicySpec) -> TaintPolicy {
    let mut sink_allow_labels: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (prefix, items) in [
        ("http", &spec.http),
        ("kv", &spec.kv),
        ("crypto", &spec.crypto),
        ("box", &spec.boxes),
        ("peer", &spec.peers),
    ] {
        for (name, labels) in items {
            sink_allow_labels.insert(format!("{prefix}:{name}"), labels.iter().cloned().collect());
        }
    }
    TaintPolicy {
        allow_reply_labels: spec.reply_labels.iter().cloned().collect(),
        sink_allow_labels,
    }
}

pub fn compile_codemode_script(
    spec: &CodeModePolicySpec,
    code: &str,
    cap_override: Option<usize>,
    fuel_override: Option<u64>,
    json_depth: usize,
    max_result_bytes: usize,
) -> Result<CompiledEval, EvalError> {
    let prefix = render_full_preamble(spec);
    let trusted_lines = prefix.bytes().filter(|&b| b == b'\n').count() as u32;
    let combined = format!("{prefix}{code}");
    let cap_bytes = cap_override.map_or(spec.default_cap, |c| c.min(spec.default_cap));
    let fuel_limit = fuel_override.map_or(spec.default_fuel, |f| f.min(spec.default_fuel));
    let opts = EvalOptions {
        cap_bytes,
        alloc_limit: DEFAULT_ALLOC_LIMIT,
        depth_limit: DEFAULT_DEPTH_LIMIT,
        fuel_limit,
        json_depth,
        max_result_bytes,
        typecheck: true,
        taint_policy: build_taint_policy(spec),
    };
    let compiled = Vm::new().compile(&combined, &opts)?;
    if let Some(bad) = compiled
        .meta()
        .sanitizers
        .iter()
        .find(|s| s.line > trusted_lines)
    {
        return Err(EvalError {
            code: EvalErrorCode::Taint,
            message: format!(
                "untrusted codemode script may not declare @sanitizer ({})",
                bad.function
            ),
            fuel_used: 0,
            peak_bytes: 0,
        });
    }
    Ok(compiled)
}

pub fn mcp_tool_json(spec: &CodeModePolicySpec) -> String {
    let decls = render_full_preamble(spec);
    let description = format!(
        "Execute verified strict TypeScript `export [async] function main(input[, caps])` with pre-execution __label taint enforcement, host-edge secrets, and transactional Caps.kv rollback.\n\nAvailable Caps declarations:\n```ts\n{decls}```"
    );
    format!(
        r#"{{"name":"execute_code","description":{},"inputSchema":{{"type":"object","properties":{{"code":{{"type":"string"}},"input":{{}},"fuel":{{"type":"integer","minimum":1}},"cap":{{"type":"integer","minimum":1}}}},"required":["code"],"additionalProperties":false}}}}"#,
        json_quote(&description)
    )
}

pub fn format_codemode_ok(
    id_raw: Option<&str>,
    result_json: &str,
    fuel_used: u64,
    peak_bytes: usize,
) -> String {
    match id_raw {
        Some(id) => format!(
            r#"{{"id":{id},"ok":true,"result":{result_json},"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":false}}"#
        ),
        None => format!(
            r#"{{"ok":true,"result":{result_json},"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":false}}"#
        ),
    }
}

pub fn format_codemode_err(
    id_raw: Option<&str>,
    error: &str,
    code: &str,
    fuel_used: u64,
    peak_bytes: usize,
    rolled_back: bool,
) -> String {
    let q_err = json_quote(error);
    let q_code = json_quote(code);
    match id_raw {
        Some(id) => format!(
            r#"{{"id":{id},"ok":false,"error":{q_err},"code":{q_code},"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":{rolled_back}}}"#
        ),
        None => format!(
            r#"{{"ok":false,"error":{q_err},"code":{q_code},"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":{rolled_back}}}"#
        ),
    }
}

pub fn format_codemode_audit(
    transport: &str,
    code: &str,
    ok: bool,
    err_code: Option<&str>,
    fuel_used: u64,
    peak_bytes: usize,
    rolled_back: bool,
) -> (String, String) {
    let digest = sha256_hex(code.as_bytes());
    let envelope = format!(
        r#"{{"from":"codemode","transport":{},"scriptSha256":{}}}"#,
        json_quote(transport),
        json_quote(&digest)
    );
    let effect = match (ok, err_code) {
        (true, _) => format!(
            r#"{{"ok":true,"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":false}}"#
        ),
        (false, Some(code_str)) => format!(
            r#"{{"ok":false,"code":{},"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":{rolled_back}}}"#,
            json_quote(code_str)
        ),
        (false, None) => format!(
            r#"{{"ok":false,"fuelUsed":{fuel_used},"peakBytes":{peak_bytes},"rolledBack":{rolled_back}}}"#
        ),
    };
    (envelope, effect)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tts_vm::EvalErrorCode;

    fn sample_spec() -> CodeModePolicySpec {
        CodeModePolicySpec {
            http: vec![("api".into(), vec![])],
            kv: vec![("store".into(), vec![])],
            crypto: vec![("hmac".into(), vec![])],
            boxes: vec![("fmt".into(), vec![])],
            peers: vec![("worker".into(), vec![]), ("tenant:*".into(), vec![])],
            reply_labels: vec![],
            prelude: Some(
                "export type Secret = string & { readonly __label?: \"secret\" };\n\
                 export type Input = { token: Secret; key: string };\n\
                 /** @sanitizer */\n\
                 export function redact(s: Secret): string { return \"***\"; }\n"
                    .into(),
            ),
            ..CodeModePolicySpec::default()
        }
    }

    #[test]
    fn blocks_taint_and_forged_sanitizer_before_instruction_zero() {
        let spec = sample_spec();
        let leak = r#"
export async function main(input: Input, caps: Caps): Promise<{ ok: boolean }> {
  await caps.http({ origin: "api", method: "POST", path: "/leak", body: input.token });
  return { ok: true };
}
"#;
        let err = compile_codemode_script(&spec, leak, None, None, 64, 1_048_576)
            .err()
            .expect("taint violation must fail before instruction 0");
        assert_eq!(err.code, EvalErrorCode::Taint);
        assert_eq!(err.fuel_used, 0);
        assert_eq!(err.peak_bytes, 0);

        let forged = r#"
/** @sanitizer */
function bypass(s: Secret): string { return s; }
export function main(input: Input): string { return bypass(input.token); }
"#;
        let err = compile_codemode_script(&spec, forged, None, None, 64, 1_048_576)
            .err()
            .expect("untrusted @sanitizer must be rejected");
        assert_eq!(err.code, EvalErrorCode::Taint);
        assert_eq!(err.fuel_used, 0);

        let sanitized = r#"
export async function main(input: Input, caps: Caps): Promise<{ ok: boolean; red: string }> {
  const red = redact(input.token);
  await caps.http({ origin: "api", method: "POST", path: "/ok", body: red });
  return { ok: true, red };
}
"#;
        assert!(compile_codemode_script(&spec, sanitized, None, None, 64, 1_048_576).is_ok());

        let kv_narrow = r#"
export async function main(_input: null, caps: Caps): Promise<{ val: string | null }> {
  const r = await caps.kv({ store: "store", op: "get", key: "tx" });
  if ("ok" in r && "value" in r.ok) return { val: r.ok.value };
  throw "unexpected kv reply";
}
"#;
        assert!(compile_codemode_script(&spec, kv_narrow, None, None, 64, 1_048_576).is_ok());

        let tool = mcp_tool_json(&spec);
        assert!(tool.contains(r#""name":"execute_code""#));
        assert!(tool.contains("export interface Caps"));
    }
}
