use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};

use tts_engine::sim::manifest_spec::{JsonVal, parse_json};

pub const DEFAULT_CAP_BYTES: usize = 4_194_304;
pub const DEFAULT_ALLOC_LIMIT: usize = 1_048_576;
pub const DEFAULT_DEPTH_LIMIT: u32 = 10_000;
pub const DEFAULT_FUEL_LIMIT: u64 = 100_000_000;
pub const DEFAULT_JSON_DEPTH: usize = 64;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TaintPolicy {
    pub allow_reply_labels: BTreeSet<String>,
    pub sink_allow_labels: BTreeMap<String, BTreeSet<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaintViolation {
    pub file: String,
    pub line: u32,
    pub col: u32,
    pub sink: String,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalOptions {
    pub cap_bytes: usize,
    pub alloc_limit: usize,
    pub depth_limit: u32,
    pub fuel_limit: u64,
    pub json_depth: usize,
    pub max_result_bytes: usize,
    pub typecheck: bool,
    pub taint_policy: TaintPolicy,
}

impl Default for EvalOptions {
    fn default() -> Self {
        Self {
            cap_bytes: DEFAULT_CAP_BYTES,
            alloc_limit: DEFAULT_ALLOC_LIMIT,
            depth_limit: DEFAULT_DEPTH_LIMIT,
            fuel_limit: DEFAULT_FUEL_LIMIT,
            json_depth: DEFAULT_JSON_DEPTH,
            max_result_bytes: DEFAULT_CAP_BYTES,
            typecheck: true,
            taint_policy: TaintPolicy::default(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvalErrorCode {
    Typecheck,
    Refusal,
    Taint,
    Input,
    Fuel,
    Memory,
    Depth,
    Alloc,
    Runtime,
    Unsupported,
}

impl EvalErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Typecheck => "typecheck",
            Self::Refusal => "refusal",
            Self::Taint => "taint",
            Self::Input => "input",
            Self::Fuel => "fuel",
            Self::Memory => "memory",
            Self::Depth => "depth",
            Self::Alloc => "alloc",
            Self::Runtime => "runtime",
            Self::Unsupported => "unsupported",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalResult {
    pub result_json: String,
    pub fuel_used: u64,
    pub peak_bytes: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EvalError {
    pub code: EvalErrorCode,
    pub message: String,
    pub fuel_used: u64,
    pub peak_bytes: usize,
}

impl fmt::Display for EvalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}

impl std::error::Error for EvalError {}

pub fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn format_eval_outcome(outcome: &Result<EvalResult, EvalError>) -> String {
    match outcome {
        Ok(res) => format!(
            "{{\"ok\":true,\"result\":{},\"fuelUsed\":{},\"peakBytes\":{}}}",
            res.result_json, res.fuel_used, res.peak_bytes
        ),
        Err(err) => format!(
            "{{\"ok\":false,\"error\":{},\"code\":{},\"fuelUsed\":{},\"peakBytes\":{}}}",
            json_quote(&err.message),
            json_quote(err.code.as_str()),
            err.fuel_used,
            err.peak_bytes
        ),
    }
}

fn parse_label_array(val: &JsonVal, field: &str) -> Result<BTreeSet<String>, String> {
    let items = val
        .as_arr()
        .ok_or_else(|| format!("{field} must be an array of strings"))?;
    let mut set = BTreeSet::new();
    for item in items {
        let s = item
            .as_str()
            .ok_or_else(|| format!("{field} entries must be strings"))?;
        if !s.is_empty() {
            set.insert(s.to_string());
        }
    }
    Ok(set)
}

fn parse_pos_u64(val: &JsonVal, field: &str) -> Result<u64, String> {
    val.as_u64()
        .filter(|&n| n > 0)
        .ok_or_else(|| format!("{field} must be a positive integer"))
}

pub fn parse_options_json(json: &str) -> Result<EvalOptions, String> {
    if json.trim().is_empty() {
        return Ok(EvalOptions::default());
    }
    let root = parse_json(json)?;
    if matches!(root, JsonVal::Null) {
        return Ok(EvalOptions::default());
    }
    let JsonVal::Obj(_) = root else {
        return Err("options must be a JSON object".to_string());
    };
    let mut opts = EvalOptions::default();
    if let Some(v) = root.get("capBytes") {
        let n = parse_pos_u64(v, "capBytes")?;
        opts.cap_bytes = usize::try_from(n).map_err(|_| "capBytes out of range".to_string())?;
        opts.max_result_bytes = opts.cap_bytes;
    }
    if let Some(v) = root.get("allocLimit") {
        let n = parse_pos_u64(v, "allocLimit")?;
        opts.alloc_limit = usize::try_from(n).map_err(|_| "allocLimit out of range".to_string())?;
    }
    if let Some(v) = root.get("depthLimit") {
        let n = parse_pos_u64(v, "depthLimit")?;
        opts.depth_limit = u32::try_from(n).map_err(|_| "depthLimit out of range".to_string())?;
    }
    if let Some(v) = root.get("fuelLimit") {
        let n = parse_pos_u64(v, "fuelLimit")?;
        if n > i64::MAX as u64 {
            return Err("fuelLimit out of range".to_string());
        }
        opts.fuel_limit = n;
    }
    if let Some(v) = root.get("jsonDepth") {
        let n = parse_pos_u64(v, "jsonDepth")?;
        opts.json_depth = usize::try_from(n).map_err(|_| "jsonDepth out of range".to_string())?;
    }
    if let Some(v) = root.get("maxResultBytes") {
        let n = parse_pos_u64(v, "maxResultBytes")?;
        opts.max_result_bytes =
            usize::try_from(n).map_err(|_| "maxResultBytes out of range".to_string())?;
    }
    if let Some(v) = root.get("typecheck") {
        opts.typecheck = v
            .as_bool()
            .ok_or_else(|| "typecheck must be a boolean".to_string())?;
    }
    if let Some(v) = root.get("allowReplyLabels") {
        opts.taint_policy.allow_reply_labels = parse_label_array(v, "allowReplyLabels")?;
    }
    if let Some(tp) = root.get("taintPolicy") {
        let JsonVal::Obj(_) = tp else {
            return Err("taintPolicy must be an object".to_string());
        };
        if let Some(v) = tp.get("allowReplyLabels") {
            opts.taint_policy.allow_reply_labels =
                parse_label_array(v, "taintPolicy.allowReplyLabels")?;
        }
        if let Some(sinks) = tp.get("sinkAllowLabels") {
            let JsonVal::Obj(entries) = sinks else {
                return Err("taintPolicy.sinkAllowLabels must be an object".to_string());
            };
            let mut map = BTreeMap::new();
            for (k, v) in entries {
                map.insert(
                    k.clone(),
                    parse_label_array(v, &format!("taintPolicy.sinkAllowLabels.{k}"))?,
                );
            }
            opts.taint_policy.sink_allow_labels = map;
        }
    }
    Ok(opts)
}
