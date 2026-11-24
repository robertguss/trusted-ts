//! Strict TypeScript project scaffolder (`tts-box init`, `contract/boxes.md` §1, §3.7).

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Template {
    Basic,
    Webhook,
    Mcp,
}

impl Template {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw {
            "basic" => Ok(Self::Basic),
            "webhook" => Ok(Self::Webhook),
            "mcp" => Ok(Self::Mcp),
            _ => Err(format!(
                "invalid --template {raw:?} (expected basic, webhook or mcp)"
            )),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "basic",
            Self::Webhook => "webhook",
            Self::Mcp => "mcp",
        }
    }
}

fn parse_args(args: &[OsString]) -> Result<(PathBuf, Template), String> {
    let mut dir: Option<PathBuf> = None;
    let mut template: Option<Template> = None;
    for arg in args {
        let s = arg
            .to_str()
            .ok_or_else(|| "init arguments must be valid UTF-8".to_string())?;
        if let Some(val) = s.strip_prefix("--template=") {
            if template.is_some() {
                return Err("--template may not be given twice".to_string());
            }
            template = Some(Template::parse(val)?);
        } else if s.starts_with('-') {
            return Err(format!("unknown init flag {s}"));
        } else if dir.is_some() {
            return Err(format!("unexpected extra argument {s}"));
        } else if s.is_empty() {
            return Err("target directory must not be empty".to_string());
        } else {
            dir = Some(PathBuf::from(s));
        }
    }
    let target = dir.ok_or_else(|| "init requires a target <dir>".to_string())?;
    Ok((target, template.unwrap_or(Template::Basic)))
}

const BASIC_ACTOR: &str = r#"export interface State {
  count: number;
}

export type Msg =
  | { readonly op: "inc" }
  | { readonly op: "reset" }
  | { readonly op: "status" };

export interface CallerIn {
  readonly from: "caller";
  readonly msg: Msg;
}

export interface Reply {
  readonly ok: boolean;
  readonly count: number;
}

export const start: State = { count: 0 };

export function invariant(state: State): boolean {
  return Number.isInteger(state.count) && state.count >= 0 && state.count <= 1000000000;
}

/** Increment, reset, or query a bounded counter actor. */
export function handle(state: State, envelope: CallerIn): [State, { readonly reply: Reply }] {
  if (envelope.msg.op === "inc") {
    const nextCount = state.count < 1000000000 ? state.count + 1 : 1000000000;
    const next: State = { count: nextCount };
    return [next, { reply: { ok: true, count: next.count } }];
  }
  if (envelope.msg.op === "reset") {
    const resetState: State = { count: 0 };
    return [resetState, { reply: { ok: true, count: 0 } }];
  }
  return [state, { reply: { ok: true, count: state.count } }];
}
"#;

const BASIC_ACTOR_TEST: &str = r#"import { type CallerIn, type Msg, type State, handle, invariant } from "./actor.ts";

export function test_counter_transitions_and_invariant(): boolean {
  const s0: State = { count: 0 };
  const ops: Msg[] = [{ op: "inc" }, { op: "inc" }, { op: "status" }];
  const counts = ops.map((op: Msg): number => {
    const env: CallerIn = { from: "caller", msg: op };
    const [nextState, out] = handle(s0, env);
    return invariant(nextState) ? out.reply.count : -1;
  });
  const [s1] = handle(s0, { from: "caller", msg: { op: "inc" } });
  const [s2] = handle(s1, { from: "caller", msg: { op: "reset" } });
  return (
    invariant(s0) &&
    invariant(s1) &&
    invariant(s2) &&
    s1.count === 1 &&
    s2.count === 0 &&
    counts.every((n: number): boolean => n >= 0) &&
    typeof s1.count === "number"
  );
}
"#;

const BASIC_MANIFEST: &str = r#"{
  "processes": [
    {
      "name": "actor",
      "program": "actor.ts",
      "description": "Bounded counter actor"
    }
  ],
  "boxes": []
}
"#;

const WEBHOOK_ACTOR: &str = r#"type TimerAns = { readonly ok: true } | { readonly error: string };

interface Caps {
  timer(afterMs: number): Promise<TimerAns>;
}

export interface WebhookPayload {
  readonly event: string;
  readonly delayMs?: number;
}

export interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: WebhookPayload | null;
}

export interface State {
  accepted: number;
  lastEvent: string;
}

export interface HttpOut {
  readonly reply: {
    readonly status: number;
    readonly json: {
      readonly ok: boolean;
      readonly accepted: number;
      readonly lastEvent: string;
    };
  };
}

export const start: State = { accepted: 0, lastEvent: "none" };

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.accepted) &&
    state.accepted >= 0 &&
    state.accepted <= 1000000000
  );
}

export function clampDelayMs(rawDelay: number | undefined): number {
  return rawDelay !== undefined &&
    Number.isInteger(rawDelay) &&
    rawDelay >= 1 &&
    rawDelay <= 1000
    ? rawDelay
    : 0;
}

export function recordWebhook(state: State, event: string): [State, HttpOut] {
  const nextAccepted = state.accepted < 1000000000 ? state.accepted + 1 : 1000000000;
  const next: State = { accepted: nextAccepted, lastEvent: event };
  return [
    next,
    {
      reply: {
        status: 200,
        json: { ok: true, accepted: next.accepted, lastEvent: next.lastEvent },
      },
    },
  ];
}

/** Verify and record inbound HMAC-authenticated JSON webhooks with optional timer pacing. */
export async function handle(
  state: State,
  msg: ListenIn,
  caps: Caps,
): Promise<[State, HttpOut]> {
  if (msg.method !== "POST" || msg.path !== "/webhook" || msg.body === null) {
    return [
      state,
      {
        reply: {
          status: 400,
          json: { ok: false, accepted: state.accepted, lastEvent: state.lastEvent },
        },
      },
    ];
  }
  const waitMs = clampDelayMs(msg.body.delayMs);
  if (waitMs > 0) {
    await caps.timer(waitMs);
  }
  return recordWebhook(state, msg.body.event);
}
"#;

const WEBHOOK_ACTOR_TEST: &str = r#"import { type State, clampDelayMs, invariant, recordWebhook } from "./actor.ts";

export function test_clamp_delay_and_record_webhook(): boolean {
  const samples: number[] = [-5, 0, 25, 1500];
  const clamped = samples.map((ms: number): number => clampDelayMs(ms));
  const totalWait = clamped.reduce((acc: number, ms: number): number => acc + ms, 0);
  const initial: State = { accepted: 0, lastEvent: "none" };
  const [next, out] = recordWebhook(initial, "deploy");
  return (
    totalWait === 25 &&
    clampDelayMs(undefined) === 0 &&
    invariant(initial) &&
    invariant(next) &&
    out.reply.status === 200 &&
    next.accepted === 1 &&
    typeof next.lastEvent === "string"
  );
}
"#;

const WEBHOOK_MANIFEST: &str = r#"{
  "processes": [
    {
      "name": "actor",
      "program": "actor.ts",
      "description": "HMAC webhook workflow actor",
      "timer": true
    }
  ],
  "listen": [
    {
      "name": "webhook",
      "bind": "127.0.0.1:8080",
      "mode": "http",
      "to": "actor",
      "parse": "json",
      "auth": {
        "type": "hmac-sha256",
        "header": "X-Hub-Signature-256",
        "env": "WEBHOOK_SECRET",
        "prefix": "sha256=",
        "encoding": "hex",
        "stripHeader": true
      }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:9090",
      "mode": "admin"
    }
  ],
  "boxes": []
}
"#;

const MCP_ACTOR: &str = r#"export interface NoteItem {
  readonly id: number;
  readonly title: string;
}

export type ToolCall =
  | { readonly op: "add"; readonly title: string }
  | { readonly op: "list" };

export interface CallerIn {
  readonly from: "caller";
  readonly msg: ToolCall;
}

export interface State {
  total: number;
  notes: NoteItem[];
}

export interface ToolReply {
  readonly ok: boolean;
  readonly total: number;
  readonly notes: NoteItem[];
}

export const start: State = { total: 0, notes: [] };

export function invariant(state: State): boolean {
  return (
    Number.isInteger(state.total) &&
    state.total >= 0 &&
    state.total <= 1000000000 &&
    state.notes.length <= 32 &&
    state.notes.length <= state.total
  );
}

/** Add and list bounded notes exposed as an MCP tool. */
export function handle(
  state: State,
  envelope: CallerIn,
): [State, { readonly reply: ToolReply }] {
  if (envelope.msg.op === "add" && envelope.msg.title.length > 0 && state.total < 1000000000) {
    const nextTotal = state.total + 1;
    const item: NoteItem = { id: nextTotal, title: envelope.msg.title };
    const nextNotes = state.notes.length < 32 ? [...state.notes, item] : state.notes;
    const next: State = { total: nextTotal, notes: nextNotes };
    return [next, { reply: { ok: true, total: next.total, notes: next.notes } }];
  }
  return [state, { reply: { ok: true, total: state.total, notes: state.notes } }];
}
"#;

const MCP_ACTOR_TEST: &str = r#"import { type CallerIn, type NoteItem, type State, handle, invariant } from "./actor.ts";

export function test_add_and_list_notes(): boolean {
  const s0: State = { total: 0, notes: [] };
  const addAlpha: CallerIn = { from: "caller", msg: { op: "add", title: "alpha" } };
  const [s1] = handle(s0, addAlpha);
  const [s2, listed] = handle(s1, { from: "caller", msg: { op: "list" } });
  const titles = listed.reply.notes.map((n: NoteItem): string => n.title);
  return (
    invariant(s0) &&
    invariant(s1) &&
    invariant(s2) &&
    s2.total === 1 &&
    titles.length === 1 &&
    titles[0] === "alpha" &&
    typeof s2.total === "number"
  );
}
"#;

const MCP_MANIFEST: &str = r#"{
  "processes": [
    {
      "name": "actor",
      "program": "actor.ts",
      "description": "Bounded note-taking MCP tool"
    }
  ],
  "listen": [
    {
      "name": "mcp",
      "bind": "127.0.0.1:8080",
      "mode": "mcp",
      "path": "/mcp",
      "auth": {
        "type": "bearer",
        "env": "MCP_TOKEN",
        "stripHeader": true
      }
    },
    {
      "name": "admin",
      "bind": "127.0.0.1:9090",
      "mode": "admin"
    }
  ],
  "boxes": []
}
"#;

fn render_readme(dir_display: &str, template: Template) -> String {
    let run_cmd = match template {
        Template::Basic => format!("tts-box host {dir_display}/manifest.json"),
        Template::Webhook => {
            format!(
                "WEBHOOK_SECRET=change-me tts-box serve --db={dir_display}/state.db {dir_display}/manifest.json"
            )
        }
        Template::Mcp => {
            format!(
                "MCP_TOKEN=change-me tts-box serve --db={dir_display}/state.db {dir_display}/manifest.json"
            )
        }
    };
    format!(
        "# trusted-ts ({tpl} template)\n\n\
         Generated files:\n\
         - `actor.ts`: strict TypeScript actor (`start`, `invariant`, `handle`)\n\
         - `actor.test.ts`: strict TypeScript unit tests (`test_*`)\n\
         - `manifest.json`: capability and listener manifest\n\
         - `README.md`: verification and runtime commands\n\n\
         ## Verify\n\n\
         ```sh\n\
         tts check {dir_display}/actor.ts {dir_display}/actor.test.ts\n\
         tts test {dir_display}/actor.test.ts\n\
         tts sim --seeds=1..20 {dir_display}/manifest.json\n\
         tts prove {dir_display}/manifest.json\n\
         ```\n\n\
         ## Run\n\n\
         ```sh\n\
         {run_cmd}\n\
         ```\n",
        tpl = template.as_str(),
    )
}

pub(super) fn run_cli(args: &[OsString]) -> Result<String, String> {
    let (dir, template) = parse_args(args)?;
    if fs::symlink_metadata(&dir).is_ok() {
        return Err(format!("{}: path already exists", dir.display()));
    }
    let parent = match dir.parent() {
        Some(p) if p.as_os_str().is_empty() => Path::new("."),
        Some(p) => p,
        None => return Err(format!("{}: invalid target directory", dir.display())),
    };
    if !fs::metadata(parent).is_ok_and(|m| m.is_dir()) {
        return Err(format!(
            "{}: parent folder {} does not exist",
            dir.display(),
            parent.display()
        ));
    }

    let (actor_src, actor_test_src, manifest_src) = match template {
        Template::Basic => (BASIC_ACTOR, BASIC_ACTOR_TEST, BASIC_MANIFEST),
        Template::Webhook => (WEBHOOK_ACTOR, WEBHOOK_ACTOR_TEST, WEBHOOK_MANIFEST),
        Template::Mcp => (MCP_ACTOR, MCP_ACTOR_TEST, MCP_MANIFEST),
    };
    let disp = dir.display().to_string();
    let actor_path = dir.join("actor.ts");
    let actor_test_path = dir.join("actor.test.ts");
    let manifest_path = dir.join("manifest.json");
    let readme_path = dir.join("README.md");
    let readme_src = render_readme(&disp, template);

    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (path, body) in [
        (&actor_path, actor_src),
        (&actor_test_path, actor_test_src),
        (&manifest_path, manifest_src),
        (&readme_path, readme_src.as_str()),
    ] {
        if let Err(e) = fs::write(path, body) {
            let _ = fs::remove_dir_all(&dir);
            return Err(format!("{}: {e}", path.display()));
        }
    }

    let run_step = match template {
        Template::Basic => format!("  tts-box host {disp}/manifest.json"),
        Template::Webhook => {
            format!(
                "  WEBHOOK_SECRET=change-me tts-box serve --db={disp}/state.db {disp}/manifest.json"
            )
        }
        Template::Mcp => {
            format!("  MCP_TOKEN=change-me tts-box serve --db={disp}/state.db {disp}/manifest.json")
        }
    };
    Ok(format!(
        "Created {tpl} project in {disp}:\n\
         \x20 {actor}\n\
         \x20 {actor_test}\n\
         \x20 {manifest}\n\
         \x20 {readme}\n\n\
         Next steps:\n\
         \x20 tts check {actor} {actor_test}\n\
         \x20 tts test {actor_test}\n\
         \x20 tts sim --seeds=1..20 {manifest}\n\
         \x20 tts prove {manifest}\n\
         {run_step}",
        tpl = template.as_str(),
        actor = actor_path.display(),
        actor_test = actor_test_path.display(),
        manifest = manifest_path.display(),
        readme = readme_path.display(),
    ))
}
