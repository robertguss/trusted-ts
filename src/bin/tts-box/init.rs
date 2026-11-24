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

const BASIC_ACTOR: &str = r#"interface State {
  count: number;
}

type Msg =
  | { readonly op: "inc" }
  | { readonly op: "reset" }
  | { readonly op: "status" };

interface CallerIn {
  readonly from: "caller";
  readonly msg: Msg;
}

interface Reply {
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

interface WebhookPayload {
  readonly event: string;
  readonly delayMs?: number;
}

interface ListenIn {
  readonly from: "listen";
  readonly listener: string;
  readonly method: string;
  readonly path: string;
  readonly headers: [string, string][];
  readonly body: WebhookPayload | null;
}

interface State {
  accepted: number;
  lastEvent: string;
}

interface HttpOut {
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
  const rawDelay = msg.body.delayMs;
  const waitMs =
    rawDelay !== undefined &&
    Number.isInteger(rawDelay) &&
    rawDelay >= 1 &&
    rawDelay <= 1000
      ? rawDelay
      : 0;
  if (waitMs > 0) {
    await caps.timer(waitMs);
  }
  const nextAccepted = state.accepted < 1000000000 ? state.accepted + 1 : 1000000000;
  const next: State = { accepted: nextAccepted, lastEvent: msg.body.event };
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

const MCP_ACTOR: &str = r#"interface NoteItem {
  readonly id: number;
  readonly title: string;
}

type ToolCall =
  | { readonly op: "add"; readonly title: string }
  | { readonly op: "list" };

interface CallerIn {
  readonly from: "caller";
  readonly msg: ToolCall;
}

interface State {
  total: number;
  notes: NoteItem[];
}

interface ToolReply {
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
         - `manifest.json`: capability and listener manifest\n\
         - `README.md`: verification and runtime commands\n\n\
         ## Verify\n\n\
         ```sh\n\
         tts check {dir_display}/actor.ts\n\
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

    let (actor_src, manifest_src) = match template {
        Template::Basic => (BASIC_ACTOR, BASIC_MANIFEST),
        Template::Webhook => (WEBHOOK_ACTOR, WEBHOOK_MANIFEST),
        Template::Mcp => (MCP_ACTOR, MCP_MANIFEST),
    };
    let disp = dir.display().to_string();
    let actor_path = dir.join("actor.ts");
    let manifest_path = dir.join("manifest.json");
    let readme_path = dir.join("README.md");
    let readme_src = render_readme(&disp, template);

    fs::create_dir(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    for (path, body) in [
        (&actor_path, actor_src),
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
         \x20 {manifest}\n\
         \x20 {readme}\n\n\
         Next steps:\n\
         \x20 tts check {actor}\n\
         \x20 tts sim --seeds=1..20 {manifest}\n\
         \x20 tts prove {manifest}\n\
         {run_step}",
        tpl = template.as_str(),
        actor = actor_path.display(),
        manifest = manifest_path.display(),
        readme = readme_path.display(),
    ))
}
