import {
  extractField,
  isValidSlug,
  parseSmallSeverity,
  slaMsForSeverity,
  type BoardCmd,
  type BoardReply,
  type InternalNote,
  type TicketStatus,
} from "./lib/triage.ts";

type PendingKind = "caller" | "listen";

type Pending = {
  tag: number;
  channel: PendingKind;
  project: string;
  action: string;
  severity: number;
};

type State = {
  totalRequests: number;
  routedPeers: number;
  slaTimersFired: number;
  nextTag: number;
  pending: Pending[];
};

type CallerCmd =
  | { op: "create"; project: string; title: string; severity: number; note?: InternalNote }
  | { op: "advance"; project: string; id: number; to: TicketStatus }
  | { op: "list"; project: string }
  | { op: "schedule_sla"; project: string; severity: number }
  | { op: "status" };

type In =
  | { from: "caller"; msg: CallerCmd }
  | {
      from: "listen";
      listener: string;
      method: string;
      path: string;
      headers: [string, string][];
      body: string;
    }
  | { from: "peer"; tag: number; ok: BoardReply }
  | { from: "peer"; tag: number; error: string }
  | { from: "timer"; tag: number }
  | { from: "timer"; tag: number; error: string };

type HttpResponse = {
  status: number;
  json: {
    ok: boolean;
    error?: string;
    project?: string;
    board?: BoardReply;
    totalRequests?: number;
    routedPeers?: number;
    slaTimersFired?: number;
    slaMs?: number;
  };
};

type CallerReply = {
  ok: boolean;
  error?: string;
  project?: string;
  board?: BoardReply;
  totalRequests?: number;
  routedPeers?: number;
  slaTimersFired?: number;
  slaMs?: number;
};

type Out =
  | { reply: CallerReply }
  | { reply: HttpResponse }
  | { peer: { to: string; msg: BoardCmd; tag: number } }
  | { timer: { afterMs: number; tag: number } };

export const start: State = {
  totalRequests: 0,
  routedPeers: 0,
  slaTimersFired: 0,
  nextTag: 1,
  pending: [],
};

export function invariant(state: State): boolean {
  return (
    state.totalRequests >= 0 &&
    state.routedPeers >= 0 &&
    state.slaTimersFired >= 0 &&
    state.nextTag >= 1 &&
    state.totalRequests <= 1000000000 &&
    state.routedPeers <= state.totalRequests &&
    state.slaTimersFired <= state.totalRequests &&
    state.nextTag <= 1000000001 &&
    state.pending.length <= 8
  );
}

function takePending(state: State, tag: number): Pending | null {
  let found: Pending | null = null;
  const kept: Pending[] = [];
  for (const item of state.pending) {
    if (found === null && item.tag === tag) {
      found = item;
    } else {
      kept.push(item);
    }
  }
  state.pending = kept;
  return found;
}

function asPeerEnvelope(m: {
  from: "peer";
  tag: number;
  ok?: BoardReply;
  error?: string;
}): { ok?: BoardReply; error?: string } {
  return m;
}

function asTimerEnvelope(m: { from: "timer"; tag: number; error?: string }): { error?: string } {
  return m;
}

function respondFor(channel: PendingKind, status: number, body: CallerReply): Out {
  if (channel === "listen") {
    return { reply: { status, json: body } };
  }
  return { reply: body };
}

function routeToBoard(
  state: State,
  channel: PendingKind,
  project: string,
  action: string,
  cmd: BoardCmd,
): [State, Out] {
  if (!isValidSlug(project)) {
    return [state, respondFor(channel, 400, { ok: false, error: "invalid_project_slug" })];
  }
  if (state.pending.length >= 8) {
    return [state, respondFor(channel, 503, { ok: false, error: "desk_busy" })];
  }
  if (state.routedPeers + 1 > state.totalRequests || state.nextTag >= 1000000000) {
    return [state, respondFor(channel, 503, { ok: false, error: "counter_limit" })];
  }
  const tag = state.nextTag;
  state.nextTag += 1;
  state.routedPeers += 1;
  state.pending.push({ tag, channel, project, action, severity: 0 });
  return [state, { peer: { to: `board:${project}`, msg: cmd, tag } }];
}

function handleListen(
  state: State,
  method: string,
  path: string,
  body: string,
): [State, Out] {
  if (method === "GET" && path === "/health") {
    return [
      state,
      {
        reply: {
          status: 200,
          json: {
            ok: true,
            totalRequests: state.totalRequests,
            routedPeers: state.routedPeers,
            slaTimersFired: state.slaTimersFired,
          },
        },
      },
    ];
  }
  if (path.startsWith("/projects/")) {
    const rest = path.slice(10);
    const slash = rest.indexOf("/");
    const project = slash === -1 ? rest : rest.slice(0, slash);
    const suffix = slash === -1 ? "" : rest.slice(slash);
    if (method === "GET" && (suffix === "" || suffix === "/tasks")) {
      return routeToBoard(state, "listen", project, "list", { op: "list" });
    }
    if (method === "POST" && suffix === "/tasks") {
      const title = extractField(body, "title");
      const severity = parseSmallSeverity(extractField(body, "severity"));
      return routeToBoard(state, "listen", project, "create", {
        op: "create",
        title,
        severity,
      });
    }
  }
  return [state, { reply: { status: 404, json: { ok: false, error: "not_found" } } }];
}

export function handle(state: State, msg: In): [State, Out] {
  if (msg.from === "caller") {
    if (state.totalRequests + 1 > 1000000000) {
      return [state, { reply: { ok: false, error: "counter_limit" } }];
    }
    state.totalRequests += 1;
    const cmd = msg.msg;
    switch (cmd.op) {
      case "create": {
        if (!isValidSlug(cmd.project)) {
          return [state, { reply: { ok: false, error: "invalid_project_slug" } }];
        }
        if (state.pending.length >= 8) {
          return [state, { reply: { ok: false, error: "desk_busy" } }];
        }
        if (state.routedPeers + 1 > state.totalRequests || state.nextTag + 1 > 1000000001) {
          return [state, { reply: { ok: false, error: "counter_limit" } }];
        }
        const tag = state.nextTag;
        state.nextTag += 1;
        state.routedPeers += 1;
        state.pending.push({
          tag,
          channel: "caller",
          project: cmd.project,
          action: "create",
          severity: 0,
        });
        const boardCmd: BoardCmd =
          cmd.note !== undefined
            ? {
                op: "create",
                title: cmd.title,
                severity: cmd.severity,
                note: cmd.note,
              }
            : {
                op: "create",
                title: cmd.title,
                severity: cmd.severity,
              };
        return [state, { peer: { to: `board:${cmd.project}`, msg: boardCmd, tag } }];
      }
      case "advance":
        return routeToBoard(state, "caller", cmd.project, "advance", {
          op: "advance",
          id: cmd.id,
          to: cmd.to,
        });
      case "list":
        return routeToBoard(state, "caller", cmd.project, "list", { op: "list" });
      case "schedule_sla": {
        if (!isValidSlug(cmd.project)) {
          return [state, { reply: { ok: false, error: "invalid_project_slug" } }];
        }
        if (state.pending.length >= 8 || state.nextTag >= 1000000000) {
          return [state, { reply: { ok: false, error: "desk_busy" } }];
        }
        const tag = state.nextTag;
        const afterMs = slaMsForSeverity(cmd.severity);
        state.nextTag += 1;
        state.pending.push({
          tag,
          channel: "caller",
          project: cmd.project,
          action: "sla",
          severity: afterMs,
        });
        return [state, { timer: { afterMs, tag } }];
      }
      default: {
        return [
          state,
          {
            reply: {
              ok: true,
              totalRequests: state.totalRequests,
              routedPeers: state.routedPeers,
              slaTimersFired: state.slaTimersFired,
            },
          },
        ];
      }
    }
  }

  if (msg.from === "listen") {
    if (state.totalRequests + 1 > 1000000000) {
      return [state, { reply: { status: 503, json: { ok: false, error: "counter_limit" } } }];
    }
    state.totalRequests += 1;
    return handleListen(state, msg.method, msg.path, msg.body);
  }

  if (msg.from === "peer") {
    const entry = takePending(state, msg.tag);
    const channel: PendingKind = entry !== null ? entry.channel : "caller";
    const project = entry !== null ? entry.project : "unknown";
    const peerEnv = asPeerEnvelope(msg);
    if (peerEnv.error !== undefined) {
      return [state, respondFor(channel, 502, { ok: false, error: peerEnv.error, project })];
    }
    if (peerEnv.ok === undefined) {
      return [state, respondFor(channel, 502, { ok: false, error: "missing_peer_ok", project })];
    }
    const status = peerEnv.ok.ok ? 200 : 400;
    return [state, respondFor(channel, status, { ok: peerEnv.ok.ok, project, board: peerEnv.ok })];
  }

  // msg.from === "timer"
  const entry = takePending(state, msg.tag);
  const channel: PendingKind = entry !== null ? entry.channel : "caller";
  const project = entry !== null ? entry.project : "unknown";
  const timerEnv = asTimerEnvelope(msg);
  if (timerEnv.error !== undefined) {
    return [state, respondFor(channel, 500, { ok: false, error: timerEnv.error, project })];
  }
  if (state.slaTimersFired + 1 <= state.totalRequests) {
    state.slaTimersFired += 1;
  }
  const slaMs = entry !== null ? entry.severity : 0;
  return [
    state,
    respondFor(channel, 200, {
      ok: true,
      project,
      slaMs,
      slaTimersFired: state.slaTimersFired,
    }),
  ];
}
