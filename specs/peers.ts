import { atMost, defineActor, defineMessage, defineProperty, defineRule, defineScenario, defineSpec, defineZone, oneOf } from "@tsmodel/tsmodel";

const MAX_DEPTH = 2;
const modes = oneOf("wait_tenant", "loop", "stop_tenant", "async_cycle");
const outcomes = oneOf("ok", "depth_exceeded", "peer_ended", "peer_busy");

const SendCaller = defineMessage("SendCaller", { reqId: String, mode: modes }, { name: "caller sends a request", ordered: true });
const CallerReply = defineMessage("CallerReply", { reqId: String, outcome: outcomes }, { name: "host replies to caller", tone: "reply", ordered: true });
const RunTurn = defineMessage("RunTurn", { frameId: Number, depth: Number, mode: modes }, { name: "engine runs a turn", ordered: true });
const KillTenant = defineMessage("KillTenant", {}, { name: "host sends op stop to reclaim tenant", ordered: true });
const TurnPeer = defineMessage("TurnPeer", { frameId: Number, mode: modes }, { name: "process returns a peer ask", tone: "reply", ordered: true });
const TurnReply = defineMessage("TurnReply", { frameId: Number, outcome: outcomes }, { name: "process returns reply", tone: "reply", ordered: true });
const TurnStop = defineMessage("TurnStop", { frameId: Number }, { name: "tenant returns stop and reclaims its slot", tone: "reply", ordered: true });

const machine = defineZone({ name: "One machine" });

const boundsPeerDepth = defineRule("boundsPeerDepth", {
  description: "The host caps peer call-chain depth and returns depth_exceeded instead of growing without bound.",
});
const failsConcurrentFramesOnStop = defineRule("failsConcurrentFramesOnStop", {
  description: "When a tenant stops itself, any concurrent open peer frames on that tenant fail with peer_ended.",
});

const rejectsAsyncAncestor = defineRule("rejectsAsyncAncestor", {
  description: "A peer call targeting an active async ancestor immediately receives peer_busy.",
});

type FrameRec = {
  parent: { kind: "caller"; reqId: string } | { kind: "peer"; parentFrame: number };
  onTenant: boolean;
  depth: number;
  mode: "wait_tenant" | "loop" | "stop_tenant" | "async_cycle";
};

type AsyncQueues = {
  active: [number, number];
  waiting: [number[], number[]];
  frames: Record<string, FrameRec>;
};

const actorOf = (frame: FrameRec): 0 | 1 => frame.onTenant ? 1 : 0;

function hasSuspendedAncestor(state: AsyncQueues, id: number, actor: 0 | 1): boolean {
  for (let hops = 0; hops <= MAX_DEPTH; ++hops) {
    const frame = state.frames[String(id)];
    if (frame === undefined) return false;
    if (actorOf(frame) === actor && state.active[actor] === id) return true;
    if (frame.parent.kind === "caller") return false;
    id = frame.parent.parentFrame;
  }
  return false;
}

const Host = defineActor({
  name: "Host",
  description: "Routes caller and multi-hop strict peer frames and reclaims stopped pool actors.",
  zone: machine,
  singleton: true,
  initialState: () => ({
    nextFrame: 1,
    maxSeenDepth: 0,
    tenantLive: false,
    frames: {} as Record<string, FrameRec>,
    active: [0, 0] as [number, number],
    waiting: [[], []] as [number[], number[]],
    asyncWaits: 0,
    asyncCyclesRejected: 0,
  }),
  transitions: {
    callerSend: {
      on: SendCaller,
      description: "Opens a root caller frame on the router process.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::asked", "src/bin/tts-box/host/calls.rs#Host::deliver", "src/bin/tts-box/router.rs#Router::queue_actor_frame"],
      sends: [RunTurn],
      run(state, msg, ctx): void {
        const id = state.nextFrame++;
        state.frames[String(id)] = {
          parent: { kind: "caller", reqId: msg.reqId },
          onTenant: false,
          depth: 0,
          mode: msg.mode,
        };
        if (msg.mode === "async_cycle") {
          if (state.active[0] !== 0) {
            state.waiting[0].push(id);
            state.asyncWaits++;
            return;
          }
          state.active[0] = id;
        }
        ctx.send(ctx.the(Engine), RunTurn, { frameId: id, depth: 0, mode: msg.mode });
      },
    },
    turnPeer: {
      on: TurnPeer,
      description: "Handles `{ peer: { to, msg, tag } }`, enforcing MAX_PEER_DEPTH and spawning tenant pool instances on demand.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::peer_call", "src/bin/tts-box/router.rs#Router::open_peer_frame", "src/bin/tts-box/router.rs#Router::has_suspended_ancestor"],
      sends: [RunTurn, TurnReply],
      run(state, msg, ctx): void {
        const cur = state.frames[String(msg.frameId)];
        if (cur === undefined) return;
        const nextDepth = cur.depth + 1;
        if (boundsPeerDepth.on && nextDepth > MAX_DEPTH) {
          ctx.send(ctx.the(Host), TurnReply, { frameId: msg.frameId, outcome: "depth_exceeded" });
          return;
        }
        const async = msg.mode === "async_cycle";
        const target = async && cur.onTenant ? 0 : 1;
        if (async && rejectsAsyncAncestor.on && hasSuspendedAncestor(state, msg.frameId, target)) {
          state.asyncCyclesRejected++;
          ctx.send(ctx.the(Host), TurnReply, { frameId: msg.frameId, outcome: "peer_busy" });
          return;
        }
        if (!async) state.tenantLive = true;
        if (nextDepth > state.maxSeenDepth) state.maxSeenDepth = nextDepth;
        const childId = state.nextFrame++;
        state.frames[String(childId)] = {
          parent: { kind: "peer", parentFrame: msg.frameId },
          onTenant: target === 1,
          depth: nextDepth,
          mode: msg.mode,
        };
        if (async) {
          if (state.active[target] !== 0) {
            state.waiting[target].push(childId);
            return;
          }
          state.active[target] = childId;
        }
        ctx.send(ctx.the(Engine), RunTurn, { frameId: childId, depth: nextDepth, mode: msg.mode });
      },
    },
    turnReply: {
      on: TurnReply,
      description: "Completes a frame and propagates its outcome up the call tree to the parent peer or root caller.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::complete_frame", "src/bin/tts-box/router.rs#Router::take_frame", "src/bin/tts-box/router.rs#Router::next_actor_frame"],
      sends: [CallerReply, TurnReply, RunTurn],
      run(state, msg, ctx): void {
        const cur = state.frames[String(msg.frameId)];
        if (cur === undefined) return;
        delete state.frames[String(msg.frameId)];
        if (cur.mode === "async_cycle") {
          const actor = actorOf(cur);
          const next = state.waiting[actor].shift() ?? 0;
          state.active[actor] = next;
          if (next !== 0) {
            const frame = state.frames[String(next)]!;
            ctx.send(ctx.the(Engine), RunTurn, { frameId: next, depth: frame.depth, mode: frame.mode });
          }
        }
        if (cur.parent.kind === "caller") {
          ctx.send(ctx.the(Caller), CallerReply, { reqId: cur.parent.reqId, outcome: msg.outcome });
        } else {
          ctx.send(ctx.the(Host), TurnReply, { frameId: cur.parent.parentFrame, outcome: msg.outcome });
        }
      },
    },
    turnStop: {
      on: TurnStop,
      description: "Handles `{ stop: <value> }` on a tenant pool actor, answering its frame, sending op stop, and failing concurrent tenant frames.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::stop_actor", "src/bin/tts-box/router.rs#Router::reclaim_pool_actor"],
      sends: [CallerReply, TurnReply, KillTenant],
      run(state, msg, ctx): void {
        const cur = state.frames[String(msg.frameId)];
        if (cur === undefined) return;
        delete state.frames[String(msg.frameId)];
        state.tenantLive = false;
        ctx.send(ctx.the(Engine), KillTenant, {});
        if (cur.parent.kind === "caller") {
          ctx.send(ctx.the(Caller), CallerReply, { reqId: cur.parent.reqId, outcome: "ok" });
        } else {
          ctx.send(ctx.the(Host), TurnReply, { frameId: cur.parent.parentFrame, outcome: "ok" });
        }
        if (failsConcurrentFramesOnStop.on) {
          for (const [otherKey, other] of Object.entries(state.frames)) {
            if (other.onTenant && other.mode !== "async_cycle") {
              delete state.frames[otherKey];
              if (other.parent.kind === "caller") {
                ctx.send(ctx.the(Caller), CallerReply, { reqId: other.parent.reqId, outcome: "peer_ended" });
              } else {
                ctx.send(ctx.the(Host), TurnReply, { frameId: other.parent.parentFrame, outcome: "peer_ended" });
              }
            }
          }
        }
      },
    },
  },
});

const Engine = defineActor({
  name: "Engine",
  description: "Executes strict router and tenant turns, holding paused tenant turns until they settle or are stopped.",
  zone: machine,
  singleton: true,
  initialState: () => ({ pausedTenant: [] as number[] }),
  transitions: {
    runTurn: {
      on: RunTurn,
      description: "Returns a peer ask, pauses a tenant turn awaiting an external ask, or returns a tenant stop.",
      sends: [TurnPeer, TurnStop],
      run(state, msg, ctx): void {
        if (msg.mode === "async_cycle") {
          ctx.reply(TurnPeer, { frameId: msg.frameId, mode: "async_cycle" });
        } else if (msg.mode === "loop") {
          ctx.reply(TurnPeer, { frameId: msg.frameId, mode: "loop" });
        } else if (msg.depth === 0) {
          ctx.reply(TurnPeer, { frameId: msg.frameId, mode: msg.mode });
        } else if (msg.mode === "stop_tenant") {
          ctx.reply(TurnStop, { frameId: msg.frameId });
        } else {
          state.pausedTenant.push(msg.frameId);
        }
      },
    },
    finishPaused: {
      description: "A paused tenant turn receives its box/http answer and replies ok while still live.",
      when: (s) => s.pausedTenant.length > 0,
      sends: [TurnReply],
      run(state, _, ctx): void {
        const frameId = state.pausedTenant.shift()!;
        ctx.send(ctx.the(Host), TurnReply, { frameId, outcome: "ok" });
      },
    },
    killTenant: {
      on: KillTenant,
      description: "Engine processes op stop on the tenant, dropping any paused turn on it.",
      sources: ["crates/tts-engine/src/runtime/server.rs#Runtime::stop"],
      run(state): void {
        state.pausedTenant = [];
      },
    },
  },
});

const Caller = defineActor({
  name: "Caller",
  description: "External caller sending requests to the router.",
  zone: machine,
  singleton: true,
  initialState: () => ({
    sent: [] as string[],
    replies: {} as Record<string, string[]>,
    family: "" as "" | "sync" | "async",
  }),
  actions: {
    sendWaitTenant: {
      when: (state) => state.family !== "async",
      with: [atMost(1)],
      label: "Send a multi-hop peer request that pauses on tenant",
      description: "Caller invokes router -> tenant (pauses across an ask) -> reply.",
      sends: [SendCaller],
      run(state, _inputs, ctx): void {
        state.family = "sync";
        const reqId = ctx.fresh("req");
        state.sent.push(reqId);
        ctx.send(ctx.the(Host), SendCaller, { reqId, mode: "wait_tenant" });
      },
    },
    sendLoop: {
      when: (state) => state.family !== "async",
      with: [atMost(1)],
      label: "Send a cyclic peer request",
      description: "Caller invokes a mutually recursive peer cycle.",
      sends: [SendCaller],
      run(state, _inputs, ctx): void {
        state.family = "sync";
        const reqId = ctx.fresh("req");
        state.sent.push(reqId);
        ctx.send(ctx.the(Host), SendCaller, { reqId, mode: "loop" });
      },
    },
    sendAsyncCycle: {
      when: (state) => state.family === "",
      with: [atMost(1)],
      label: "Send a serial async peer cycle",
      description: "Queues another root trigger if the first async peer cycle has an active frame.",
      sends: [SendCaller],
      run(state, _inputs, ctx): void {
        state.family = "async";
        for (let i = 0; i < 2; ++i) {
          const reqId = ctx.fresh("req");
          state.sent.push(reqId);
          ctx.send(ctx.the(Host), SendCaller, { reqId, mode: "async_cycle" });
        }
      },
    },
    sendStopTenant: {
      when: (state) => state.family !== "async",
      with: [atMost(1)],
      label: "Send a request whose tenant self-stops",
      description: "Caller invokes router -> tenant `{ stop }`.",
      sends: [SendCaller],
      run(state, _inputs, ctx): void {
        state.family = "sync";
        const reqId = ctx.fresh("req");
        state.sent.push(reqId);
        ctx.send(ctx.the(Host), SendCaller, { reqId, mode: "stop_tenant" });
      },
    },
  },
  transitions: {
    reply: {
      on: CallerReply,
      description: "Caller receives the final reply.",
      run(state, msg): void {
        (state.replies[msg.reqId] ??= []).push(msg.outcome);
      },
    },
  },
});

const repliesOf = (w: { the(actor: typeof Caller): { state: { sent: string[]; replies: Record<string, string[]> } } }) => {
  const { sent, replies } = w.the(Caller).state;
  return sent.map((id) => replies[id] ?? []);
};

const depthBounded = defineProperty("depthBounded", {
  description: `Peer call depth never exceeds ${MAX_DEPTH}.`,
  always: (w) => w.the(Host).state.maxSeenDepth <= MAX_DEPTH,
  needs: [boundsPeerDepth],
});

const everyCallerRequestSettlesOnce = defineProperty("everyCallerRequestSettlesOnce", {
  description: "Every caller request receives exactly one reply, even when a sibling tenant turn self-stops.",
  leadsTo: {
    whenever: (w) => repliesOf(w).some((r) => r.length === 0),
    then: (w) => repliesOf(w).every((r) => r.length === 1),
  },
  needs: [failsConcurrentFramesOnStop, rejectsAsyncAncestor],
});

const asyncCycleSettles = defineProperty("asyncCycleSettles", {
  description: "Queued async cycles each settle with peer_busy after rejecting the call back to the active ancestor.",
  reachable: (w) => w.the(Host).state.asyncWaits > 0
    && w.the(Host).state.asyncCyclesRejected === 2
    && repliesOf(w).filter((r) => r.length === 1 && r[0] === "peer_busy").length === 2,
});

const singleActiveAsyncFrame = defineProperty("singleActiveAsyncFrame", {
  description: "An async frame is either active or waiting once, with at most one active frame per actor.",
  always: (w) => {
    const state = w.the(Host).state;
    return Object.entries(state.frames).every(([id, frame]) => {
      if (frame.mode !== "async_cycle") return true;
      const actor = actorOf(frame);
      const locations = [state.active[actor], ...state.waiting[actor]];
      return locations.filter((frameId) => frameId === Number(id)).length === 1;
    });
  },
});

const multiHopWorks = defineProperty("multiHopWorks", {
  description: "A multi-hop peer call completes with ok.",
  reachable: (w) => repliesOf(w).some((r) => r.includes("ok")),
});

const loopStoppedByDepth = defineProperty("loopStoppedByDepth", {
  description: "A cyclic peer loop terminates with depth_exceeded.",
  reachable: (w) => repliesOf(w).some((r) => r.includes("depth_exceeded")),
});

const concurrentStopFailsSibling = defineProperty("concurrentStopFailsSibling", {
  description: "A tenant self-stop fails a concurrent sibling peer frame with peer_ended.",
  reachable: (w) => repliesOf(w).some((r) => r.includes("peer_ended")),
});

const peerFlow = defineScenario("Multi-hop peer call and cyclic bound", {
  description: "Router delegates to a pool tenant, and a cyclic call stops at MAX_DEPTH.",
  run(s) {
    s.act(s.the(Caller), "sendWaitTenant");
    s.act(s.the(Caller), "sendLoop");
    s.settle();
  },
});

export default defineSpec({
  name: "Peers",
  description: "Multi-hop strict peer call trees, on-demand tenant pool lifecycle, and call-depth enforcement.",
  actors: [Host, Engine, Caller],
  properties: [
    depthBounded,
    everyCallerRequestSettlesOnce,
    asyncCycleSettles,
    singleActiveAsyncFrame,
    multiHopWorks,
    loopStoppedByDepth,
    concurrentStopFailsSibling,
  ],
  scenarios: [peerFlow],
  finalState: {
    description: "Every sent request has settled with one reply.",
    when: (w) => repliesOf(w).every((r) => r.length === 1),
  },
});
