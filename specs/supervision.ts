import { atMost, defineActor, defineMessage, defineProperty, defineRule, defineScenario, defineSpec, defineZone, oneOf } from "@tsmodel/tsmodel";

const WAITING = 2;
const MAX_RESTARTS = 2;
const MAX_ORPHANS = 8;
const MAX_TIMEOUTS = 3;

const Ask = defineMessage("Ask", { tag: String }, { name: "an ask for the supervised box", ordered: true });
const Answer = defineMessage("Answer", { tag: String, body: oneOf("ok", "too_large", "timeout", "box_dead", "box_busy") }, { name: "the answer to an ask", tone: "reply", ordered: true });
const Call = defineMessage("Call", { tag: String }, { name: "a call to the box", ordered: true });
const BoxOk = defineMessage("BoxOk", { tag: String }, { name: "a result from the box", tone: "reply", ordered: true });
const BoxTooLarge = defineMessage("BoxTooLarge", { tag: String }, { name: "an oversized result", tone: "reply", ordered: true });
const Ping = defineMessage("Ping", { seq: Number }, { ordered: true });
const Pong = defineMessage("Pong", { seq: Number }, { tone: "reply", ordered: true });
const Crashed = defineMessage("Crashed", {}, { name: "the box exited or failed", ordered: true });
const Revive = defineMessage("Revive", {}, { name: "start a fresh box in a new scope", ordered: true });

const machine = defineZone({ name: "One machine" });

const answersOpenOnCrash = defineRule("answersOpenOnCrash", {
  description: "The host answers every open ask when the box crashes or is killed, never replaying calls.",
});
const capsRestartsInWindow = defineRule("capsRestartsInWindow", {
  description: "The host trips to permanent box_dead once maxRestarts crashes occur inside the window.",
});
const verifiesStampBeforeRestart = defineRule("verifiesStampBeforeRestart", {
  description: "The host re-verifies the box's .stamp against lockfile before starting a replacement box.",
});

type Supervision = {
  alive: boolean;
  due: boolean;
  permanent: boolean;
  restarts: number;
  open: string[];
  cancelled: string[];
  consecutiveTimeouts: number;
  ping: number;
  nextPing: number;
};

function crash(state: Supervision, fail: (tag: string) => void): void {
  state.alive = false;
  state.cancelled = [];
  state.consecutiveTimeouts = 0;
  state.ping = 0;
  if (answersOpenOnCrash.on) {
    for (const tag of state.open) fail(tag);
    state.open = [];
  }
  state.permanent ||= capsRestartsInWindow.on && state.restarts >= MAX_RESTARTS;
  state.due = !state.permanent;
}

function takeResult(state: Supervision, tag: string): boolean {
  const cancelled = state.cancelled.indexOf(tag);
  if (cancelled >= 0) {
    state.cancelled.splice(cancelled, 1);
    return false;
  }
  const open = state.open.indexOf(tag);
  if (open < 0) return false;
  state.open.splice(open, 1);
  return true;
}

const Host = defineActor({
  name: "Host",
  description: "Supervises a locked box with bounded exponential backoff and pre-restart stamp checks.",
  zone: machine,
  singleton: true,
  initialState: () => ({
    alive: true,
    due: false,
    permanent: false,
    restarts: 0,
    tampered: false,
    startedTampered: false,
    open: [] as string[],
    cancelled: [] as string[],
    consecutiveTimeouts: 0,
    ping: 0,
    nextPing: 1,
  }),
  actions: {
    corruptStamp: {
      with: [atMost(1)],
      label: "Tamper with .stamp on disk while down",
      description: "The box folder's .stamp is modified while the box is awaiting restart.",
      sources: ["src/bin/tts-box/supervise.rs#stamp_matches"],
      when: (s) => !s.alive && s.due && !s.tampered,
      run(state): void {
        state.tampered = true;
      },
    },
  },
  transitions: {
    ask: {
      on: Ask,
      description: "Forwards an ask to a live box, or answers box_dead / box_busy immediately.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::ask"],
      sends: [Answer, Call],
      run(state, msg, ctx): void {
        if (!state.alive) return ctx.reply(Answer, { tag: msg.tag, body: "box_dead" });
        if (state.open.length >= WAITING) return ctx.reply(Answer, { tag: msg.tag, body: "box_busy" });
        state.open.push(msg.tag);
        ctx.send(ctx.the(Box), Call, { tag: msg.tag });
      },
    },
    boxOk: {
      on: BoxOk,
      description: "Delivers the box's ok result to the strict process.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::answered"],
      sends: [Answer],
      run(state, msg, ctx): void {
        if (!state.alive || !takeResult(state, msg.tag)) return;
        state.consecutiveTimeouts = 0;
        ctx.send(ctx.the(Engine), Answer, { tag: msg.tag, body: "ok" });
      },
    },
    boxTooLarge: {
      on: BoxTooLarge,
      description: "Settles the matching ask with too_large and leaves its siblings open.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::answered"],
      sends: [Answer],
      run(state, msg, ctx): void {
        if (!state.alive || !takeResult(state, msg.tag)) return;
        ctx.send(ctx.the(Engine), Answer, { tag: msg.tag, body: "too_large" });
      },
    },
    crashed: {
      on: Crashed,
      description: "Marks the box dead, fails open asks, and schedules a backoff restart within maxRestarts.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::kill", "src/bin/tts-box/supervise.rs#Supervisor::on_death"],
      sends: [Answer],
      run(state, _msg, ctx): void {
        if (state.alive) crash(state, (tag) => ctx.send(ctx.the(Engine), Answer, { tag, body: "box_dead" }));
      },
    },
    pong: {
      on: Pong,
      description: "Clears the matching liveness probe.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::answered"],
      run(state, msg): void {
        if (state.ping === msg.seq) state.ping = 0;
      },
    },
    pingExpired: {
      description: "The liveness probe expires and the host ends the box.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::expire_boxes"],
      when: (s) => s.alive && s.ping !== 0,
      sends: [Answer],
      run(state, _, ctx): void {
        crash(state, (tag) => ctx.send(ctx.the(Engine), Answer, { tag, body: "box_dead" }));
      },
    },
    expire: {
      description: "Settles one expired ask and sends a probe unless the box exceeded its cancellation budget.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::expire_boxes", "src/bin/tts-box/host/calls.rs#Host::cancel_box_call"],
      when: (s) => s.alive && s.open.length > 0,
      sends: [Answer, Ping],
      run(state, _, ctx): void {
        const tag = state.open.shift()!;
        ctx.send(ctx.the(Engine), Answer, { tag, body: "timeout" });
        state.cancelled.push(tag);
        state.consecutiveTimeouts += 1;
        if (state.consecutiveTimeouts >= MAX_TIMEOUTS || state.cancelled.length > MAX_ORPHANS) {
          return crash(state, (tag) => ctx.send(ctx.the(Engine), Answer, { tag, body: "box_dead" }));
        }
        if (state.ping === 0) {
          state.ping = state.nextPing++;
          ctx.send(ctx.the(Box), Ping, { seq: state.ping });
        }
      },
    },
    restart: {
      description: "Backoff elapsed: verifies .stamp == lockfile and spawns a fresh box in a new scope.",
      sources: [
        "src/bin/tts-box/host/calls.rs#Host::restart_boxes",
        "src/bin/tts-box/supervise.rs#Supervisor::take_ready",
        "src/bin/tts-box/supervise.rs#stamp_matches",
      ],
      when: (s) => s.due && !s.alive,
      sends: [Revive],
      run(state, _, ctx): void {
        state.due = false;
        if (verifiesStampBeforeRestart.on && state.tampered) {
          state.permanent = true;
          return;
        }
        if (state.tampered) state.startedTampered = true;
        state.restarts += 1;
        state.alive = true;
        ctx.send(ctx.the(Box), Revive, {});
      },
    },
  },
});

const Box = defineActor({
  name: "Box",
  description: "A supervised box process that may answer calls, hang, or crash.",
  zone: machine,
  singleton: true,
  initialState: () => ({ up: true }),
  actions: {
    crash: {
      with: [atMost(3)],
      label: "Crash the box",
      description: "The box exits unexpectedly.",
      when: (s) => s.up,
      sends: [Crashed],
      run(state, _inputs, ctx): void {
        state.up = false;
        ctx.send(ctx.the(Host), Crashed, {});
      },
    },
  },
  transitions: {
    call: {
      on: Call,
      description: "Answers the call if still up.",
      sends: [BoxOk],
      run(state, msg, ctx): void {
        if (state.up) ctx.reply(BoxOk, { tag: msg.tag });
      },
    },
    oversized: {
      on: Call,
      fair: false,
      description: "Reports an oversized result without ending the box.",
      sends: [BoxTooLarge],
      run(state, msg, ctx): void {
        if (state.up) ctx.reply(BoxTooLarge, { tag: msg.tag });
      },
    },
    ping: {
      on: Ping,
      sends: [Pong],
      description: "Answers a liveness probe if responsive.",
      run(state, msg, ctx): void {
        if (state.up) ctx.reply(Pong, { seq: msg.seq });
      },
    },
    hang: {
      on: Call,
      fair: false,
      description: "Drops the call so only deadline expiry or crash settles it.",
      run(): void {},
    },
    revive: {
      on: Revive,
      description: "A fresh box process starts.",
      run(state): void {
        state.up = true;
      },
    },
  },
});

const Engine = defineActor({
  name: "Engine",
  description: "Strict process issuing asks to the supervised box.",
  zone: machine,
  singleton: true,
  initialState: () => ({
    asked: [] as string[],
    answers: {} as Record<string, number>,
    gotOk: false,
  }),
  actions: {
    ask: {
      with: [atMost(3)],
      label: "Ask the supervised box",
      description: "Strict process sends an ask.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::replied"],
      sends: [Ask],
      run(state, _inputs, ctx): void {
        const tag = ctx.fresh("tag");
        state.asked.push(tag);
        ctx.send(ctx.the(Host), Ask, { tag });
      },
    },
  },
  transitions: {
    answer: {
      on: Answer,
      description: "Receives the ask answer.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::answer"],
      run(state, msg): void {
        state.answers[msg.tag] = (state.answers[msg.tag] ?? 0) + 1;
      state.gotOk ||= msg.body === "ok";
      },
    },
  },
});

const answersOf = (w: { the(actor: typeof Engine): { state: { asked: string[]; answers: Record<string, number> } } }) => {
  const { asked, answers } = w.the(Engine).state;
  return asked.map((tag) => answers[tag] ?? 0);
};

const atMostOneAnswer = defineProperty("atMostOneAnswer", {
  description: "No ask ever receives more than one answer across crashes and restarts.",
  always: (w) => answersOf(w).every((got) => got <= 1),
});

const everyAskAnswered = defineProperty("everyAskAnswered", {
  description: "Every ask is answered once, even when the box crashes or hangs.",
  leadsTo: {
    whenever: (w) => answersOf(w).some((got) => got === 0),
    then: (w) => answersOf(w).every((got) => got === 1),
  },
  needs: [answersOpenOnCrash],
});

const restartsBounded = defineProperty("restartsBounded", {
  description: `The host never restarts the box more than ${MAX_RESTARTS} times in the window.`,
  always: (w) => w.the(Host).state.restarts <= MAX_RESTARTS,
  needs: [capsRestartsInWindow],
});

const neverRevivesTamperedStamp = defineProperty("neverRevivesTamperedStamp", {
  description: "The host never restarts a box after its .stamp on disk has been tampered with.",
  always: (w) => !w.the(Host).state.startedTampered,
  needs: [verifiesStampBeforeRestart],
});

const boxRecoversAndAnswers = defineProperty("boxRecoversAndAnswers", {
  description: "A box can crash, restart, and answer a later ask with ok.",
  reachable: (w) =>
    w.the(Host).state.restarts >= 1 && w.the(Engine).state.gotOk,
});

const circuitBreakerTrips = defineProperty("circuitBreakerTrips", {
  description: "Repeated crashes trip the circuit breaker to permanent death.",
  reachable: (w) => w.the(Host).state.permanent && !w.the(Host).state.tampered,
});

const tamperedRestartBlocked = defineProperty("tamperedRestartBlocked", {
  description: "Tampering with .stamp blocks restart and trips permanent death.",
  reachable: (w) => w.the(Host).state.tampered && w.the(Host).state.permanent && !w.the(Host).state.alive,
});

const recoveryScenario = defineScenario("Crash, backoff restart, and answer", {
  description: "The box crashes, restarts after backoff, and answers an ask.",
  run(s) {
    s.act(s.the(Box), "crash");
    s.settle({ until: (w) => w.the(Host).state.alive && w.the(Host).state.restarts === 1 });
    s.act(s.the(Engine), "ask");
    s.settle({ until: (w) => w.the(Engine).state.answers["tag-1"] !== undefined });
  },
});

export default defineSpec({
  name: "Supervision",
  description: "Bounded exponential-backoff box supervision with non-replay of open asks, circuit breaking, and pre-restart stamp verification.",
  actors: [Host, Box, Engine],
  properties: [
    atMostOneAnswer,
    everyAskAnswered,
    restartsBounded,
    neverRevivesTamperedStamp,
    boxRecoversAndAnswers,
    circuitBreakerTrips,
    tamperedRestartBlocked,
  ],
  scenarios: [recoveryScenario],
  finalState: {
    description: "No pending backoff and every ask has settled.",
    when: (w) => !w.the(Host).state.due && answersOf(w).every((got) => got === 1),
  },
});
