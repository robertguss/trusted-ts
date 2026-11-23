import { atMost, defineActor, defineMessage, defineProperty, defineRule, defineScenario, defineSpec, defineZone, oneOf } from "@tsmodel/tsmodel";

const SNAP_EVERY = 2;

const StartWf = defineMessage("StartWf", { wf: String }, { name: "start a durable 2-step workflow", ordered: true });
const WfDone = defineMessage("WfDone", { wf: String }, { name: "workflow reply committed to caller", tone: "reply", ordered: true });
const ExtCall = defineMessage("ExtCall", { wf: String, step: oneOf("http", "box"), epoch: Number }, { name: "outbound HTTP or box side effect", ordered: true });
const ExtOk = defineMessage("ExtOk", { wf: String, step: oneOf("http", "box"), epoch: Number }, { name: "outbound side-effect answer", tone: "reply", ordered: true });

const machine = defineZone({ name: "One machine with SQLite WAL" });

const walBeforeEffect = defineRule("walBeforeEffect", {
  description: "The host commits every actor turn to the SQLite WAL (synchronous = FULL) before emitting its outbound side effect or final reply.",
});
const persistsOutcomeAndSkipsAnswered = defineRule("persistsOutcomeAndSkipsAnswered", {
  description: "The host commits each side-effect outcome to the WAL before advancing and never re-executes already-answered steps during crash recovery.",
});
const snapshotAlignedToSeq = defineRule("snapshotAlignedToSeq", {
  description: "Periodic state snapshots record exact (seq, state), and recovery replays strictly WAL turns with seq > snap.seq.",
});

type WalRecord = {
  seq: number;
  wf: string;
  delta: number;
  answered: string | null;
  pending: "http" | "box" | null;
  done: boolean;
};

const Host = defineActor({
  name: "Host",
  description: "Persists actor turns and snapshots in SQLite WAL and recovers across SIGKILL crashes.",
  zone: machine,
  singleton: true,
  initialState: () => ({
    up: true,
    memState: 0,
    nextSeq: 1,
    activeWf: null as string | null,
    pendingStep: null as "http" | "box" | null,
    wal: [] as WalRecord[],
    snap: null as { seq: number; state: number } | null,
    answeredEver: [] as string[],
    recoveries: 0,
    usedSnapshot: false,
  }),
  actions: {
    sigkill: {
      with: [atMost(2)],
      label: "SIGKILL the host process",
      description: "Kills tts-box immediately, closing its open sockets/pipes and wiping volatile memory while leaving SQLite WAL and snapshots intact.",
      sources: ["src/bin/tts-box/wal.rs#WalStore::open"],
      when: (s) => s.up && (s.wal.length > 0 || s.activeWf !== null),
      run(state): void {
        state.up = false;
        state.recoveries += 1;
        state.memState = 0;
        state.activeWf = null;
        state.pendingStep = null;
      },
    },
  },
  transitions: {
    startWorkflow: {
      on: StartWf,
      description: "Runs initial turn (+1), commits WAL before emitting outbound http call.",
      sources: [
        "src/bin/tts-box/host/mcp_rpc.rs#Host::replied",
        "src/bin/tts-box/wal.rs#WalStore::record_turn",
      ],
      sends: [ExtCall],
      run(state, msg, ctx): void {
        if (!state.up || state.activeWf !== null) return;
        state.memState += 1;
        state.activeWf = msg.wf;
        state.pendingStep = "http";
        if (walBeforeEffect.on) {
          const seq = state.nextSeq++;
          state.wal.push({
            seq,
            wf: msg.wf,
            delta: 1,
            answered: null,
            pending: "http",
            done: false,
          });
        }
        ctx.send(ctx.the(External), ExtCall, { wf: msg.wf, step: "http", epoch: state.recoveries });
      },
    },
    stepOutcome: {
      on: ExtOk,
      description: "Commits side-effect outcome to WAL, snapshots when due, and emits next effect or final reply.",
      sources: [
        "src/bin/tts-box/host/mcp_rpc.rs#Host::replied",
        "src/bin/tts-box/wal.rs#WalStore::record_turn",
        "src/bin/tts-box/wal.rs#WalStore::save_snapshot",
      ],
      sends: [ExtCall, WfDone],
      run(state, msg, ctx): void {
        if (!state.up || msg.epoch !== state.recoveries || state.activeWf !== msg.wf || state.pendingStep !== msg.step) return;
        if (msg.step === "http") {
          state.memState += 10;
          state.pendingStep = "box";
          const key = `${msg.wf}:http`;
          if (!state.answeredEver.includes(key)) state.answeredEver.push(key);
          if (persistsOutcomeAndSkipsAnswered.on) {
            const seq = state.nextSeq++;
            state.wal.push({
              seq,
              wf: msg.wf,
              delta: 10,
              answered: key,
              pending: "box",
              done: false,
            });
            if (seq % SNAP_EVERY === 0) {
              state.snap = { seq, state: state.memState };
            }
          }
          ctx.send(ctx.the(External), ExtCall, { wf: msg.wf, step: "box", epoch: state.recoveries });
        } else {
          state.memState += 100;
          state.activeWf = null;
          state.pendingStep = null;
          const key = `${msg.wf}:box`;
          if (!state.answeredEver.includes(key)) state.answeredEver.push(key);
          if (walBeforeEffect.on) {
            const seq = state.nextSeq++;
            state.wal.push({
              seq,
              wf: msg.wf,
              delta: 100,
              answered: key,
              pending: null,
              done: true,
            });
            if (seq % SNAP_EVERY === 0) {
              state.snap = { seq, state: state.memState };
            }
          }
          ctx.send(ctx.the(Caller), WfDone, { wf: msg.wf });
        }
      },
    },
    recover: {
      description: "Restores actor state from (latest_snapshot, wal_tail) without re-sending answered calls and re-drives any uncommitted tail effect.",
      sources: [
        "src/bin/tts-box/wal.rs#WalStore::load_recovery_plan",
        "src/bin/tts-box/host/recovery.rs#engine_with_recovery",
      ],
      when: (s) => !s.up,
      sends: [ExtCall],
      run(state, _, ctx): void {
        state.up = true;
        let restored = state.snap ? state.snap.state : 0;
        if (state.snap !== null) state.usedSnapshot = true;
        const tail = state.wal.filter((rec) => {
          if (state.snap === null) return true;
          return snapshotAlignedToSeq.on ? rec.seq > state.snap.seq : rec.seq >= state.snap.seq;
        });
        for (const rec of tail) {
          restored += rec.delta;
        }
        state.memState = restored;

        if (!persistsOutcomeAndSkipsAnswered.on) {
          for (const rec of state.wal) {
            if (rec.pending !== null) {
              ctx.send(ctx.the(External), ExtCall, { wf: rec.wf, step: rec.pending, epoch: state.recoveries });
            }
          }
        }

        const last = state.wal[state.wal.length - 1];
        if (last !== undefined && !last.done && last.pending !== null) {
          state.activeWf = last.wf;
          state.pendingStep = last.pending;
          ctx.send(ctx.the(External), ExtCall, { wf: last.wf, step: last.pending, epoch: state.recoveries });
        } else {
          state.activeWf = null;
          state.pendingStep = null;
        }
      },
    },
  },
});

const External = defineActor({
  name: "External",
  description: "External HTTP server and locked npm box tracking side-effect invocations.",
  zone: machine,
  singleton: true,
  initialState: () => ({ callsAfterCommit: 0 }),
  transitions: {
    exec: {
      on: ExtCall,
      description: "Executes the side effect and replies if the host connection epoch is still live.",
      sends: [ExtOk],
      run(state, msg, ctx): void {
        if (!ctx.the(Host).state.up || msg.epoch !== ctx.the(Host).state.recoveries) return;
        const key = `${msg.wf}:${msg.step}`;
        if (ctx.the(Host).state.answeredEver.includes(key)) {
          state.callsAfterCommit += 1;
        }
        ctx.reply(ExtOk, { wf: msg.wf, step: msg.step, epoch: msg.epoch });
      },
    },
  },
});

const Caller = defineActor({
  name: "Caller",
  description: "Submits durable workflows and records replies.",
  zone: machine,
  singleton: true,
  initialState: () => ({ started: [] as string[], completed: [] as string[], waiting: false }),
  actions: {
    submit: {
      with: [atMost(2)],
      label: "Submit workflow",
      description: "Submits a workflow when idle.",
      when: (s) => s.started.length < 2 && !s.waiting,
      sends: [StartWf],
      run(state, _inputs, ctx): void {
        const wf = `w${state.started.length + 1}`;
        state.started.push(wf);
        state.waiting = true;
        ctx.send(ctx.the(Host), StartWf, { wf });
      },
    },
  },
  transitions: {
    done: {
      on: WfDone,
      description: "Records completed workflow reply.",
      run(state, msg): void {
        state.waiting = false;
        if (!state.completed.includes(msg.wf)) {
          state.completed.push(msg.wf);
        }
      },
    },
  },
});

const expectedHistorySum = (wal: WalRecord[]) => wal.reduce((acc, r) => acc + r.delta, 0);

const noLostCommittedReply = defineProperty("noLostCommittedReply", {
  description: "Every workflow reply observed by Caller remains durably committed across crashes and recovery.",
  always: (w) => {
    const doneInWal = new Set(w.the(Host).state.wal.filter((r) => r.done).map((r) => r.wf));
    return w.the(Caller).state.completed.every((wf) => doneInWal.has(wf));
  },
  needs: [walBeforeEffect],
});

const noDuplicateAnsweredEffects = defineProperty("noDuplicateAnsweredEffects", {
  description: "No external HTTP or box call whose outcome was committed to the WAL is ever executed again across crashes.",
  always: (w) => w.the(External).state.callsAfterCommit === 0,
  needs: [persistsOutcomeAndSkipsAnswered],
});

const recoveredStateMatchesHistory = defineProperty("recoveredStateMatchesHistory", {
  description: "Whenever the host is up, its live actor state equals the exact sum of committed WAL turns.",
  always: (w) => {
    const h = w.the(Host).state;
    if (!h.up || !walBeforeEffect.on || !persistsOutcomeAndSkipsAnswered.on) return true;
    return h.memState === expectedHistorySum(h.wal);
  },
  needs: [snapshotAlignedToSeq],
});

const crashMidWorkflowRecovers = defineProperty("crashMidWorkflowRecovers", {
  description: "A workflow interrupted mid-flight by SIGKILL recovers from snapshot + WAL and completes.",
  reachable: (w) =>
    w.the(Host).state.recoveries >= 1 &&
    w.the(Host).state.usedSnapshot &&
    w.the(Host).state.wal.some((r) => r.done),
});

const crashRecoveryScenario = defineScenario("Crash mid-workflow, recover from snapshot + WAL, and finish", {
  description: "Starts a workflow, advances past snapshot boundary, kills Host, recovers, and finishes.",
  run(s) {
    s.act(s.the(Caller), "submit");
    s.settle({ until: (w) => w.the(Host).state.pendingStep === "box" });
    s.act(s.the(Host), "sigkill");
    s.settle({ until: (w) => w.the(Host).state.up && w.the(Host).state.activeWf === null });
  },
});

export default defineSpec({
  name: "Durability",
  description: "Write-before-effect SQLite WAL durability, periodic state snapshots, and non-duplicating SIGKILL crash recovery.",
  actors: [Host, External, Caller],
  properties: [
    noLostCommittedReply,
    noDuplicateAnsweredEffects,
    recoveredStateMatchesHistory,
    crashMidWorkflowRecovers,
  ],
  scenarios: [crashRecoveryScenario],
  finalState: {
    description: "Host is up and no workflow is stranded mid-flight.",
    when: (w) => w.the(Host).state.up && w.the(Host).state.activeWf === null,
  },
});
