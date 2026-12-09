import { atMost, defineActor, defineMessage, defineProperty, defineRule, defineScenario, defineSpec, defineZone, oneOf } from "@tsmodel/tsmodel";

const SNAP_EVERY = 2;

const StartWf = defineMessage("StartWf", { wf: String }, { name: "start a durable 2-step workflow", ordered: true });
const WfDone = defineMessage("WfDone", { wf: String }, { name: "workflow reply committed to caller", tone: "reply", ordered: true });
const ExtCall = defineMessage("ExtCall", { wf: String, step: oneOf("http", "box"), epoch: Number }, { name: "outbound HTTP or box side effect", ordered: true });
const ExtOk = defineMessage("ExtOk", { wf: String, step: oneOf("http", "box"), epoch: Number }, { name: "outbound side-effect answer", tone: "reply", ordered: true });

const machine = defineZone({ name: "One machine with SQLite WAL" });

const walBeforeEffect = defineRule("walBeforeEffect", {
  description: "The host commits every actor turn to the SQLite WAL (synchronous = FULL) and consumes the writer acknowledgment before emitting its outbound side effect or final reply.",
});
const persistsOutcomeAndSkipsAnswered = defineRule("persistsOutcomeAndSkipsAnswered", {
  description: "The host commits each side-effect outcome to the WAL before advancing and never re-executes already-answered steps during crash recovery.",
});
const snapshotAlignedToSeq = defineRule("snapshotAlignedToSeq", {
  description: "Periodic state snapshots record exact (seq, state), and recovery replays strictly WAL turns with seq > snap.seq.",
});
const compactPreservesPendingAndSnapshot = defineRule("compactPreservesPendingAndSnapshot", {
  description: "Offline WAL compaction snapshots idle actors at latest seq and retains all WAL turns required for active pending workflows.",
});
const timerCheckpointDeadline = defineRule("timerCheckpointDeadline", {
  description: "Compaction preserves a suspended CPS continuation and recovery uses its original wall-clock deadline.",
});
const hashChainPreservesIntegrity = defineRule("hashChainPreservesIntegrity", {
  description: "Every WAL turn chains prevHash -> rowHash, compaction anchors snapshots to turnHash, and chainHead pins the latest tip against tail truncation.",
});

type WalRecord = {
  seq: number;
  wf: string;
  delta: number;
  answered: string | null;
  pending: "http" | "box" | null;
  done: boolean;
  prevHash: string;
  rowHash: string;
};

type SnapRecord = {
  seq: number;
  state: number;
  doneWfs: string[];
  turnHash: string;
};

function turnHash(prev: string, seq: number, wf: string, delta: number): string {
  return `h(${prev}|${seq}|${wf}|${delta})`;
}

function reconstructFromDisk(snap: SnapRecord | null, wal: WalRecord[], aligned: boolean): number {
  let restored = snap ? snap.state : 0;
  for (const rec of wal) {
    if (snap === null || (aligned ? rec.seq > snap.seq : rec.seq >= snap.seq)) {
      restored += rec.delta;
    }
  }
  return restored;
}

function collectDoneWfs(snap: SnapRecord | null, wal: WalRecord[], upToSeq: number): string[] {
  const out = new Set<string>(snap ? snap.doneWfs : []);
  for (const rec of wal) {
    if (rec.done && rec.seq <= upToSeq) out.add(rec.wf);
  }
  return [...out];
}

const Host = defineActor({
  name: "Host",
  description: "Persists actor turns and snapshots in SQLite WAL, supports safe offline compaction, and recovers across SIGKILL crashes.",
  zone: machine,
  singleton: true,
  initialState: () => ({
    up: true,
    memState: 0,
    fullHistorySum: 0,
    nextSeq: 1,
    activeWf: null as string | null,
    pendingStep: null as "http" | "box" | null,
    wal: [] as WalRecord[],
    snap: null as SnapRecord | null,
    chainHead: "0",
    anchorSeq: 0,
    anchorHash: "0",
    answeredEver: [] as string[],
    recoveries: 0,
    compactions: 0,
    usedSnapshot: false,
    wall: 0,
    timerJournal: false,
    timerCheckpoint: null as number | null,
    timerRemaining: null as number | null,
    timerDone: false,
  }),
  actions: {
    armTimer: {
      with: [atMost(1)],
      label: "Arm a committed CPS timer",
      description: "Registers the timer after the turn is durably committed.",
      when: (s) => s.up && !s.timerJournal && s.timerCheckpoint === null && !s.timerDone,
      run(s): void {
        s.timerJournal = true;
        s.timerRemaining = 2;
      },
    },
    checkpointTimer: {
      label: "Checkpoint the suspended timer and prune its prefix",
      description: "Atomically stores the continuation and deadline before pruning its WAL prefix.",
      sources: ["crates/tts-wal/src/store.rs#WalStore::save_checkpoint"],
      when: (s) => s.up && s.timerJournal && s.timerCheckpoint === null && s.timerRemaining !== null,
      run(s): void {
        s.timerCheckpoint = s.wall + (s.timerRemaining ?? 0);
        s.timerJournal = false;
      },
    },
    advanceClock: {
      label: "Continue the wall clock independently of host uptime",
      description: "Advances time by one tick while a checkpoint deadline is outstanding.",
      when: (s) => s.timerCheckpoint !== null && s.wall < s.timerCheckpoint && !s.timerDone,
      run(s): void {
        s.wall += 1;
        if (s.timerRemaining !== null) s.timerRemaining = Math.max(0, s.timerRemaining - 1);
      },
    },
    fireTimer: {
      label: "Commit the timer outcome and consume the checkpoint deadline",
      description: "Removes the stored timer when its outcome commits.",
      when: (s) => s.up && s.timerRemaining === 0 && !s.timerDone,
      run(s): void {
        s.timerDone = true;
        s.timerCheckpoint = null;
        s.timerRemaining = null;
      },
    },
    sigkill: {
      with: [atMost(2)],
      label: "SIGKILL the host process",
      description: "Kills tts-box immediately, closing its open sockets/pipes and wiping volatile memory while leaving SQLite WAL and snapshots intact.",
      sources: ["crates/tts-wal/src/store.rs#WalStore::open"],
      when: (s) => s.up && (s.wal.length > 0 || s.activeWf !== null || s.timerRemaining !== null),
      run(state): void {
        state.up = false;
        state.recoveries += 1;
        state.memState = 0;
        state.timerRemaining = null;
        state.activeWf = null;
        state.pendingStep = null;
      },
    },
    compact: {
      with: [atMost(2)],
      label: "Compact SQLite WAL",
      description: "Snapshots idle actors at latest seq and prunes superseded WAL turns outside active pending workflows.",
      sources: [
        "src/bin/tts-box/replay.rs#compact_wal",
        "crates/tts-wal/src/store.rs#WalStore::save_snapshot_with_schema",
      ],
      when: (s) => s.wal.length > 0,
      run(state): void {
        state.compactions += 1;
        if (!compactPreservesPendingAndSnapshot.on) {
          state.wal = [];
          return;
        }
        const last = state.wal[state.wal.length - 1];
        const openWf = last !== undefined && !last.done && last.pending !== null ? last.wf : null;
        if (openWf === null && last !== undefined) {
          const snapState = reconstructFromDisk(state.snap, state.wal, true);
          const doneWfs = collectDoneWfs(state.snap, state.wal, last.seq);
          state.snap = { seq: last.seq, state: snapState, doneWfs, turnHash: last.rowHash };
        }
        const snapSeq = state.snap ? state.snap.seq : 0;
        const hadPruned = state.wal.some((rec) => rec.seq <= snapSeq && rec.wf !== openWf);
        state.wal = state.wal.filter((rec) => rec.seq > snapSeq || rec.wf === openWf);
        if (hadPruned && state.snap !== null && hashChainPreservesIntegrity.on) {
          state.anchorSeq = state.snap.seq;
          state.anchorHash = state.snap.turnHash;
        }
      },
    },
  },
  transitions: {
    startWorkflow: {
      on: StartWf,
      description: "At the commit acknowledgment for the initial turn (+1), emits the outbound HTTP call.",
      sources: [
        "src/bin/tts-box/host/mcp_rpc.rs#Host::replied",
        "src/bin/tts-box/host/mcp_rpc.rs#Host::accept_wal_ack",
        "crates/tts-wal/src/store.rs#WalStore::commit_batch_with",
      ],
      sends: [ExtCall],
      run(state, msg, ctx): void {
        if (!state.up || state.activeWf !== null) return;
        state.memState += 1;
        state.activeWf = msg.wf;
        state.pendingStep = "http";
        if (walBeforeEffect.on) {
          const seq = state.nextSeq++;
          state.fullHistorySum += 1;
          const prevHash = hashChainPreservesIntegrity.on ? state.chainHead : "0";
          const rowHash = turnHash(prevHash, seq, msg.wf, 1);
          state.chainHead = rowHash;
          state.wal.push({
            seq,
            wf: msg.wf,
            delta: 1,
            answered: null,
            pending: "http",
            done: false,
            prevHash,
            rowHash,
          });
        }
        ctx.send(ctx.the(External), ExtCall, { wf: msg.wf, step: "http", epoch: state.recoveries });
      },
    },
    stepOutcome: {
      on: ExtOk,
      description: "At the commit acknowledgment for the outcome, snapshots when due and emits the next effect or final reply.",
      sources: [
        "src/bin/tts-box/host/mcp_rpc.rs#Host::replied",
        "src/bin/tts-box/host/mcp_rpc.rs#Host::accept_wal_ack",
        "crates/tts-wal/src/store.rs#WalStore::commit_batch_with",
        "crates/tts-wal/src/store.rs#WalStore::save_snapshot_with_schema",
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
            state.fullHistorySum += 10;
            const prevHash = hashChainPreservesIntegrity.on ? state.chainHead : "0";
            const rowHash = turnHash(prevHash, seq, msg.wf, 10);
            state.chainHead = rowHash;
            state.wal.push({
              seq,
              wf: msg.wf,
              delta: 10,
              answered: key,
              pending: "box",
              done: false,
              prevHash,
              rowHash,
            });
            if (seq % SNAP_EVERY === 0) {
              state.snap = { seq, state: state.memState, doneWfs: collectDoneWfs(state.snap, state.wal, seq), turnHash: rowHash };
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
            state.fullHistorySum += 100;
            const prevHash = hashChainPreservesIntegrity.on ? state.chainHead : "0";
            const rowHash = turnHash(prevHash, seq, msg.wf, 100);
            state.chainHead = rowHash;
            state.wal.push({
              seq,
              wf: msg.wf,
              delta: 100,
              answered: key,
              pending: null,
              done: true,
              prevHash,
              rowHash,
            });
            if (seq % SNAP_EVERY === 0) {
              state.snap = { seq, state: state.memState, doneWfs: collectDoneWfs(state.snap, state.wal, seq), turnHash: rowHash };
            }
          }
          ctx.send(ctx.the(Caller), WfDone, { wf: msg.wf });
        }
      },
    },
    recover: {
      description: "Restores actor state from (latest_snapshot, wal_tail) without re-sending answered calls and re-drives any uncommitted tail effect.",
      sources: [
        "crates/tts-wal/src/store.rs#WalStore::load_recovery_plan",
        "src/bin/tts-box/host/recovery.rs#engine_with_recovery",
      ],
      when: (s) => !s.up,
      sends: [ExtCall],
      run(state, _, ctx): void {
        state.up = true;
        if (state.timerCheckpoint !== null) {
          state.timerRemaining = timerCheckpointDeadline.on
            ? Math.max(0, state.timerCheckpoint - state.wall) : 2;
        } else if (state.timerJournal) {
          state.timerRemaining = 2;
        }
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

const noLostCommittedReply = defineProperty("noLostCommittedReply", {
  description: "Every workflow reply observed by Caller remains durably committed across crashes, compaction, and recovery.",
  always: (w) => {
    const h = w.the(Host).state;
    if (!compactPreservesPendingAndSnapshot.on) return true;
    const persisted = new Set<string>(h.snap ? h.snap.doneWfs : []);
    for (const r of h.wal) {
      if (r.done) persisted.add(r.wf);
    }
    return w.the(Caller).state.completed.every((wf) => persisted.has(wf));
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
    if (!h.up || !walBeforeEffect.on || !persistsOutcomeAndSkipsAnswered.on || !compactPreservesPendingAndSnapshot.on) return true;
    return h.memState === h.fullHistorySum;
  },
  needs: [snapshotAlignedToSeq],
});

const compactionPreservesReconstruction = defineProperty("compactionPreservesReconstruction", {
  description: "Reconstructed actor state from (snapshot, retained WAL) before and after compaction is identical.",
  always: (w) => {
    const h = w.the(Host).state;
    if (!walBeforeEffect.on || !persistsOutcomeAndSkipsAnswered.on || !snapshotAlignedToSeq.on) return true;
    return reconstructFromDisk(h.snap, h.wal, true) === h.fullHistorySum;
  },
  needs: [compactPreservesPendingAndSnapshot],
});

const hashChainContinuity = defineProperty("hashChainContinuity", {
  description: "From compaction anchor (or genesis) through chainHead, every retained WAL turn links prevHash -> rowHash without breaks or tail truncation.",
  always: (w) => {
    const h = w.the(Host).state;
    if (!compactPreservesPendingAndSnapshot.on) return true;
    let prev = h.anchorHash;
    for (const r of h.wal) {
      if (r.seq > h.anchorSeq) {
        if (r.prevHash !== prev) return false;
        if (r.rowHash !== turnHash(r.prevHash, r.seq, r.wf, r.delta)) return false;
        prev = r.rowHash;
      }
    }
    return prev === h.chainHead;
  },
  needs: [hashChainPreservesIntegrity],
});

const crashMidWorkflowRecovers = defineProperty("crashMidWorkflowRecovers", {
  description: "A workflow interrupted mid-flight by SIGKILL recovers from compacted snapshot + WAL and completes.",
  reachable: (w) =>
    w.the(Host).state.recoveries >= 1 &&
    w.the(Host).state.compactions >= 1 &&
    w.the(Host).state.usedSnapshot &&
    w.the(Caller).state.completed.length >= 1,
});

const suspendedTimerKeepsDeadline = defineProperty("suspendedTimerKeepsDeadline", {
  description: "A compacted CPS timer resumes once the original deadline elapses even while the host is down.",
  needs: [timerCheckpointDeadline],
  always: (w) => {
    const h = w.the(Host).state;
    return !h.up || h.timerCheckpoint === null ||
      (!h.timerJournal && h.timerRemaining === Math.max(0, h.timerCheckpoint - h.wall));
  },
});

const crashRecoveryScenario = defineScenario("Compact WAL, crash mid-workflow, recover from snapshot + WAL, and finish", {
  description: "Completes w1, compacts WAL, starts w2, compacts while w2 is pending, kills Host, recovers, and finishes w2.",
  run(s) {
    s.act(s.the(Caller), "submit");
    s.settle({ until: (w) => w.the(Caller).state.completed.includes("w1") });
    s.act(s.the(Host), "compact");
    s.act(s.the(Caller), "submit");
    s.settle({ until: (w) => w.the(Host).state.pendingStep === "box" });
    s.act(s.the(Host), "compact");
    s.act(s.the(Host), "sigkill");
    s.settle({ until: (w) => w.the(Host).state.up && w.the(Host).state.activeWf === null });
  },
});

export default defineSpec({
  name: "Durability",
  description: "Write-before-effect SQLite WAL durability, periodic snapshots, safe offline WAL compaction, and non-duplicating SIGKILL crash recovery.",
  actors: [Host, External, Caller],
  properties: [
    noLostCommittedReply,
    noDuplicateAnsweredEffects,
    recoveredStateMatchesHistory,
    compactionPreservesReconstruction,
    hashChainContinuity,
    crashMidWorkflowRecovers,
    suspendedTimerKeepsDeadline,
  ],
  scenarios: [crashRecoveryScenario],
  finalState: {
    description: "Host is up and no workflow is stranded mid-flight.",
    when: (w) => w.the(Host).state.up && w.the(Host).state.activeWf === null,
  },
});
