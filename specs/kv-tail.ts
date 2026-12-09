import { atMost, defineActor, defineProperty, defineRule, defineSpec, defineZone } from "@tsmodel/tsmodel";

const restoreTail = defineRule("restoreTail", {
  description: "Redrive delivers the answer saved atomically with the KV mutation.",
});
const ackFence = defineRule("ackFence", {
  description: "The host dispatches effects only after the dedicated writer acknowledges a SQLite commit.",
});

const Host = defineActor({
  name: "Host",
  zone: defineZone({ name: "SQLite host with a dedicated writer" }),
  singleton: true,
  initialState: () => ({
    phase: "ready" as "ready" | "queued" | "committed" | "pending" | "down" | "consumed",
    queued: [] as number[],
    durable: [] as number[],
    acknowledged: [] as number[],
    keyExists: false,
    tail: null as boolean | null,
    delivered: null as boolean | null,
  }),
  actions: {
    enqueue: {
      label: "Queue a turn with putIfAbsent",
      description: "Stages the actor turn and KV mutation for the writer.",
      sources: ["src/bin/tts-box/host/core.rs#Host::enqueue_wal_effect"],
      when: (s) => s.phase === "ready",
      run(s): void {
        s.phase = "queued";
        s.queued.push(1);
      },
    },
    enqueueFollowing: {
      label: "Queue an independent turn behind the pending write",
      description: "Models a second command available to the writer in the same transaction.",
      when: (s) => s.phase === "queued" && s.queued.length === 1,
      run(s): void {
        s.queued.push(2);
      },
    },
    commitInsert: {
      label: "Commit the queued turns in FIFO order",
      description: "The writer coalesces the queued turns and applies putIfAbsent with its saved answer in one transaction.",
      sources: [
        "crates/tts-wal/src/writer.rs#write_commands",
        "crates/tts-wal/src/store.rs#WalStore::commit_batch_with",
      ],
      when: (s) => s.phase === "queued",
      run(s): void {
        s.phase = "committed";
        s.durable = s.queued;
        s.queued = [];
        s.tail = !s.keyExists;
        s.keyExists = true;
      },
    },
    acknowledge: {
      label: "Dispatch the effects of acknowledged turns",
      description: "Makes the committed KV answer and subsequent effects visible after acknowledgment.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::accept_wal_ack"],
      when: (s) => s.phase === "committed" || (!ackFence.on && s.phase === "queued"),
      run(s): void {
        s.acknowledged = s.phase === "committed" ? s.durable : s.queued;
        s.phase = "pending";
        s.delivered = s.tail ?? true;
      },
    },
    crash: {
      label: "Crash the host and writer",
      with: [atMost(2)],
      description: "Lose the queued transactions and volatile replies while preserving any completed transaction.",
      when: (s) => s.phase === "queued" || s.phase === "committed" || s.phase === "pending",
      run(s): void {
        s.phase = "down";
        s.queued = [];
        s.delivered = null;
      },
    },
    redrive: {
      label: "Redrive a committed tail",
      description: "Restore a pending effect and deliver its sequence-matched answer.",
      sources: ["src/bin/tts-box/host/recovery.rs#Host::redrive_pending"],
      when: (s) => s.phase === "down",
      run(s): void {
        s.phase = s.keyExists ? "pending" : "ready";
        if (s.keyExists) s.delivered = restoreTail.on ? s.tail : !s.keyExists;
      },
    },
    consume: {
      label: "Consume the answer",
      description: "Commit the turn that consumes the answer and clear the tail.",
      sources: ["crates/tts-wal/src/store.rs#WalStore::commit_batch_with"],
      when: (s) => s.phase === "pending",
      run(s): void {
        s.phase = "consumed";
        s.tail = null;
      },
    },
  },
});

const durableEffects = defineProperty("durableEffects", {
  description: "Every acknowledged turn is durably committed in FIFO sequence.",
  needs: [ackFence],
  always: (w) => {
    const s = w.the(Host).state;
    return s.acknowledged.every((id, n) => s.durable[n] === id);
  },
});

const exactAnswer = defineProperty("exactAnswer", {
  description: "The answer consumed by the actor reports the original successful insert.",
  always: (w) => {
    const s = w.the(Host).state;
    return s.phase !== "consumed" || (s.delivered === true && s.tail === null);
  },
  needs: [restoreTail],
});

export default defineSpec({
  name: "KV tail recovery",
  actors: [Host],
  properties: [durableEffects, exactAnswer],
  finalState: { description: "The answer is consumed.", when: (w) => w.the(Host).state.phase === "consumed" },
});
