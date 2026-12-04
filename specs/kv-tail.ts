import { atMost, defineActor, defineProperty, defineRule, defineSpec, defineZone } from "@tsmodel/tsmodel";

const restoreTail = defineRule("restoreTail", {
  description: "Redrive delivers the answer saved atomically with the KV mutation.",
});

const Host = defineActor({
  name: "Host",
  zone: defineZone({ name: "SQLite host" }),
  singleton: true,
  initialState: () => ({
    phase: "ready" as "ready" | "pending" | "down" | "consumed",
    keyExists: false,
    tail: null as boolean | null,
    delivered: null as boolean | null,
  }),
  actions: {
    commitInsert: {
      label: "Commit the insert",
      description: "Commit the effect and apply putIfAbsent with the answer in the same transaction.",
      sources: ["crates/tts-wal/src/store.rs#WalStore::commit_batch_with"],
      when: (s) => s.phase === "ready",
      run(s): void {
        s.phase = "pending";
        s.tail = !s.keyExists;
        s.keyExists = true;
        s.delivered = s.tail;
      },
    },
    crash: {
      label: "Crash the host",
      with: [atMost(2)],
      description: "Lose the in-memory answer after the insert commits.",
      when: (s) => s.phase === "pending",
      run(s): void {
        s.phase = "down";
        s.delivered = null;
      },
    },
    redrive: {
      label: "Redrive the tail",
      description: "Restore the pending effect and deliver its sequence-matched answer.",
      sources: ["src/bin/tts-box/host/recovery.rs#Host::redrive_pending"],
      when: (s) => s.phase === "down",
      run(s): void {
        s.phase = "pending";
        s.delivered = restoreTail.on ? s.tail : !s.keyExists;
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
  properties: [exactAnswer],
  finalState: { description: "The answer is consumed.", when: (w) => w.the(Host).state.phase === "consumed" },
});
