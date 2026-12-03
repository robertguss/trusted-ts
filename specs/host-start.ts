import { defineActor, defineMessage, defineProperty, defineRule, defineScenario, defineSpec, defineZone } from "@tsmodel/tsmodel";

const PROCESSES = 4;
const STDIN_LINES = 1;
const STDOUT_LINES = 1;

const WriteSpawn = defineMessage("WriteSpawn", {}, { name: "write a spawn line" });
const SpawnWritten = defineMessage("SpawnWritten", {}, { name: "the spawn line is in the pipe", tone: "reply" });
const ReadSpawn = defineMessage("ReadSpawn", {}, { name: "read a spawn line" });
const SpawnLine = defineMessage("SpawnLine", {}, { name: "a spawn line", tone: "reply" });
const WriteReply = defineMessage("WriteReply", {}, { name: "write a reply" });
const ReplyWritten = defineMessage("ReplyWritten", {}, { name: "the reply is in the pipe", tone: "reply" });
const ReadReply = defineMessage("ReadReply", {}, { name: "read a reply" });
const ReplyLine = defineMessage("ReplyLine", {}, { name: "a reply", tone: "reply" });

const machine = defineZone({ name: "One machine" });

const readsEachReply = defineRule("readsEachReply", {
  description: "The host reads the reply to one spawn line before it writes the next.",
});

const Kernel = defineActor({
  name: "Kernel",
  description: "Holds the two pipes between the host and the engine. A write to a full pipe waits, and so does a read from an empty one.",
  zone: machine,
  singleton: true,
  initialState: () => ({ stdin: 0, stdout: 0, hostWrites: false, engineReads: false, engineWrites: false, hostReads: false }),
  transitions: {
    writeSpawn: {
      on: WriteSpawn,
      description: "Takes a spawn line into the engine's input pipe, or makes the host wait while the pipe is full.",
      sends: [SpawnWritten, SpawnLine],
      run(state, _msg, ctx): void {
        if (state.engineReads) {
          state.engineReads = false;
          ctx.send(ctx.the(Engine), SpawnLine, {});
          ctx.reply(SpawnWritten, {});
        } else if (state.stdin < STDIN_LINES) {
          state.stdin += 1;
          ctx.reply(SpawnWritten, {});
        } else {
          state.hostWrites = true;
        }
      },
    },
    readSpawn: {
      on: ReadSpawn,
      description: "Gives the engine a spawn line, or makes it wait while the pipe is empty.",
      sends: [SpawnLine, SpawnWritten],
      run(state, _msg, ctx): void {
        if (state.stdin === 0) {
          state.engineReads = true;
          return;
        }
        ctx.reply(SpawnLine, {});
        if (state.hostWrites) {
          state.hostWrites = false;
          ctx.send(ctx.the(Host), SpawnWritten, {});
        } else {
          state.stdin -= 1;
        }
      },
    },
    writeReply: {
      on: WriteReply,
      description: "Takes a reply into the engine's output pipe, or makes the engine wait while the pipe is full.",
      sends: [ReplyWritten, ReplyLine],
      run(state, _msg, ctx): void {
        if (state.hostReads) {
          state.hostReads = false;
          ctx.send(ctx.the(Host), ReplyLine, {});
          ctx.reply(ReplyWritten, {});
        } else if (state.stdout < STDOUT_LINES) {
          state.stdout += 1;
          ctx.reply(ReplyWritten, {});
        } else {
          state.engineWrites = true;
        }
      },
    },
    readReply: {
      on: ReadReply,
      description: "Gives the host a reply, or makes it wait while the pipe is empty.",
      sends: [ReplyLine, ReplyWritten],
      run(state, _msg, ctx): void {
        if (state.stdout === 0) {
          state.hostReads = true;
          return;
        }
        ctx.reply(ReplyLine, {});
        if (state.engineWrites) {
          state.engineWrites = false;
          ctx.send(ctx.the(Engine), ReplyWritten, {});
        } else {
          state.stdout -= 1;
        }
      },
    },
  },
});

const Host = defineActor({
  name: "Host",
  description: "Starts the engine and asks it to spawn every strict process of the manifest.",
  zone: machine,
  singleton: true,
  initialState: () => ({ written: 0, read: 0, waits: "nothing" as "nothing" | "write" | "read" }),
  transitions: {
    writeSpawn: {
      description: "Submits the spawn line of the next process to the in-process engine.",
      sources: ["src/bin/tts-box/host/recovery.rs#engine_with_recovery", "src/bin/tts-box/replay.rs#sync_call"],
      when: (s) => s.waits === "nothing" && s.written < PROCESSES && (!readsEachReply.on || s.read === s.written),
      sends: [WriteSpawn],
      run(state, _, ctx): void {
        state.waits = "write";
        ctx.send(ctx.the(Kernel), WriteSpawn, {});
      },
    },
    spawnWritten: {
      on: SpawnWritten,
      description: "The write returned.",
      sources: ["src/bin/tts-box/host/recovery.rs#engine_with_recovery"],
      run(state): void {
        state.waits = "nothing";
        state.written += 1;
      },
    },
    readReply: {
      description: "Reads the engine's reply to a spawn line.",
      sources: ["src/bin/tts-box/host/recovery.rs#engine_with_recovery", "src/bin/tts-box/replay.rs#sync_call"],
      when: (s) => s.waits === "nothing" && s.read < s.written && (readsEachReply.on || s.written === PROCESSES),
      sends: [ReadReply],
      run(state, _, ctx): void {
        state.waits = "read";
        ctx.send(ctx.the(Kernel), ReadReply, {});
      },
    },
    replyLine: {
      on: ReplyLine,
      description: "The read returned a reply.",
      sources: ["src/bin/tts-box/host/recovery.rs#engine_with_recovery"],
      run(state): void {
        state.waits = "nothing";
        state.read += 1;
      },
    },
  },
});

const Engine = defineActor({
  name: "Engine",
  description: "Reads one request, starts the process and writes one reply before it reads the next request.",
  zone: machine,
  singleton: true,
  initialState: () => ({ started: 0, waits: "nothing" as "nothing" | "read" | "write" }),
  transitions: {
    readSpawn: {
      description: "Reads the next request.",
      sources: ["crates/tts-engine/src/runtime/server.rs#Runtime::run_line_until_idle"],
      when: (s) => s.waits === "nothing",
      sends: [ReadSpawn],
      run(state, _, ctx): void {
        state.waits = "read";
        ctx.send(ctx.the(Kernel), ReadSpawn, {});
      },
    },
    spawnLine: {
      on: SpawnLine,
      description: "Starts the process and writes its reply.",
      sources: ["crates/tts-engine/src/runtime/server.rs#Runtime::spawn"],
      sends: [WriteReply],
      run(state, _msg, ctx): void {
        state.started += 1;
        state.waits = "write";
        ctx.send(ctx.the(Kernel), WriteReply, {});
      },
    },
    replyWritten: {
      on: ReplyWritten,
      description: "The write returned.",
      sources: ["crates/tts-engine/src/runtime/server.rs#Runtime::take_replies"],
      run(state): void {
        state.waits = "nothing";
      },
    },
  },
});

const everyProcessStarts = defineProperty("everyProcessStarts", {
  description: "The host gets the reply to every spawn line.",
  eventually: (w) => w.the(Host).state.read === PROCESSES,
  needs: [readsEachReply],
});

const theHostCanStart = defineProperty("theHostCanStart", {
  description: "Some order of events starts every process.",
  reachable: (w) => w.the(Host).state.read === PROCESSES,
});

const pipesHoldTheirLimit = defineProperty("pipesHoldTheirLimit", {
  description: "No pipe holds more lines than it has room for.",
  always: (w) => w.the(Kernel).state.stdin <= STDIN_LINES && w.the(Kernel).state.stdout <= STDOUT_LINES,
});

const start = defineScenario("The host starts", {
  description: "The host asks for every process and the engine starts each.",
  run(s) {
    s.settle();
  },
});

export default defineSpec({
  name: "Host start",
  description: "How the host asks the engine to start the strict processes over two pipes that hold a bounded number of lines.",
  actors: [Kernel, Host, Engine],
  properties: [everyProcessStarts, theHostCanStart, pipesHoldTheirLimit],
  scenarios: [start],
  finalState: { description: "The host has read every reply.", when: (w) => w.the(Host).state.read === PROCESSES },
});
