import { defineActor, defineProperty, defineRule, defineScenario, defineSpec, defineZone } from "@tsmodel/tsmodel";

const REQUESTS = 9;
const PIPE = 1;
const ROOM = 2;
const MAILBOX = 1;
const WAITING = 1;
const HELD = ROOM - 1 + PIPE + PIPE + MAILBOX + PIPE + WAITING;

type Line = "message" | "answer";
type Reply = "reply" | "ask";

const machine = defineZone({ name: "One machine" });

const buffersItsWrites = defineRule("buffersItsWrites", {
  description: "The host keeps a line for the engine in its own memory while the pipe is full, and goes on reading.",
});
const room = defineRule("room", {
  description: "The host reads the caller only while it holds fewer than a fixed number of lines for the engine.",
});
const theCallerReads = defineRule("theCallerReads", {
  description: "The caller reads replies while it still has requests to write. The host asks this of its caller and cannot make it so.",
});

type State = {
  unwritten: number;
  requests: number;
  pending: Line[];
  input: Line[];
  mailbox: Line[];
  writing: Reply | null;
  output: Reply[];
  open: number;
  saying: boolean;
  replies: number;
  got: number;
};

const free = (s: State) => !s.saying && (buffersItsWrites.on || s.pending.length === 0);

function write(state: State, line: Reply): void {
  if (state.output.length < PIPE) state.output.push(line);
  else state.writing = line;
}

const Machine = defineActor({
  name: "Machine",
  description: "The caller, the host, the engine, one box and the four pipes between caller, host and engine. One step is one system call or one turn.",
  zone: machine,
  singleton: true,
  initialState: (): State => ({ unwritten: REQUESTS, requests: 0, pending: [], input: [], mailbox: [], writing: null, output: [], open: 0, saying: false, replies: 0, got: 0 }),
  transitions: {
    callerWrites: {
      description: "The caller writes a request. The write waits while the pipe is full.",
      when: (s) => s.unwritten > 0 && s.requests < PIPE,
      run(state): void {
        state.unwritten -= 1;
        state.requests += 1;
      },
    },
    callerReads: {
      description: "The caller reads a reply.",
      when: (s) => s.replies > 0 && (theCallerReads.on || s.unwritten === 0),
      run(state): void {
        state.replies -= 1;
        state.got += 1;
      },
    },
    hostReadsCaller: {
      description: "The host reads every request in the pipe and keeps a line for the engine for each.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::serve", "src/bin/tts-box/host/mcp_rpc.rs#Host::asked"],
      when: (s) => free(s) && s.requests > 0 && (!room.on || s.pending.length < ROOM),
      run(state): void {
        for (; state.requests > 0; state.requests -= 1) state.pending.push("message");
      },
    },
    hostFlushes: {
      description: "The host ingests a line it kept into the in-process engine mailbox.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::drive_engine_once", "crates/tts-engine/src/runtime/server.rs#Runtime::ingest_line"],
      when: (s) => !s.saying && s.pending.length > 0 && s.input.length < PIPE,
      run(state): void {
        state.input.push(state.pending.shift()!);
      },
    },
    hostReadsEngine: {
      description: "The host reads a line of the engine. A reply goes to the caller, and that write waits while the pipe is full. An ask goes to the box, or is answered at once when the box is busy.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::replied", "src/bin/tts-box/host/calls.rs#Host::ask"],
      when: (s) => free(s) && s.output.length > 0,
      run(state): void {
        if (state.output.shift() === "reply") {
          if (state.replies < PIPE) state.replies += 1;
          else state.saying = true;
        } else if (state.open >= WAITING) state.pending.push("answer");
        else state.open += 1;
      },
    },
    hostSays: {
      description: "The caller's pipe has room again, and the host's write of a reply returns.",
      sources: ["src/bin/tts-box/host/core.rs#Host::write_stdout_line"],
      when: (s) => s.saying && s.replies < PIPE,
      run(state): void {
        state.saying = false;
        state.replies += 1;
      },
    },
    boxAnswers: {
      description: "An open ask ends: the box answered, or its deadline passed, or the box ended.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::answered", "src/bin/tts-box/host/calls.rs#Host::expire_boxes"],
      when: (s) => free(s) && s.open > 0,
      run(state): void {
        state.open -= 1;
        state.pending.push("answer");
      },
    },
    engineReads: {
      description: "The engine reads a line into a mailbox.",
      sources: ["crates/tts-engine/src/runtime/server.rs#Runtime::ingest_line", "crates/tts-engine/src/runtime/server.rs#Runtime::send"],
      when: (s) => s.writing === null && s.input.length > 0 && s.mailbox.length < MAILBOX,
      run(state): void {
        state.mailbox.push(state.input.shift()!);
      },
    },
    engineReplies: {
      description: "A strict process takes a turn and ends the request with a reply.",
      sources: ["crates/tts-engine/src/runtime/sched.rs#Process::advance"],
      when: (s) => s.writing === null && s.mailbox.length > 0,
      run(state): void {
        state.mailbox.shift();
        write(state, "reply");
      },
    },
    engineAsks: {
      fair: false,
      description: "A strict process takes a turn on a caller's message and asks its box.",
      sources: ["crates/tts-engine/src/runtime/sched.rs#Process::advance"],
      when: (s) => s.writing === null && s.mailbox[0] === "message",
      run(state): void {
        state.mailbox.shift();
        write(state, "ask");
      },
    },
    engineWrites: {
      description: "The host drains the engine's buffered replies.",
      sources: ["crates/tts-engine/src/runtime/server.rs#Runtime::take_replies"],
      when: (s) => s.writing !== null && s.output.length < PIPE,
      run(state): void {
        state.output.push(state.writing!);
        state.writing = null;
      },
    },
  },
});

const everyRequestAnswered = defineProperty("everyRequestAnswered", {
  description: "The caller gets a reply to every request.",
  eventually: (w) => w.the(Machine).state.got === REQUESTS,
  needs: [buffersItsWrites, theCallerReads],
});

const theHostHoldsLittle = defineProperty("theHostHoldsLittle", {
  description: `The host never holds more than ${HELD} lines for the engine, however many requests the caller writes.`,
  always: (w) => w.the(Machine).state.pending.length <= HELD,
  needs: [room],
});

const theHostCanHoldThatMuch = defineProperty("theHostCanHoldThatMuch", {
  description: `The host can hold ${HELD} lines for the engine.`,
  reachable: (w) => w.the(Machine).state.pending.length === HELD,
});

const theHostCanWaitOnItsCaller = defineProperty("theHostCanWaitOnItsCaller", {
  description: "The host can wait in a write of a reply.",
  reachable: (w) => w.the(Machine).state.saying,
});

const served = defineScenario("The host serves its caller", {
  description: "The caller writes its requests and gets a reply to each.",
  run(s) {
    s.settle();
  },
});

export default defineSpec({
  name: "Flow",
  description: "How lines flow between a caller, the host and the engine over pipes that hold a bounded number of lines, with a strict process that may ask a box.",
  actors: [Machine],
  properties: [everyRequestAnswered, theHostHoldsLittle, theHostCanHoldThatMuch, theHostCanWaitOnItsCaller],
  scenarios: [served],
  finalState: { description: "The caller has every reply.", when: (w) => w.the(Machine).state.got === REQUESTS },
});
