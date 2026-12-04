import { atMost, defineActor, defineMessage, defineProperty, defineRule, defineScenario, defineSpec, defineZone, oneOf } from "@tsmodel/tsmodel";

const WAITING = 2;

const Ask = defineMessage("Ask", { tag: String }, { name: "an ask for the box", ordered: true });
const Answer = defineMessage("Answer", { tag: String, body: oneOf("ok", "timeout", "box_dead", "box_busy") }, { name: "the answer to an ask", tone: "reply", ordered: true });
const Call = defineMessage("Call", { id: Number }, { name: "a call", ordered: true });
const Result = defineMessage("Result", { id: Number }, { name: "a result", tone: "reply", ordered: true });
const BadResult = defineMessage("BadResult", { id: Number }, { name: "a line with a call's number and no result", ordered: true });
const Garbage = defineMessage("Garbage", {}, { name: "a line that is not an answer", ordered: true });
const Closed = defineMessage("Closed", {}, { name: "the end of the box's output", ordered: true });

const machine = defineZone({ name: "One machine" });

const deadlines = defineRule("deadlines", {
  description: "The host answers an ask that passed its deadline with timeout and ends the box.",
});
const keepsTheAsk = defineRule("keepsTheAsk", {
  description: "The host keeps an ask whose line names it and holds no result, so that ending the box answers it.",
});
const forgetsTheAnswered = defineRule("forgetsTheAnswered", {
  description: "The host forgets an ask once it has passed its result on.",
});

type Open = { open: Record<string, string>; alive: boolean };
type Said = (tag: string, body: "ok" | "timeout" | "box_dead" | "box_busy") => void;

function end(state: Open, say: Said): void {
  state.alive = false;
  for (const id of Object.keys(state.open)) say(state.open[id]!, "box_dead");
  state.open = {};
}

const Host = defineActor({
  name: "Host",
  description: "Passes each ask of a strict process to its box and each answer back.",
  zone: machine,
  singleton: true,
  initialState: () => ({ open: {} as Record<string, string>, alive: true, next: 1 }),
  transitions: {
    ask: {
      on: Ask,
      description: "Calls the box, or answers at once for a box that is dead or busy.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::ask"],
      sends: [Answer, Call],
      run(state, msg, ctx): void {
        if (!state.alive) return ctx.reply(Answer, { tag: msg.tag, body: "box_dead" });
        if (Object.keys(state.open).length >= WAITING) return ctx.reply(Answer, { tag: msg.tag, body: "box_busy" });
        state.open[String(state.next)] = msg.tag;
        ctx.send(ctx.the(Box), Call, { id: state.next });
        state.next += 1;
      },
    },
    result: {
      on: Result,
      description: "Passes a result to its asker, or ends a box that answers a call nobody made.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::answered"],
      sends: [Answer],
      run(state, msg, ctx): void {
        if (!state.alive) return;
        const say: Said = (tag, body) => ctx.send(ctx.the(Engine), Answer, { tag, body });
        const tag = state.open[String(msg.id)];
        if (tag === undefined) return end(state, say);
        if (forgetsTheAnswered.on) delete state.open[String(msg.id)];
        say(tag, "ok");
      },
    },
    badResult: {
      on: BadResult,
      description: "Ends a box whose line names a call and holds no result.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::answered", "src/bin/tts-box/host/calls.rs#Host::kill"],
      sends: [Answer],
      run(state, msg, ctx): void {
        if (!state.alive) return;
        if (!keepsTheAsk.on) delete state.open[String(msg.id)];
        end(state, (tag, body) => ctx.send(ctx.the(Engine), Answer, { tag, body }));
      },
    },
    garbage: {
      on: Garbage,
      description: "Ends a box that writes a line that is not an answer.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::answered", "src/bin/tts-box/host/calls.rs#Host::kill"],
      sends: [Answer],
      run(state, _msg, ctx): void {
        if (state.alive) end(state, (tag, body) => ctx.send(ctx.the(Engine), Answer, { tag, body }));
      },
    },
    closed: {
      on: Closed,
      description: "Ends a box whose output ended.",
      sources: ["src/bin/tts-box/host/mcp_rpc.rs#Host::serve", "src/bin/tts-box/host/calls.rs#Host::kill"],
      sends: [Answer],
      run(state, _msg, ctx): void {
        if (state.alive) end(state, (tag, body) => ctx.send(ctx.the(Engine), Answer, { tag, body }));
      },
    },
    expire: {
      description: "The oldest ask passed its deadline: answers it with timeout and ends the box.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::expire_boxes", "src/bin/tts-box/host/calls.rs#Host::kill"],
      when: (s) => deadlines.on && s.alive && Object.keys(s.open).length > 0,
      sends: [Answer],
      run(state, _, ctx): void {
        const say: Said = (tag, body) => ctx.send(ctx.the(Engine), Answer, { tag, body });
        const oldest = String(Math.min(...Object.keys(state.open).map(Number)));
        say(state.open[oldest]!, "timeout");
        delete state.open[oldest];
        end(state, say);
      },
    },
  },
});

const Box = defineActor({
  name: "Box",
  description: "A package in a box. It may answer, hang, die, or write what it likes.",
  zone: machine,
  singleton: true,
  initialState: () => ({ dead: false, last: 0 }),
  actions: {
    die: {
      with: [atMost(1)],
      label: "Die",
      description: "The box exits, and its output ends.",
      when: (s) => !s.dead,
      sends: [Closed],
      run(state, _inputs, ctx): void {
        state.dead = true;
        ctx.send(ctx.the(Host), Closed, {});
      },
    },
    flood: {
      with: [atMost(1)],
      label: "Write a line that is not an answer",
      description: "The box writes a line that is not an answer.",
      when: (s) => !s.dead,
      sends: [Garbage],
      run(_state, _inputs, ctx): void {
        ctx.send(ctx.the(Host), Garbage, {});
      },
    },
    repeat: {
      with: [atMost(1)],
      label: "Answer a call again",
      description: "The box answers a call that it has answered before.",
      when: (s) => !s.dead && s.last !== 0,
      sends: [Result],
      run(state, _inputs, ctx): void {
        ctx.send(ctx.the(Host), Result, { id: state.last });
      },
    },
    forge: {
      with: [atMost(1)],
      label: "Answer a call nobody made",
      description: "The box answers the call that the host would make next.",
      when: (s) => !s.dead,
      sends: [Result],
      run(state, _inputs, ctx): void {
        ctx.send(ctx.the(Host), Result, { id: state.last + 1 });
      },
    },
  },
  transitions: {
    call: {
      on: Call,
      description: "Answers the call.",
      sends: [Result],
      run(state, msg, ctx): void {
        if (state.dead) return;
        state.last = msg.id;
        ctx.reply(Result, { id: msg.id });
      },
    },
    hang: {
      on: Call,
      fair: false,
      description: "Takes the call and never answers it.",
      run(): void {},
    },
    spoil: {
      on: Call,
      fair: false,
      description: "Answers the call with a line that holds no result.",
      sends: [BadResult],
      run(state, msg, ctx): void {
        if (!state.dead) ctx.reply(BadResult, { id: msg.id });
      },
    },
  },
});

const Engine = defineActor({
  name: "Engine",
  description: "Runs the strict process that asks the box.",
  zone: machine,
  singleton: true,
  initialState: () => ({ asked: [] as string[], answers: {} as Record<string, string[]> }),
  actions: {
    ask: {
      with: [atMost(3)],
      label: "Ask the box",
      description: "A strict process asks its box.",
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
      description: "The strict process gets the answer.",
      sources: ["src/bin/tts-box/host/calls.rs#Host::answer"],
      run(state, msg): void {
        (state.answers[msg.tag] ??= []).push(msg.body);
      },
    },
  },
});

const answersOf = (w: { the(actor: typeof Engine): { state: { asked: string[]; answers: Record<string, string[]> } } }) => {
  const { asked, answers } = w.the(Engine).state;
  return asked.map((tag) => answers[tag] ?? []);
};

const oneAnswerEach = defineProperty("oneAnswerEach", {
  description: "No ask gets two answers.",
  always: (w) => answersOf(w).every((got) => got.length <= 1),
  needs: [forgetsTheAnswered],
});

const everyAskAnswered = defineProperty("everyAskAnswered", {
  description: "Every ask gets an answer, whatever the box does.",
  leadsTo: { whenever: (w) => answersOf(w).some((got) => got.length === 0), then: (w) => answersOf(w).every((got) => got.length === 1) },
  needs: [deadlines, keepsTheAsk],
});

const said = (body: string) => (w: Parameters<typeof answersOf>[0]) => answersOf(w).some((got) => got.includes(body));
const aResultArrives = defineProperty("aResultArrives", { description: "An ask can get its result.", reachable: said("ok") });
const anAskTimesOut = defineProperty("anAskTimesOut", { description: "An ask can time out.", reachable: said("timeout") });
const aBoxDies = defineProperty("aBoxDies", { description: "An ask can learn that its box is dead.", reachable: said("box_dead") });
const aBoxIsBusy = defineProperty("aBoxIsBusy", { description: "An ask can learn that its box is busy.", reachable: said("box_busy") });

const answered = defineScenario("An ask is answered", {
  description: "A strict process asks its box and gets the result.",
  run(s) {
    s.act(s.the(Engine), "ask");
    s.settle({ until: (w) => w.the(Engine).state.answers["tag-1"] !== undefined });
  },
});

export default defineSpec({
  name: "Ask",
  description: "How the host passes an ask to a box and gives the asker exactly one answer, with a box that may hang, die or write what it likes.",
  actors: [Host, Box, Engine],
  properties: [oneAnswerEach, everyAskAnswered, aResultArrives, anAskTimesOut, aBoxDies, aBoxIsBusy],
  scenarios: [answered],
  finalState: { description: "Every ask has its answer.", when: (w) => answersOf(w).every((got) => got.length === 1) },
});
