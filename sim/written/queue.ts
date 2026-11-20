type Job = { id: string; payload: string; attempts: number };
type State = { waiting: Job[]; active: Job[]; failed: Job[]; capacity: number; completed: number };
type Msg =
  | { kind: "enqueue"; id: string; payload: string }
  | { kind: "dequeue" }
  | { kind: "peek" }
  | { kind: "ack"; id: string }
  | { kind: "fail"; id: string }
  | { kind: "retry"; id: string }
  | { kind: "sizes" };
type Reply =
  | { ok: true; size: number }
  | { ok: true; job: Job | null }
  | { ok: true; waiting: number; active: number; failed: number; completed: number }
  | { ok: false; error: string };

export const start: State = { waiting: [], active: [], failed: [], capacity: 3, completed: 0 };

function maxAttempts(): number {
  return 3;
}

function locate(jobs: Job[], id: string): Job | null {
  let i = 0;
  while (i < jobs.length) {
    const job = jobs[i];
    if (job !== undefined && job.id === id) {
      return job;
    }
    i = i + 1;
  }
  return null;
}

function removeById(jobs: Job[], id: string): Job[] {
  const kept: Job[] = [];
  let i = 0;
  while (i < jobs.length) {
    const job = jobs[i];
    if (job !== undefined && job.id !== id) {
      kept.push(job);
    }
    i = i + 1;
  }
  return kept;
}

function dropHead(jobs: Job[]): Job[] {
  const kept: Job[] = [];
  let i = 1;
  while (i < jobs.length) {
    const job = jobs[i];
    if (job !== undefined) {
      kept.push(job);
    }
    i = i + 1;
  }
  return kept;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "enqueue") {
    if (state.waiting.length >= state.capacity) {
      return [state, { ok: false, error: "full" }];
    }
    if (locate(state.waiting, msg.id) !== null || locate(state.active, msg.id) !== null) {
      return [state, { ok: false, error: "duplicate" }];
    }
    state.waiting.push({ id: msg.id, payload: msg.payload, attempts: 0 });
    return [state, { ok: true, size: state.waiting.length }];
  }
  if (msg.kind === "peek") {
    const head = state.waiting[0];
    if (head === undefined) {
      return [state, { ok: true, job: null }];
    }
    return [state, { ok: true, job: head }];
  }
  if (msg.kind === "dequeue") {
    const head = state.waiting[0];
    if (head === undefined) {
      return [state, { ok: true, job: null }];
    }
    state.waiting = dropHead(state.waiting);
    head.attempts = head.attempts + 1;
    state.active.push(head);
    return [state, { ok: true, job: head }];
  }
  if (msg.kind === "sizes") {
    return [
      state,
      {
        ok: true,
        waiting: state.waiting.length,
        active: state.active.length,
        failed: state.failed.length,
        completed: state.completed,
      },
    ];
  }
  if (msg.kind === "retry") {
    const job = locate(state.failed, msg.id);
    if (job === null) {
      return [state, { ok: false, error: "not_failed" }];
    }
    if (job.attempts >= maxAttempts()) {
      return [state, { ok: false, error: "exhausted" }];
    }
    if (state.waiting.length >= state.capacity) {
      return [state, { ok: false, error: "full" }];
    }
    state.failed = removeById(state.failed, msg.id);
    state.waiting.push(job);
    return [state, { ok: true, size: state.waiting.length }];
  }
  const running = locate(state.active, msg.id);
  if (running === null) {
    return [state, { ok: false, error: "not_active" }];
  }
  state.active = removeById(state.active, msg.id);
  if (msg.kind === "ack") {
    state.completed = state.completed + 1;
  } else {
    state.failed.push(running);
  }
  return [state, { ok: true, size: state.waiting.length }];
}
