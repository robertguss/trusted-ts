type Task = { id: number; title: string; done: boolean };
type Status = "all" | "open" | "done";
type State = { tasks: Task[]; nextId: number };
type Msg =
  | { kind: "add"; title: string }
  | { kind: "toggle"; id: number }
  | { kind: "edit"; id: number; title: string }
  | { kind: "delete"; id: number }
  | { kind: "list"; status?: Status };
type Reply =
  | { ok: true; id: number }
  | { ok: true; task: Task }
  | { ok: true; tasks: Task[]; open: number }
  | { ok: false; error: string };

export const start: State = { tasks: [], nextId: 1 };

function findTask(state: State, id: number): Task | null {
  let i = 0;
  while (i < state.tasks.length) {
    const task = state.tasks[i];
    if (task !== undefined && task.id === id) {
      return task;
    }
    i = i + 1;
  }
  return null;
}

function countOpen(state: State): number {
  let open = 0;
  let i = 0;
  while (i < state.tasks.length) {
    const task = state.tasks[i];
    if (task !== undefined && !task.done) {
      open = open + 1;
    }
    i = i + 1;
  }
  return open;
}

function select(state: State, status: Status): Task[] {
  const picked: Task[] = [];
  let i = 0;
  while (i < state.tasks.length) {
    const task = state.tasks[i];
    if (task !== undefined) {
      if (status === "all" || (status === "done" && task.done) || (status === "open" && !task.done)) {
        picked.push(task);
      }
    }
    i = i + 1;
  }
  return picked;
}

function remaining(tasks: Task[], id: number): Task[] {
  const kept: Task[] = [];
  let i = 0;
  while (i < tasks.length) {
    const task = tasks[i];
    if (task !== undefined && task.id !== id) {
      kept.push(task);
    }
    i = i + 1;
  }
  return kept;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "add") {
    if (msg.title === "") {
      return [state, { ok: false, error: "empty_title" }];
    }
    const id = state.nextId;
    state.tasks.push({ id, title: msg.title, done: false });
    state.nextId = id + 1;
    return [state, { ok: true, id }];
  }
  if (msg.kind === "list") {
    let status: Status = "all";
    if (msg.status !== undefined) {
      status = msg.status;
    }
    return [state, { ok: true, tasks: select(state, status), open: countOpen(state) }];
  }
  const task = findTask(state, msg.id);
  if (task === null) {
    return [state, { ok: false, error: "not_found" }];
  }
  if (msg.kind === "toggle") {
    task.done = !task.done;
    return [state, { ok: true, task }];
  }
  if (msg.kind === "edit") {
    if (msg.title === "") {
      return [state, { ok: false, error: "empty_title" }];
    }
    task.title = msg.title;
    return [state, { ok: true, task }];
  }
  state.tasks = remaining(state.tasks, msg.id);
  return [state, { ok: true, id: msg.id }];
}
