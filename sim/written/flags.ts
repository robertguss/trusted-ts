type Flag = { name: string; enabled: boolean; percent: number; allow: string[] };
type State = { flags: Flag[]; checks: number };
type Msg =
  | { kind: "set"; flag: string; percent: number; allow?: string[] }
  | { kind: "enable"; flag: string }
  | { kind: "disable"; flag: string }
  | { kind: "check"; flag: string; user: string }
  | { kind: "describe"; flag: string };
type Reply =
  | { ok: true; flag: Flag }
  | { on: boolean; reason: string }
  | { ok: false; error: string };

export const start: State = { flags: [], checks: 0 };

function flagByName(state: State, name: string): Flag | null {
  let i = 0;
  while (i < state.flags.length) {
    const flag = state.flags[i];
    if (flag !== undefined && flag.name === name) {
      return flag;
    }
    i = i + 1;
  }
  return null;
}

function allowed(flag: Flag, user: string): boolean {
  let i = 0;
  while (i < flag.allow.length) {
    if (flag.allow[i] === user) {
      return true;
    }
    i = i + 1;
  }
  return false;
}

function bucketOf(user: string): number {
  return (user.length * 37) % 100;
}

function evaluate(flag: Flag | null, user: string): Reply {
  if (flag === null) {
    return { on: false, reason: "unknown_flag" };
  }
  if (!flag.enabled) {
    return { on: false, reason: "disabled" };
  }
  if (allowed(flag, user)) {
    return { on: true, reason: "allowlist" };
  }
  if (bucketOf(user) < flag.percent) {
    return { on: true, reason: "rollout" };
  }
  return { on: false, reason: "excluded" };
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "check") {
    state.checks = state.checks + 1;
    return [state, evaluate(flagByName(state, msg.flag), msg.user)];
  }
  if (msg.kind === "set") {
    if (msg.percent < 0 || msg.percent > 100) {
      return [state, { ok: false, error: "bad_percent" }];
    }
    let flag = flagByName(state, msg.flag);
    if (flag === null) {
      flag = { name: msg.flag, enabled: true, percent: 0, allow: [] };
      state.flags.push(flag);
    }
    flag.percent = msg.percent;
    if (msg.allow !== undefined) {
      flag.allow = msg.allow;
    }
    return [state, { ok: true, flag }];
  }
  const found = flagByName(state, msg.flag);
  if (found === null) {
    return [state, { ok: false, error: "unknown_flag" }];
  }
  if (msg.kind === "enable") {
    found.enabled = true;
  } else if (msg.kind === "disable") {
    found.enabled = false;
  }
  return [state, { ok: true, flag: found }];
}
