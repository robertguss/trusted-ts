type Contact = { id: number; name: string; phone: string | null; email: string | null };
type State = { people: Contact[]; nextId: number };
type Msg =
  | { kind: "add"; name: string; phone?: string; email?: string }
  | { kind: "update"; id: number; phone?: string; email?: string }
  | { kind: "dedupe" }
  | { kind: "lookup"; term: string }
  | { kind: "all" };
type Reply =
  | { ok: true; contact: Contact }
  | { ok: true; merged: number; remaining: number }
  | { ok: true; matches: Contact[] }
  | { ok: true; people: Contact[] }
  | { ok: false; error: string };

export const start: State = { people: [], nextId: 1 };

function personById(state: State, id: number): Contact | null {
  let i = 0;
  while (i < state.people.length) {
    const person = state.people[i];
    if (person !== undefined && person.id === id) {
      return person;
    }
    i = i + 1;
  }
  return null;
}

function startsWith(text: string | null, prefix: string): boolean {
  return text !== null && text >= prefix && text < prefix + "~";
}

function isDuplicate(first: Contact, second: Contact): boolean {
  if (first.email !== null && first.email === second.email) {
    return true;
  }
  return first.name === second.name && first.phone !== null && first.phone === second.phone;
}

function absorb(keeper: Contact, other: Contact): number {
  if (keeper.phone === null) {
    keeper.phone = other.phone;
  }
  if (keeper.email === null) {
    keeper.email = other.email;
  }
  return keeper.id;
}

function dedupe(people: Contact[]): Contact[] {
  const kept: Contact[] = [];
  let i = 0;
  while (i < people.length) {
    const candidate = people[i];
    if (candidate !== undefined) {
      let twin: Contact | null = null;
      let j = 0;
      while (j < kept.length) {
        const existing = kept[j];
        if (existing !== undefined && isDuplicate(existing, candidate)) {
          twin = existing;
        }
        j = j + 1;
      }
      if (twin === null) {
        kept.push(candidate);
      } else {
        absorb(twin, candidate);
      }
    }
    i = i + 1;
  }
  return kept;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "add") {
    if (msg.name === "") {
      return [state, { ok: false, error: "empty_name" }];
    }
    const contact: Contact = { id: state.nextId, name: msg.name, phone: null, email: null };
    if (msg.phone !== undefined) {
      contact.phone = msg.phone;
    }
    if (msg.email !== undefined) {
      contact.email = msg.email;
    }
    state.people.push(contact);
    state.nextId = state.nextId + 1;
    return [state, { ok: true, contact }];
  }
  if (msg.kind === "update") {
    const contact = personById(state, msg.id);
    if (contact === null) {
      return [state, { ok: false, error: "not_found" }];
    }
    if (msg.phone === undefined && msg.email === undefined) {
      return [state, { ok: false, error: "nothing_to_update" }];
    }
    if (msg.phone !== undefined) {
      contact.phone = msg.phone;
    }
    if (msg.email !== undefined) {
      contact.email = msg.email;
    }
    return [state, { ok: true, contact }];
  }
  if (msg.kind === "dedupe") {
    const before = state.people.length;
    state.people = dedupe(state.people);
    return [state, { ok: true, merged: before - state.people.length, remaining: state.people.length }];
  }
  if (msg.kind === "lookup") {
    const matches: Contact[] = [];
    let i = 0;
    while (i < state.people.length) {
      const person = state.people[i];
      if (person !== undefined) {
        if (startsWith(person.name, msg.term) || startsWith(person.email, msg.term) || startsWith(person.phone, msg.term)) {
          matches.push(person);
        }
      }
      i = i + 1;
    }
    return [state, { ok: true, matches }];
  }
  return [state, { ok: true, people: state.people }];
}
