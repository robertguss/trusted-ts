type Booking = { id: number; room: string; start: number; end: number; who: string };
type State = { bookings: Booking[]; nextId: number };
type Msg =
  | { kind: "book"; room: string; start: number; end: number; who: string }
  | { kind: "cancel"; id: number; who: string }
  | { kind: "conflicts"; room: string; start: number; end: number }
  | { kind: "schedule"; room?: string };
type Reply =
  | { ok: true; id: number }
  | { ok: true; cancelled: Booking }
  | { ok: true; clashes: Booking[] }
  | { ok: true; bookings: Booking[] }
  | { ok: false; error: string; clashes?: number };

export const start: State = { bookings: [], nextId: 1 };

function overlaps(booking: Booking, room: string, begin: number, finish: number): boolean {
  return booking.room === room && begin < booking.end && booking.start < finish;
}

function clashesWith(state: State, room: string, begin: number, finish: number): Booking[] {
  const found: Booking[] = [];
  let i = 0;
  while (i < state.bookings.length) {
    const booking = state.bookings[i];
    if (booking !== undefined && overlaps(booking, room, begin, finish)) {
      found.push(booking);
    }
    i = i + 1;
  }
  return found;
}

function validSlot(begin: number, finish: number): boolean {
  return begin >= 0 && finish <= 24 && begin < finish && begin % 1 === 0 && finish % 1 === 0;
}

export function handle(state: State, msg: Msg): [State, Reply] {
  if (msg.kind === "book") {
    if (!validSlot(msg.start, msg.end)) {
      return [state, { ok: false, error: "bad_slot" }];
    }
    const clashes = clashesWith(state, msg.room, msg.start, msg.end);
    if (clashes.length > 0) {
      return [state, { ok: false, error: "conflict", clashes: clashes.length }];
    }
    const id = state.nextId;
    state.bookings.push({ id, room: msg.room, start: msg.start, end: msg.end, who: msg.who });
    state.nextId = id + 1;
    return [state, { ok: true, id }];
  }
  if (msg.kind === "conflicts") {
    return [state, { ok: true, clashes: clashesWith(state, msg.room, msg.start, msg.end) }];
  }
  if (msg.kind === "schedule") {
    const listed: Booking[] = [];
    let i = 0;
    while (i < state.bookings.length) {
      const booking = state.bookings[i];
      if (booking !== undefined && (msg.room === undefined || booking.room === msg.room)) {
        listed.push(booking);
      }
      i = i + 1;
    }
    return [state, { ok: true, bookings: listed }];
  }
  const kept: Booking[] = [];
  let removed: Booking | null = null;
  let i = 0;
  while (i < state.bookings.length) {
    const booking = state.bookings[i];
    if (booking !== undefined) {
      if (booking.id === msg.id && booking.who === msg.who) {
        removed = booking;
      } else {
        kept.push(booking);
      }
    }
    i = i + 1;
  }
  if (removed === null) {
    return [state, { ok: false, error: "no_such_booking" }];
  }
  state.bookings = kept;
  return [state, { ok: true, cancelled: removed }];
}
