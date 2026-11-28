import { type CallerIn, type NoteItem, type State, handle, invariant } from "./actor.ts";

export function test_add_and_list_notes(): boolean {
  const s0: State = { total: 0, notes: [] };
  const addAlpha: CallerIn = { from: "caller", msg: { op: "add", title: "alpha" } };
  const [s1] = handle(s0, addAlpha);
  const [s2, listed] = handle(s1, { from: "caller", msg: { op: "list" } });
  const titles = listed.reply.notes.map((n: NoteItem): string => n.title);
  return (
    invariant(s0) &&
    invariant(s1) &&
    invariant(s2) &&
    s2.total === 1 &&
    titles.length === 1 &&
    titles[0] === "alpha" &&
    typeof s2.total === "number"
  );
}
