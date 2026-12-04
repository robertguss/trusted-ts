import { invariant, noteKey, readNotes } from "./actor.ts";

export function test_note_encoding_and_counter(): boolean {
  const notes = readNotes([[noteKey(9), "alpha"], [noteKey(33), "beta"]]);
  return invariant({ total: 33 }) && !invariant({ total: -1 })
    && noteKey(9) < noteKey(33)
    && notes[0]?.id === 9 && notes[1]?.id === 33 && notes[1]?.title === "beta";
}
