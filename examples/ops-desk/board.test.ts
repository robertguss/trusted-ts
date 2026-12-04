import { canTransition, clampSeverity, redactInternalNote } from "./lib/triage.ts";

export function test_ticket_transition_and_input_normalization(): boolean {
  return canTransition("open", "in_progress")
    && canTransition("in_progress", "done")
    && !canTransition("done", "open")
    && clampSeverity(8) === 4
    && clampSeverity(1.5) === 2
    && redactInternalNote("private") === "[redacted:7c]";
}
