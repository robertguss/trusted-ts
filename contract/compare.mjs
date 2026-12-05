import { readdirSync, readFileSync, existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScript, readLines } from "./session.mjs";

const reference = "node " + join(dirname(fileURLToPath(import.meta.url)), "node-driver.mjs") + " --compare-own-properties";

export async function compare(folder, command, { timeoutMs, verbose = false } = {}) {
  const programs = readdirSync(folder).filter((name) => name.endsWith(".ts")).sort();
  const result = { planned: programs.length, run: 0, matched: 0, differences: [] };
  for (const program of programs) {
    const script = join(folder, program.replace(/\.ts$/, ".jsonl"));
    if (!existsSync(script)) continue;
    const requests = readLines(readFileSync(script, "utf8"));
    if (requests.length === 0) continue;
    const file = join(folder, program);
    const expected = await runScript(reference, [file], requests, { timeoutMs });
    const actual = await runScript(command, [file], requests, { timeoutMs, showErrors: verbose });
    result.run += 1;
    const before = result.differences.length;
    requests.forEach((request, index) => {
      if (expected[index] === null || expected[index] !== actual[index]) {
        result.differences.push({ program, request, expected: expected[index], actual: actual[index] });
      }
    });
    if (result.differences.length === before) result.matched += 1;
  }
  result.ok = result.planned > 0 && result.run === result.planned && result.matched === result.planned;
  return result;
}

if (import.meta.main) {
  const flags = process.argv.slice(2).filter((arg) => arg.startsWith("--"));
  const [folder, command] = process.argv.slice(2).filter((arg) => !arg.startsWith("--"));
  if (folder === undefined || command === undefined) {
    process.stderr.write('usage: node compare.mjs [--verbose] [--timeout=<ms>] <folder> "<command>"\n');
    process.exit(2);
  }
  const timeout = flags.find((flag) => flag.startsWith("--timeout="));
  const verbose = flags.includes("--verbose");
  const result = await compare(folder, command, {
    timeoutMs: timeout === undefined ? undefined : Number(timeout.slice("--timeout=".length)),
    verbose,
  });
  if (verbose) {
    for (const difference of result.differences) {
      process.stdout.write(
        `${difference.program}: ${difference.request}\n  node: ${difference.expected}\n  this: ${difference.actual}\n`,
      );
    }
  }
  process.stdout.write(`planned ${result.planned}, run ${result.run}, matched ${result.matched}\n`);
  process.exit(result.ok ? 0 : 1);
}
