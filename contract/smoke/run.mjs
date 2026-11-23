import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runScript, readLines } from "../session.mjs";

const here = dirname(fileURLToPath(import.meta.url));
const programs = [
  join(here, "counter.ts"),
  join(here, "echo.ts"),
  join(here, "guarded.ts"),
  join(here, "daily.ts"),
  join(here, "async_workflow.ts"),
];
const limitFlags = [
  "--cap=4194304",
  "--total=8388608",
  "--mailbox=64",
  "--line=256",
  "--poll-lines=64",
  "--poll-bytes=262144",
  "--alloc=131072",
  "--depth=100",
  "--json-depth=6",
  "--names=6",
];

function matches(expected, actual) {
  if (actual === null) return false;
  const wanted = JSON.parse(expected);
  const limit = wanted.stats?.used?.max;
  if (limit === undefined) return expected === actual;
  let got;
  try {
    got = JSON.parse(actual);
  } catch {
    return false;
  }
  const used = got?.stats?.used;
  if (!(typeof used === "number" && used >= 0 && used <= limit)) return false;
  got.stats.used = wanted.stats.used;
  return JSON.stringify(got) === expected;
}

export async function runPart(part, command, flags) {
  const requests = readLines(readFileSync(join(here, `${part}.jsonl`), "utf8"));
  const expected = readLines(readFileSync(join(here, `${part}.expected.jsonl`), "utf8"));
  const actual = await runScript(command, [...flags, ...programs], requests, { showErrors: true });
  const differences = [];
  requests.forEach((request, index) => {
    if (!matches(expected[index], actual[index])) {
      differences.push({ part, request, expected: expected[index], actual: actual[index] });
    }
  });
  return differences;
}

async function smoke(command, commonOnly) {
  const differences = await runPart("common", command, []);
  if (!commonOnly) differences.push(...(await runPart("limits", command, limitFlags)));
  return differences;
}

if (import.meta.main) {
  const commonOnly = process.argv.includes("--common");
  const command = process.argv.slice(2).find((arg) => !arg.startsWith("--"));
  if (command === undefined) {
    process.stderr.write('usage: node run.mjs [--common] "<command>"\n');
    process.exit(2);
  }
  const differences = await smoke(command, commonOnly);
  for (const difference of differences) {
    process.stdout.write(
      `${difference.part}: ${difference.request}\n  expected: ${difference.expected}\n  got:      ${difference.actual}\n`,
    );
  }
  process.stdout.write(differences.length === 0 ? "smoke test passed\n" : `smoke test failed: ${differences.length} differences\n`);
  process.exit(differences.length === 0 ? 0 : 1);
}
