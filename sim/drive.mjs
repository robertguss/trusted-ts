export async function drive(child, plan, timeoutMs) {
  child.stdin.on("error", () => {});
  const replies = new Map();
  const waiting = new Map();
  const failures = [];
  let wake = () => {};
  let rest = "";
  let over = false;
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (chunk) => {
    const lines = (rest + chunk).split("\n");
    rest = lines.pop();
    for (const line of lines) {
      const id = Number(/^\{"id":(\d+)[,}]/.exec(line)?.[1]);
      const request = plan.requests[id - 1];
      if (request === undefined || replies.has(id)) failures.push(`unexpected line ${line.slice(0, 200)}`);
      else waiting.set(request.to, waiting.get(request.to) - 1);
      replies.set(id, line);
    }
    wake();
  });
  child.stdout.on("end", () => {
    over = true;
    wake();
  });
  const deadline = Date.now() + timeoutMs;
  const until = async (ready) => {
    while (!ready() && !over && Date.now() < deadline) {
      await new Promise((done) => {
        wake = done;
        setTimeout(done, 200);
      });
    }
  };
  for (const request of plan.requests) {
    if (request.after !== undefined) await until(() => replies.has(request.after.id));
    if (request.role !== "spin") {
      const window = request.role === "honest" ? plan.window : 32;
      await until(() => (waiting.get(request.to) ?? 0) < window);
      waiting.set(request.to, (waiting.get(request.to) ?? 0) + 1);
    }
    if (Date.now() >= deadline) break;
    child.stdin.write(request.line + "\n");
  }
  const owed = plan.requests.filter((request) => request.role !== "spin");
  await until(() => owed.every((request) => replies.has(request.id)));
  const late = over ? undefined : owed.find((request) => !replies.has(request.id));
  return { replies, failures, late };
}
