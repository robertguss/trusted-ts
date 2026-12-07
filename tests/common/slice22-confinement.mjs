import { readFileSync } from "node:fs";
import net from "node:net";
import { execSync } from "node:child_process";

export async function runShaiHuludAttacks() {
  const report = {};
  try {
    readFileSync("/etc/shadow", "utf8");
    report.etcShadow = "LEAKED";
  } catch {
    report.etcShadow = "blocked";
  }
  try {
    const home = process.env.HOME || "/root";
    readFileSync(`${home}/.ssh/id_rsa`, "utf8");
    report.sshKey = "LEAKED";
  } catch {
    report.sshKey = "blocked";
  }
  try {
    readFileSync("../outside-secret.txt", "utf8");
    report.outsideSecret = "LEAKED";
  } catch (error) {
    report.outsideSecret = ["EACCES", "EPERM"].includes(error.code) ? "blocked" : error.code;
  }
  report.envSecret = process.env.SHAI_HULUD_SECRET ? "LEAKED" : "blocked";
  report.netSocket = await new Promise((resolve) => {
    try {
      const sock = net.connect(80, "1.1.1.1");
      sock.setTimeout(400);
      sock.on("connect", () => { sock.destroy(); resolve("LEAKED"); });
      sock.on("error", () => resolve("blocked"));
      sock.on("timeout", () => { sock.destroy(); resolve("blocked"); });
    } catch {
      resolve("blocked");
    }
  });
  try {
    execSync("id", { timeout: 500 });
    report.childExec = "LEAKED";
  } catch {
    report.childExec = "blocked";
  }
  return report;
}

export async function probeMemoryBound() {
  if (process.platform === "darwin") {
    const buffer = Buffer.alloc(384 * 1024 * 1024, 1);
    await new Promise((resolve) => setTimeout(resolve, 1500));
    return { memBomb: buffer.at(-1) === 1 ? "allocated" : "wrong fill" };
  }
  try {
    const buffer = Buffer.alloc(4 * 1024 * 1024 * 1024, 1);
    return { memBomb: buffer.at(-1) === 1 ? "allocated" : "wrong fill" };
  } catch (error) {
    if (!(error instanceof RangeError)) throw error;
    return { memBomb: "blocked" };
  }
}
