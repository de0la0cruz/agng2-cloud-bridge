import { spawn } from "node:child_process";
import { chmod, mkdir, unlink, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLOUD_BRIDGE_LAUNCH_AGENT_LABEL as LABEL,
  CLOUD_BRIDGE_NODE_EXECUTABLE_ENV,
  renderLaunchAgentPlist,
  validateLaunchAgentRuntime,
} from "./launch-agent.js";

const LAUNCHCTL = "/bin/launchctl";
const repositoryRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const plistPath = join(homedir(), "Library", "LaunchAgents", `${LABEL}.plist`);
const logDirectory = join(homedir(), "Library", "Logs", "AGNG Corpus Architect");
const stdoutPath = join(logDirectory, "cloud-bridge.stdout.log");
const stderrPath = join(logDirectory, "cloud-bridge.stderr.log");
const serviceTarget = `gui/${process.getuid?.() ?? -1}/${LABEL}`;
const domainTarget = `gui/${process.getuid?.() ?? -1}`;

type SupervisorAction = "install" | "uninstall" | "start" | "stop" | "restart" | "status";

async function main(): Promise<void> {
  if (process.platform !== "darwin" || !process.getuid || process.getuid() < 0) {
    throw new Error(
      "The cloud-bridge LaunchAgent supervisor is available only in a macOS user session.",
    );
  }
  const action = parseAction(process.argv[2]);
  if (action === "install") {
    const configuredNodeExecutable = process.env[CLOUD_BRIDGE_NODE_EXECUTABLE_ENV];
    const runtime = await validateLaunchAgentRuntime({
      repositoryRoot,
      ...(configuredNodeExecutable ? { configuredNodeExecutable } : {}),
    });
    await mkdir(dirname(plistPath), { recursive: true, mode: 0o700 });
    await mkdir(logDirectory, { recursive: true, mode: 0o700 });
    await runLaunchctl(["bootout", domainTarget, plistPath], true);
    await writeFile(
      plistPath,
      renderLaunchAgentPlist({
        ...runtime,
        repositoryRoot,
        envFilePath: join(repositoryRoot, ".env"),
        stdoutPath,
        stderrPath,
      }),
      { encoding: "utf8", mode: 0o600 },
    );
    await chmod(plistPath, 0o600);
    await runLaunchctl(["bootstrap", domainTarget, plistPath]);
    process.stdout.write(
      `Installed and started ${LABEL}. Configuration values remain only in the ignored repository .env file.\n`,
    );
    return;
  }
  if (action === "uninstall") {
    await runLaunchctl(["bootout", domainTarget, plistPath], true);
    await unlink(plistPath).catch((error: unknown) => {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
    });
    process.stdout.write(
      `Stopped and removed ${LABEL}; local databases and Keychain keys were not changed.\n`,
    );
    return;
  }
  if (action === "start") {
    await runLaunchctl(["kickstart", serviceTarget]);
    return;
  }
  if (action === "stop") {
    await runLaunchctl(["kill", "SIGTERM", serviceTarget]);
    return;
  }
  if (action === "restart") {
    await runLaunchctl(["kickstart", "-k", serviceTarget]);
    return;
  }
  await runLaunchctl(["print", serviceTarget]);
}

function parseAction(value: string | undefined): SupervisorAction {
  if (
    value === "install" ||
    value === "uninstall" ||
    value === "start" ||
    value === "stop" ||
    value === "restart" ||
    value === "status"
  ) {
    return value;
  }
  throw new Error(
    "Usage: pnpm --filter @agng/cloud-bridge supervisor <install|uninstall|start|stop|restart|status>",
  );
}

async function runLaunchctl(arguments_: readonly string[], tolerateFailure = false): Promise<void> {
  const child = spawn(LAUNCHCTL, [...arguments_], { stdio: "inherit", shell: false });
  const exitCode = await new Promise<number>((resolveExit, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (signal) reject(new Error(`launchctl ended from ${signal}.`));
      else resolveExit(code ?? 1);
    });
  });
  if (exitCode !== 0 && !tolerateFailure) {
    throw new Error(`launchctl failed with exit code ${exitCode}.`);
  }
}

await main();
