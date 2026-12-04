import { spawn } from "node:child_process";
import { constants as fsConstants } from "node:fs";
import { access, lstat, realpath } from "node:fs/promises";
import { isAbsolute, join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

export const CLOUD_BRIDGE_LAUNCH_AGENT_LABEL = "com.agng.corpus-architect.cloud-bridge";
export const CLOUD_BRIDGE_NODE_EXECUTABLE_ENV = "CLOUD_BRIDGE_NODE_EXECUTABLE";
export const PINNED_NODE_VERSION = "v24.18.0";

const VOLATILE_PATH_PREFIXES = [
  "/tmp",
  "/private/tmp",
  "/var/folders",
  "/private/var/folders",
] as const;

export interface ValidatedLaunchAgentRuntime {
  nodeExecutable: string;
  tsxLoaderPath: string;
  bridgeEntryPath: string;
}

export interface LaunchAgentPlistInput extends ValidatedLaunchAgentRuntime {
  repositoryRoot: string;
  envFilePath: string;
  stdoutPath: string;
  stderrPath: string;
}

/**
 * Resolves and validates every reboot-critical path before a LaunchAgent is written. The install
 * deliberately fails when Codex's disposable /private/tmp runtime or a temporary node_modules
 * mirror is active. G5 must first provision Node and a frozen dependency install on persistent,
 * owner-controlled storage.
 */
export async function validateLaunchAgentRuntime(input: {
  repositoryRoot: string;
  configuredNodeExecutable?: string;
}): Promise<ValidatedLaunchAgentRuntime> {
  const repositoryRoot = resolve(input.repositoryRoot);
  const configuredNode = input.configuredNodeExecutable?.trim();
  const nodeExecutable = configuredNode || process.execPath;
  if (!isAbsolute(nodeExecutable)) {
    throw new Error(`${CLOUD_BRIDGE_NODE_EXECUTABLE_ENV} must be an absolute path.`);
  }

  const resolvedNode = await validatePersistentExecutable(nodeExecutable, "Node executable");
  const nodeVersion = await readNodeVersion(resolvedNode);
  assertPinnedNodeVersion(nodeVersion);

  const nodeModulesPath = join(repositoryRoot, "node_modules");
  const nodeModulesStat = await lstat(nodeModulesPath);
  if (nodeModulesStat.isSymbolicLink()) {
    throw new Error(
      "The repository node_modules directory is a symlink. Install the frozen lockfile directly on persistent owner-controlled storage before installing the LaunchAgent.",
    );
  }
  if (!nodeModulesStat.isDirectory()) {
    throw new Error("The repository node_modules path is not a directory.");
  }
  const resolvedNodeModules = await realpath(nodeModulesPath);
  assertPersistentRuntimePath(resolvedNodeModules, "Dependency installation");

  // These checks cover the frozen workspace installation, the executable TypeScript loader, and
  // every declared runtime dependency of the bridge. Transitive packages live in the same checked
  // persistent pnpm store beneath node_modules/.pnpm.
  await access(join(repositoryRoot, "pnpm-lock.yaml"), fsConstants.R_OK);
  await access(join(resolvedNodeModules, ".pnpm"), fsConstants.R_OK);
  const runtimeDependencies = [
    "@agng/ai",
    "@agng/cloud-contracts",
    "@agng/db",
    "@agng/shared",
    "bullmq",
    "drizzle-orm",
  ] as const;
  for (const dependency of runtimeDependencies) {
    const dependencyPath = join(repositoryRoot, "apps", "cloud-bridge", "node_modules", dependency);
    const resolvedDependency = await realpath(dependencyPath);
    assertPersistentRuntimePath(resolvedDependency, `Runtime dependency ${dependency}`);
    await access(join(resolvedDependency, "package.json"), fsConstants.R_OK);
  }

  const tsxLoaderPath = join(nodeModulesPath, "tsx", "dist", "loader.mjs");
  const resolvedTsxLoader = await realpath(tsxLoaderPath);
  assertPersistentRuntimePath(resolvedTsxLoader, "tsx loader");
  await access(resolvedTsxLoader, fsConstants.R_OK);

  const bridgeEntryPath = join(repositoryRoot, "apps", "cloud-bridge", "src", "index.ts");
  await access(bridgeEntryPath, fsConstants.R_OK);
  await assertOwnerOnlyLaunchAgentSecretFile(join(repositoryRoot, ".env"));

  return { nodeExecutable: resolvedNode, tsxLoaderPath, bridgeEntryPath };
}

/**
 * A LaunchAgent reads the complete ignored environment file without an interactive owner present.
 * Refuse any pathname that could expose those secrets through another account, a link, or a
 * substituted non-regular object. Mode 0600 is intentional: looser permissions are unsafe and a
 * stricter/read-only file would prevent the documented owner-managed local configuration workflow.
 */
export async function assertOwnerOnlyLaunchAgentSecretFile(
  path: string,
  expectedUid: number = currentUid(),
): Promise<void> {
  const metadata = await lstat(path);
  if (
    metadata.isSymbolicLink() ||
    !metadata.isFile() ||
    Number(metadata.uid) !== expectedUid ||
    Number(metadata.nlink) !== 1 ||
    (Number(metadata.mode) & 0o777) !== 0o600
  ) {
    throw new Error(
      "The LaunchAgent environment file must be one owner-owned, non-linked regular file with mode 0600.",
    );
  }
  await access(path, fsConstants.R_OK);
}

export function assertPersistentRuntimePath(path: string, label: string): void {
  const normalized = resolve(path);
  if (
    VOLATILE_PATH_PREFIXES.some(
      (prefix) => normalized === prefix || normalized.startsWith(`${prefix}/`),
    )
  ) {
    throw new Error(
      `${label} resolves inside volatile storage (${normalized}). Provision it on persistent owner-controlled storage before installing the LaunchAgent.`,
    );
  }
}

export function assertPinnedNodeVersion(output: string): void {
  if (output.trim() !== PINNED_NODE_VERSION) {
    throw new Error(
      `The cloud bridge requires Node ${PINNED_NODE_VERSION.slice(1)}; the configured executable reported ${output.trim() || "no version"}.`,
    );
  }
}

export function renderLaunchAgentPlist(input: LaunchAgentPlistInput): string {
  const arguments_ = [
    input.nodeExecutable,
    `--env-file=${input.envFilePath}`,
    `--import=${pathToFileURL(input.tsxLoaderPath).href}`,
    input.bridgeEntryPath,
  ];
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>${xml(CLOUD_BRIDGE_LAUNCH_AGENT_LABEL)}</string>
  <key>ProgramArguments</key>
  <array>
${arguments_.map((argument) => `    <string>${xml(argument)}</string>`).join("\n")}
  </array>
  <key>WorkingDirectory</key>
  <string>${xml(input.repositoryRoot)}</string>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <dict>
    <key>SuccessfulExit</key>
    <false/>
  </dict>
  <key>ProcessType</key>
  <string>Background</string>
  <key>ThrottleInterval</key>
  <integer>15</integer>
  <key>StandardOutPath</key>
  <string>${xml(input.stdoutPath)}</string>
  <key>StandardErrorPath</key>
  <string>${xml(input.stderrPath)}</string>
</dict>
</plist>
`;
}

async function validatePersistentExecutable(path: string, label: string): Promise<string> {
  await access(path, fsConstants.R_OK | fsConstants.X_OK);
  const resolved = await realpath(path);
  assertPersistentRuntimePath(resolved, label);
  return resolved;
}

async function readNodeVersion(nodeExecutable: string): Promise<string> {
  const child = spawn(nodeExecutable, ["--version"], {
    stdio: ["ignore", "pipe", "pipe"],
    shell: false,
  });
  let stdout = "";
  let stderr = "";
  child.stdout.setEncoding("utf8").on("data", (chunk: string) => (stdout += chunk));
  child.stderr.setEncoding("utf8").on("data", (chunk: string) => (stderr += chunk));
  const exitCode = await new Promise<number>((resolveExit, reject) => {
    child.once("error", reject);
    child.once("exit", (code, signal) => {
      if (signal) reject(new Error(`Node version check ended from ${signal}.`));
      else resolveExit(code ?? 1);
    });
  });
  if (exitCode !== 0) {
    throw new Error(`The configured Node executable failed its version check: ${stderr.trim()}`);
  }
  return stdout;
}

function currentUid(): number {
  if (!process.getuid) {
    throw new Error("LaunchAgent secret validation requires POSIX file ownership.");
  }
  const uid = process.getuid();
  if (!Number.isSafeInteger(uid) || uid < 0) {
    throw new Error("LaunchAgent secret validation could not determine the owner UID.");
  }
  return uid;
}

function xml(value: string): string {
  return value
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&apos;");
}
