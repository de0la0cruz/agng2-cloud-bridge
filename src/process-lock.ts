import { constants } from "node:fs";
import { lstat, mkdir, open, realpath, unlink, type FileHandle } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";

export interface ProcessLock {
  release(): Promise<void>;
}

export interface BridgeProcessLockRecord {
  lockVersion: "agng-cloud-bridge-process-lock-v1";
  pid: number;
  uid: number;
  entrypoint: string;
}

export function defaultCloudBridgeLockFile(): string {
  return join(
    homedir(),
    "Library",
    "Application Support",
    "AGNG Corpus Architect",
    "runtime",
    "cloud-bridge.lock",
  );
}

export function validateCloudBridgeLockFile(path: string): string {
  if (!isAbsolute(path) || path.includes("\0")) {
    throw new Error("CLOUD_BRIDGE_LOCK_FILE must be an absolute local path.");
  }
  return path;
}

export async function acquireProcessLock(pathInput: string): Promise<ProcessLock> {
  const path = validateCloudBridgeLockFile(pathInput);
  await ensurePrivateRuntimeDirectory(dirname(path));
  let handle: FileHandle | undefined;
  for (let attempt = 0; attempt < 2 && !handle; attempt += 1) {
    try {
      handle = await open(
        path,
        constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW,
        0o600,
      );
    } catch (error) {
      if (!isAlreadyExists(error)) throw error;
      const existing = await readVerifiedProcessLock(path);
      if (isProcessRunning(existing.record.pid)) {
        throw new Error(
          `A cloud bridge instance already holds ${path} (pid ${existing.record.pid}).`,
        );
      }
      await unlinkSameFile(path, existing.device, existing.inode);
    }
  }
  if (!handle) throw new Error(`Unable to acquire the cloud bridge process lock at ${path}.`);
  const identity = await handle.stat();
  try {
    const entrypoint = await resolveEntrypoint();
    const record: BridgeProcessLockRecord = {
      lockVersion: "agng-cloud-bridge-process-lock-v1",
      pid: process.pid,
      uid: currentUid(),
      entrypoint,
    };
    await handle.writeFile(`${JSON.stringify(record)}\n`, "utf8");
    await handle.sync();
  } catch (error) {
    const failures: unknown[] = [error];
    await handle.close().catch((failure: unknown) => failures.push(failure));
    await unlinkSameFile(path, identity.dev, identity.ino).catch((failure: unknown) =>
      failures.push(failure),
    );
    if (failures.length > 1) {
      throw new AggregateError(failures, "Cloud bridge process-lock setup and cleanup failed.");
    }
    throw error;
  }

  let released = false;
  let handleClosed = false;
  return {
    async release() {
      if (released) return;
      if (!handleClosed) {
        await handle.close();
        handleClosed = true;
      }
      await unlinkSameFile(path, identity.dev, identity.ino);
      released = true;
    },
  };
}

export async function readVerifiedProcessLock(pathInput: string): Promise<{
  record: BridgeProcessLockRecord;
  device: number;
  inode: number;
}> {
  const path = validateCloudBridgeLockFile(pathInput);
  await assertPrivateRuntimeDirectory(dirname(path));
  const before = await lstat(path);
  assertPrivateRegularFile(before, path);
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const opened = await handle.stat();
    if (opened.dev !== before.dev || opened.ino !== before.ino) {
      throw new Error("The cloud bridge process lock changed during verification.");
    }
    const raw = await handle.readFile("utf8");
    return { record: parseLockRecord(raw), device: opened.dev, inode: opened.ino };
  } finally {
    await handle.close();
  }
}

async function ensurePrivateRuntimeDirectory(path: string): Promise<void> {
  await mkdir(path, { recursive: true, mode: 0o700 });
  await assertPrivateRuntimeDirectory(path);
}

async function assertPrivateRuntimeDirectory(path: string): Promise<void> {
  const metadata = await lstat(path);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    throw new Error("The cloud bridge runtime path must be a real directory.");
  }
  if (Number(metadata.uid) !== currentUid() || (Number(metadata.mode) & 0o077) !== 0) {
    throw new Error("The cloud bridge runtime directory must be owner-only (0700).");
  }
}

function assertPrivateRegularFile(metadata: Awaited<ReturnType<typeof lstat>>, path: string): void {
  if (
    !metadata.isFile() ||
    metadata.isSymbolicLink() ||
    metadata.nlink !== 1 ||
    Number(metadata.uid) !== currentUid() ||
    (Number(metadata.mode) & 0o777) !== 0o600
  ) {
    throw new Error(`The cloud bridge process lock at ${path} is not an owner-only regular file.`);
  }
}

function parseLockRecord(raw: string): BridgeProcessLockRecord {
  let value: unknown;
  try {
    value = JSON.parse(raw) as unknown;
  } catch {
    throw new Error("The cloud bridge process lock is invalid.");
  }
  if (
    typeof value !== "object" ||
    value === null ||
    !("lockVersion" in value) ||
    value.lockVersion !== "agng-cloud-bridge-process-lock-v1" ||
    !("pid" in value) ||
    !Number.isSafeInteger(value.pid) ||
    (value.pid as number) < 1 ||
    !("uid" in value) ||
    value.uid !== currentUid() ||
    !("entrypoint" in value) ||
    typeof value.entrypoint !== "string" ||
    !isAbsolute(value.entrypoint)
  ) {
    throw new Error("The cloud bridge process lock is invalid.");
  }
  return value as BridgeProcessLockRecord;
}

async function unlinkSameFile(path: string, device: number, inode: number): Promise<void> {
  const current = await lstat(path).catch((error: unknown) => {
    if (isMissing(error)) return undefined;
    throw error;
  });
  if (!current) return;
  assertPrivateRegularFile(current, path);
  if (current.dev !== device || current.ino !== inode) {
    throw new Error("The cloud bridge process lock changed before removal.");
  }
  await unlink(path);
}

async function resolveEntrypoint(): Promise<string> {
  const candidate = process.argv[1];
  if (!candidate) throw new Error("The cloud bridge process entrypoint is unavailable.");
  return realpath(candidate);
}

function currentUid(): number {
  if (!process.getuid) throw new Error("The cloud bridge process lock requires POSIX ownership.");
  return process.getuid();
}

function isProcessRunning(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return !(error instanceof Error && "code" in error && error.code === "ESRCH");
  }
}

function isAlreadyExists(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "EEXIST";
}

function isMissing(error: unknown): boolean {
  return error instanceof Error && "code" in error && error.code === "ENOENT";
}
