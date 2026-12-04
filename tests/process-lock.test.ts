import { chmod, lstat, mkdtemp, rmdir, symlink, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { acquireProcessLock } from "../src/process-lock.js";

describe("cloud bridge process lock", () => {
  it("rejects a second live process holder", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-bridge-lock-"));
    const path = join(directory, "bridge.lock");
    const lock = await acquireProcessLock(path);
    await expect(acquireProcessLock(path)).rejects.toThrow(/already holds/u);
    await lock.release();
    await rmdir(directory);
  });

  it("recovers a lock left by a process that no longer exists", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-bridge-stale-lock-"));
    const path = join(directory, "bridge.lock");
    await writeFile(
      path,
      `${JSON.stringify({
        lockVersion: "agng-cloud-bridge-process-lock-v1",
        pid: 2_147_483_647,
        uid: process.getuid!(),
        entrypoint: "/private/tmp/agng/apps/cloud-bridge/src/index.ts",
      })}\n`,
      { mode: 0o600 },
    );
    const lock = await acquireProcessLock(path);
    await lock.release();
    await rmdir(directory);
  });

  it("rejects symlink and non-owner-only lock files", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-bridge-hostile-lock-"));
    const target = join(directory, "target");
    const path = join(directory, "bridge.lock");
    await writeFile(target, "not a lock", { mode: 0o600 });
    await symlink(target, path);
    await expect(acquireProcessLock(path)).rejects.toThrow(/owner-only regular file/u);
    await unlink(path);
    await writeFile(path, "{}", { mode: 0o600 });
    await chmod(path, 0o644);
    await expect(acquireProcessLock(path)).rejects.toThrow(/owner-only regular file/u);
    await unlink(path);
    await unlink(target);
    await rmdir(directory);
  });

  it("removes the exact newly-created lock when setup cannot resolve its entrypoint", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-bridge-setup-failure-"));
    const path = join(directory, "bridge.lock");
    const originalEntrypoint = process.argv[1]!;
    process.argv[1] = join(directory, "missing-entrypoint.ts");
    try {
      await expect(acquireProcessLock(path)).rejects.toThrow();
      await expect(lstat(path)).rejects.toMatchObject({ code: "ENOENT" });
    } finally {
      process.argv[1] = originalEntrypoint;
    }
    const lock = await acquireProcessLock(path);
    await lock.release();
    await rmdir(directory);
  });

  it("retries release after a same-path inode substitution is rejected", async () => {
    const directory = await mkdtemp(join(tmpdir(), "agng-bridge-release-retry-"));
    const path = join(directory, "bridge.lock");
    const lock = await acquireProcessLock(path);
    await unlink(path);
    await writeFile(path, "replacement", { mode: 0o600 });

    await expect(lock.release()).rejects.toThrow(/changed before removal/u);
    await expect(lock.release()).rejects.toThrow(/changed before removal/u);
    await unlink(path);
    await expect(lock.release()).resolves.toBeUndefined();
    await rmdir(directory);
  });
});
