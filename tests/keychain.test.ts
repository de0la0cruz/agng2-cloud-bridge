import { generateKeyPairSync } from "node:crypto";
import { EventEmitter } from "node:events";
import { PassThrough } from "node:stream";
import type { spawn } from "node:child_process";

import { describe, expect, it, vi } from "vitest";

import {
  createSecurityCommandRunner,
  generateAndStoreBridgeKey,
  KeychainCommandError,
  KeychainItemNotFoundError,
  readBridgePrivateKey,
  removeBridgePrivateKey,
  storeBridgePrivateKey,
  type KeychainCommandRunner,
} from "../src/keychain.js";

const deviceId = "123e4567-e89b-42d3-a456-426614174000";
const service = "AGNG Corpus Architect cloud bridge test";

describe("macOS Keychain bridge keys", () => {
  it("stores a PKCS#8 secret through stdin with -w final and never places it in argv", async () => {
    const captured: Buffer[] = [];
    const invocations: Array<{ file: string; args: readonly string[] }> = [];
    const fakeSpawn = ((file: string, args: readonly string[]) => {
      invocations.push({ file, args });
      const child = new EventEmitter() as EventEmitter & { stdin: PassThrough };
      child.stdin = new PassThrough();
      child.stdin.on("data", (chunk: Buffer) => captured.push(Buffer.from(chunk)));
      child.stdin.on("finish", () => queueMicrotask(() => child.emit("exit", 0, null)));
      return child;
    }) as unknown as typeof spawn;
    const runner = createSecurityCommandRunner({ spawnImplementation: fakeSpawn });
    const { privateKey } = generateKeyPairSync("ed25519");

    await storeBridgePrivateKey({ deviceId, service }, privateKey, { platform: "darwin", runner });

    expect(invocations).toHaveLength(1);
    expect(invocations[0]?.file).toBe("/usr/bin/security");
    expect(invocations[0]?.args.at(-1)).toBe("-w");
    expect(invocations[0]?.args.join(" ")).not.toContain("PRIVATE KEY");
    expect(Buffer.concat(captured).toString("utf8")).toContain("BEGIN PRIVATE KEY");
  });

  it("generates public identity while keeping the private key only in the store", async () => {
    let stored = "";
    let removed = false;
    const runner: KeychainCommandRunner = {
      async read() {
        if (!stored) throw itemNotFoundCommandError();
        return stored;
      },
      async writeSecret(args, secret) {
        expect(args.at(-1)).toBe("-w");
        stored = Buffer.from(secret).toString("utf8");
      },
      async run(args) {
        expect(args[0]).toBe("delete-generic-password");
        stored = "";
        removed = true;
      },
    };

    const identity = await generateAndStoreBridgeKey(
      { deviceId, service },
      { platform: "darwin", runner },
    );
    expect(identity).toMatchObject({ algorithm: "Ed25519" });
    expect(identity.publicKey).toMatch(/^[A-Za-z0-9_-]+$/u);
    expect(identity.publicKeyFingerprint).toMatch(/^[a-f0-9]{64}$/u);
    await expect(
      readBridgePrivateKey({ deviceId, service }, { platform: "darwin", runner }),
    ).resolves.toMatchObject({ type: "private", asymmetricKeyType: "ed25519" });

    await removeBridgePrivateKey({ deviceId, service }, { platform: "darwin", runner });
    expect(removed).toBe(true);
    await expect(
      readBridgePrivateKey({ deviceId, service }, { platform: "darwin", runner }),
    ).rejects.toThrow(/not available/u);
  });

  it("rejects the wrong private-key algorithm before invoking Keychain", async () => {
    const writeSecret = vi.fn();
    const runner: KeychainCommandRunner = {
      read: vi.fn(),
      writeSecret,
      run: vi.fn(),
    };
    const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
    await expect(
      storeBridgePrivateKey({ deviceId, service }, privateKey, {
        platform: "darwin",
        runner,
      }),
    ).rejects.toThrow(/Ed25519/u);
    expect(writeSecret).not.toHaveBeenCalled();
  });

  it("classifies only exit 44 plus the documented stderr as an absent item", async () => {
    const documentedMissing = Object.assign(new Error("security failed"), {
      code: 44,
      signal: null,
      stderr:
        "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n",
      stdout: "must-not-be-retained",
    });
    const execImplementation = vi.fn().mockRejectedValue(documentedMissing);
    const runner = createSecurityCommandRunner({ execImplementation: execImplementation as never });

    await expect(
      readBridgePrivateKey({ deviceId, service }, { platform: "darwin", runner }),
    ).rejects.toBeInstanceOf(KeychainItemNotFoundError);
    await expect(
      removeBridgePrivateKey({ deviceId, service }, { platform: "darwin", runner }),
    ).rejects.toBeInstanceOf(KeychainItemNotFoundError);
  });

  it("keeps permission and arbitrary exit failures distinct from absence without retaining stderr", async () => {
    const denied = Object.assign(new Error("security failed"), {
      code: 44,
      signal: null,
      stderr: "security: User interaction is not allowed for owner-secret-label\n",
    });
    const execImplementation = vi.fn().mockRejectedValue(denied);
    const runner = createSecurityCommandRunner({ execImplementation: execImplementation as never });

    const readError = await readBridgePrivateKey(
      { deviceId, service },
      { platform: "darwin", runner },
    ).catch((error: unknown) => error);
    expect(readError).toBeInstanceOf(Error);
    expect(readError).not.toBeInstanceOf(KeychainItemNotFoundError);
    expect(String(readError)).not.toContain("owner-secret-label");

    const runError = await runner.run(["delete-generic-password"]).catch((error: unknown) => error);
    expect(runError).toBeInstanceOf(KeychainCommandError);
    expect(runError).toMatchObject({
      exitCode: 44,
      signal: null,
      stderrClassification: "other",
    });
    expect(String(runError)).not.toContain("owner-secret-label");
  });

  it.each([
    ["empty stderr", { code: 44, signal: null, stderr: "" }, "empty"],
    [
      "recognized stderr with a non-44 exit",
      {
        code: 1,
        signal: null,
        stderr: "The specified item could not be found in the keychain.\n",
      },
      "item_not_found",
    ],
    [
      "signal termination",
      {
        code: null,
        signal: "SIGTERM",
        stderr: "The specified item could not be found in the keychain.\n",
      },
      "item_not_found",
    ],
    ["timeout", { code: "ETIMEDOUT", signal: null, stderr: "" }, "empty"],
  ] as const)("fails closed for %s", async (_label, failure, stderrClassification) => {
    const execImplementation = vi
      .fn()
      .mockRejectedValue(Object.assign(new Error("security failed"), failure));
    const runner = createSecurityCommandRunner({ execImplementation: execImplementation as never });

    const commandError = await runner
      .read(["find-generic-password"])
      .catch((error: unknown) => error);
    expect(commandError).toBeInstanceOf(KeychainCommandError);
    expect(commandError).toMatchObject({
      exitCode: typeof failure.code === "number" ? failure.code : null,
      signal: failure.signal,
      stderrClassification,
    });
    await expect(
      readBridgePrivateKey({ deviceId, service }, { platform: "darwin", runner }),
    ).rejects.not.toBeInstanceOf(KeychainItemNotFoundError);
  });
});

function itemNotFoundCommandError(): KeychainCommandError {
  return new KeychainCommandError({
    exitCode: 44,
    signal: null,
    stderrClassification: "item_not_found",
  });
}
